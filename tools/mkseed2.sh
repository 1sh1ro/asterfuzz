#!/bin/bash
# Build a dense, varied ext2 seed image to mutate.
#
# The old seed has 12 inodes in 8MB: 96.7% of its bytes are file data or free
# space, so a blind bit flip lands on structurally meaningful metadata about 3%
# of the time and the mutator looks broken. That is a property of the seed, not
# the operator. This image is built to be worth perturbing: every permission
# class the VFS branches on, hardlinks, xattrs, eight block groups, deep
# nesting, mixed ownership, and enough bulk to sit near ENOSPC without being
# so full that the first create already fails.
#
# Truncate to size first and pass no block count. mke2fs reads its trailing
# size argument in filesystem blocks once -b is given, so "8192" with a 4096
# block size silently produced a 32GB sparse image.
set -eu
OUT="${1:-/home/ubuntu/asterfuzz/seed_ext2_v2.img}"
SIZE_MB="${2:-8}"
WORK=/tmp/seedbuild
rm -f "$OUT"
rm -rf "$WORK"; mkdir -p "$WORK/host"

truncate -s "${SIZE_MB}M" "$OUT"

# 4096-byte blocks, 256 blocks per group -> 8 block groups at 8MB, so allocation
# has to cross group boundaries. meta_bg off keeps group descriptors linear.
# -i 2048 puts one inode per 2KB, roughly tripling inode-table density against
# the default one-per-16KB.
# -E hash_seed pins s_hash_seed: mke2fs generates it randomly otherwise, and
# it lands in the superblock and every group backup (16 bytes x 5 places) --
# the last nondeterminism after the filler source was fixed.
mke2fs -q -t ext2 -b 4096 -I 128 -g 256 -i 2048 -L fuzzseed \
       -O ^resize_inode,^meta_bg -U 11111111-2222-3333-4444-555555555555 \
       -E hash_seed=11111111-2222-3333-4444-555555555555 \
       "$OUT" > "$WORK/mke2fs.log" 2>&1

# Content is filler; existing and being a known size is what matters.
# The source MUST be deterministic: /dev/urandom here made every build
# differ byte-wise (91 blocks), which breaks canary replay -- the model
# reads the image, so its expectations change with every build.  faketime
# freezes timestamps but cannot freeze randomness.  seq is an incrementing
# digit stream: deterministic, and varied enough for filler.
for spec in "small:100" "med:4096" "big:16384" "zero:0"; do
    n="${spec%%:*}"; s="${spec##*:}"
    seq 1 $((s * 2)) | base64 | head -c "$s" > "$WORK/host/$n"
done

# ---------------------------------------------------------------- entry table
# Records are one per line, fields separated by "|":  path|mode|uid|gid
#
# Two traps this table walked into, both silent:
#   * the mode word carries its S_IFMT bits, because debugfs `sif mode`
#     overwrites the whole i_mode word -- leaving them off converts a directory
#     into a non-directory, which is what an early "027750" did to /d2.
#   * do NOT `tr '|' '\n'` to flatten a pipe-joined string; that destroys the
#     record boundaries and every field after the path reads as empty, which is
#     how a dozen symlinks ended up created as regular files and every `sif`
#     printed "Usage: set_inode".
ENTRIES=""
add() { ENTRIES="${ENTRIES}${1}|${2}|${3}|${4}
"; }

# Directories. The special bits on /d2 (setgid) and /d3 (sticky) are the point
# of having them: sticky install/uninstall is unreachable without /d3, and a
# directory with no sticky bit can never produce the sticky-denial errno.
add /d1                040755 1000 1001
add /d1/hl             040755 1000 1001
add /many              040775 1000 1001
add /many/n1           040755 1000 1001
add /many/n2           040755 1000 1001
add /d2                042750 1000 1001
add /d2/sub            042750 1000 1001
add /d2/sub/sub2       042750 1000 1001
add /d2/sub/sub2/sub3  042750 1000 1001
add /d3                041770 1000 1001
add /ro                040700 0    0
add /empty             040755 1000 1001
add /lost+found        040700 0    0

# Permission ladder. check_permission's *deny* branches are the ones the old
# image could barely reach -- every non-root inode there was 0664 or 0775.
add /ro/secret         0100400 0    0      # root-only, read-only
add /ro/priv           0100600 0    0      # root-only
add /ro/none           0100000 0    0      # root-only, mode 0
add /d1/a_rw           0100644 1000 1001   # the only class the old image had
add /d1/a_ro           0100444 1000 1001   # read-only: writes must be refused
add /d1/a_priv         0100600 1000 1001   # owner-only
add /d1/a_none         0100000 1000 1001   # mode 0: every access refused
add /d1/a_exec         0100755 1000 1001   # executable
add /d1/a_setuid       0104755 1000 1001   # setuid file
add /d1/a_setgid       0102755 1000 1001   # setgid file
add /d1/a_other        0100644 1001 1002   # someone else's file
add /d1/xattr_f        0100644 1000 1001
add /d1/hub            0100644 1000 1001   # the hardlink target
add /d3/s1             0100644 1000 1001
add /d3/s2             0100644 1001 1001   # other owner, for sticky denial
add /d3/s3             0100666 1000 1001   # world-writable
add /d3/s4             0100400 1000 1001
add /d2/sub/sub2/sub3/deep1 0100644 1000 1001
add /d2/sub/sub2/sub3/deep2 0100644 1000 1001

# Breadth: 60 files cycling mode, owner and directory, so a poke has many
# structurally distinct fields to land in and no single field class dominates.
for i in $(seq 0 59); do
    case $((i % 4)) in
        0) p=/many/m$i ;;
        1) p=/many/n1/m$i ;;
        2) p=/many/n2/m$i ;;
        3) p=/ro/m$i ;;
    esac
    case $((i % 5)) in
        0) mode=0100644 ;; 1) mode=0100600 ;; 2) mode=0100444 ;;
        3) mode=0100666 ;; 4) mode=0100755 ;;
    esac
    uid=1000; gid=1001
    [ $((i % 7)) -eq 3 ] && { uid=0; gid=0; }
    [ $((i % 11)) -eq 5 ] && uid=1001
    add "$p" "$mode" "$uid" "$gid"
done

# Special files. `mknod <name> p` and `mknod <name> s` both print a usage
# string in this e2fsprogs build, so these are ordinary files whose mode is
# rewritten to carry the type. Verified: mode 0010644 turns a regular file
# into a FIFO.
add /d1/fifo        0010664 1000 1001
add /d2/sub/fifo2   0010600 1000 1001
add /d1/sock        0140664 1000 1001
add /d3/sock3       0140600 1001 1001

# Symlinks, created in pass three once their targets exist. debugfs is
# `symlink <newname> <target>` and the new name must carry its directory.
add /d1/good_sym    0120777 1000 1001
add /d1/bad_sym     0120777 1000 1001
add /d1/loop_sym    0120777 1000 1001
add /d1/long_sym    0120777 1000 1001
add /d1/chain_a     0120777 1000 1001
add /d1/chain_b     0120777 1000 1001
add /d1/dangle1     0120777 1000 1001

# Bulk. Sized to land near 88% full: create works for a while and then hits
# ENOSPC, instead of failing on the first try.
add /d1/big1        0100644 1000 1001
add /d2/sub/big2    0100644 1000 1001
add /ro/big3        0100600 0    0

DIRS=$(echo "$ENTRIES" | while IFS='|' read -r p m u g; do
    [ -n "${p:-}" ] || continue
    case "$m" in 04*) echo "$p" ;; esac
done | grep -v '^/lost+found$')   # mke2fs already made lost+found

# ------------------------------------------------------------------- pass one
# Create the tree. debugfs mkdir is one level at a time and cannot resolve a
# parent that does not exist, so directories are sorted parents-first.
{
  echo "$DIRS" | awk '{print length, $0}' | sort -n | cut -d' ' -f2- \
      | while read -r d; do echo "mkdir $d"; done
  echo "$ENTRIES" | while IFS='|' read -r p m u g; do
      [ -n "${p:-}" ] || continue
      case "$m" in
          04*) : ;;      # directory, created above
          012*) : ;;     # symlink, created in pass three
          *) echo "write $WORK/host/small $p" ;;
      esac
  done
  # Five names on one inode, so link/unlink/rename run with nlink > 1 rather
  # than always on the decrement-to-zero path.
  echo "ln /d1/hub /d1/hl/hard1"
  echo "ln /d1/hub /d1/hl/hard2"
  echo "ln /d1/hub /d1/hl/hard3"
  echo "ln /d1/hub /many/n1/alias"
  echo "ln /d1/hub /d2/sub/alias"
} > "$WORK/cmds1"
debugfs -w -f "$WORK/cmds1" "$OUT" > "$WORK/debugfs1.log" 2>&1 || true

# ------------------------------------------------------------------- pass two
# Modes and ownership, once the inodes exist.
{
  echo "$ENTRIES" | while IFS='|' read -r p m u g; do
      [ -n "${p:-}" ] || continue
      # Directories are retagged here too -- /d2's setgid and /d3's sticky are
      # the whole reason they exist. Only symlinks wait, because they are not
      # created until pass three.
      case "$m" in
          012*) : ;;
          *) echo "sif $p mode $m"
             echo "sif $p uid $u"
             echo "sif $p gid $g" ;;
      esac
  done
  # Real extended attributes, so the *xattr calls stop always starting from
  # "this inode has no attributes at all" and only exercise the miss path.
  echo "ea_set /d1/xattr_f user.hello deadbeef"
  echo "ea_set /d1/xattr_f security.marker cafe"
  echo "ea_set /d1/hub user.kind 41"
  echo "ea_set /d1/a_ro user.tag 99"
} > "$WORK/cmds2"
debugfs -w -f "$WORK/cmds2" "$OUT" > "$WORK/debugfs2.log" 2>&1 || true

# -------------------------------------------------------------- pass three
# debugfs is `symlink <newname> <target>` -- the new name first, and it must
# carry its directory, since a bare name lands in the debugfs cwd rather than
# in /d1. debugfs creates these as root-owned 0777; pass four retags them.
{
  echo "symlink /d1/good_sym  /d1/a_rw"
  echo "symlink /d1/bad_sym   /nonexistent/x"
  echo "symlink /d1/loop_sym  /d1/loop_sym"
  echo "symlink /d1/long_sym  /d2/sub/sub2/sub3/deep1/very/deep/target"
  echo "symlink /d1/chain_a   /d1/chain_b"
  echo "symlink /d1/chain_b   /d1/chain_a"
  echo "symlink /d1/dangle1   /d1/a_ro/deeper"
} > "$WORK/cmds3"
debugfs -w -f "$WORK/cmds3" "$OUT" > "$WORK/debugfs3.log" 2>&1 || true

# -------------------------------------------------------------- pass four
# Symlink ownership, then bulk sizes. `fallocate` extends an existing inode;
# it does not create one.
{
  echo "$ENTRIES" | while IFS='|' read -r p m u g; do
      [ -n "${p:-}" ] || continue
      case "$m" in
          012*) echo "sif $p uid $u"; echo "sif $p gid $g" ;;
      esac
  done
  echo "fallocate /d1/big1 0 800"
  echo "sif /d1/big1 size 3276800"
  echo "fallocate /d2/sub/big2 0 450"
  echo "sif /d2/sub/big2 size 1843200"
  echo "fallocate /ro/big3 0 200"
  echo "sif /ro/big3 size 819200"
} > "$WORK/cmds4"
debugfs -w -f "$WORK/cmds4" "$OUT" > "$WORK/debugfs4.log" 2>&1 || true

e2fsck -fy "$OUT" > "$WORK/fsck.log" 2>&1 || true

echo "--- intent check (must say 0 wrong) ---"
# The four debugfs passes above each report success on their own, and so does
# e2fsck, and the image can still come out with modes nothing asked for. Only
# an independent read of the finished image catches that, so it is not
# optional decoration -- a wrong seed silently distorts every comparison made
# against it, and the wrong answer reads exactly like the right one.
python3 "$(dirname "$0")/verify_seed.py" "$OUT"

echo "--- debugfs errors (should be empty) ---"
grep -hiE 'not found|not a directory|already exists|Usage:|No space|cannot' \
     "$WORK"/debugfs*.log | sort -u | head -10
echo "--- fsck ---"
grep -iE 'FILE SYSTEM WAS MODIFIED|clean|error' "$WORK/fsck.log" | head -3
echo "--- geometry ---"
dumpe2fs -h "$OUT" 2>/dev/null \
  | grep -E 'Block count|Inode count|Free blocks|Free inodes|Block size|Blocks per group|Inodes per group'
echo "--- file size ---"
ls -l "$OUT"