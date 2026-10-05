"""Check a built seed image against the table mkseed2.sh intends to create.

The image the campaign mutates is built by a four-pass debugfs script, and the
two halves can drift apart silently: the build log records every `sif` as
issued, `e2fsck` reports the filesystem clean, and the image still ends up with
the wrong mode on an inode. That happened. A deployed image carried three
inodes whose modes nothing in the build had set -- `/d1` and `/d1/a_ro` at 0
instead of 0755 and 0444, `/d1/a_rw` at 0666 instead of 0644 -- which quietly
distorted every permission comparison made against it. Nothing noticed, because
a wrong mode and an intended mode both print as a number.

So the intent table lives here, next to the checker, and `mkseed2.sh` calls
this at the end of every build. It needs debugfs, so it runs on the fuzzing
host, not in CI.

    python3 tools/verify_seed.py /path/to/seed.img

Exits 0 when every path matches, 1 otherwise.
"""
import os
import re
import subprocess
import sys

# path -> (mode, uid, gid).  The mode carries its S_IFMT bits because that is
# what debugfs `sif mode` writes; the type is derived from them.
WANT = {
    '/d1': (0o40755, 1000, 1001), '/d1/hl': (0o40755, 1000, 1001),
    '/many': (0o40775, 1000, 1001), '/many/n1': (0o40755, 1000, 1001),
    '/many/n2': (0o40755, 1000, 1001), '/d2': (0o42750, 1000, 1001),
    '/d2/sub': (0o42750, 1000, 1001), '/d2/sub/sub2': (0o42750, 1000, 1001),
    '/d2/sub/sub2/sub3': (0o42750, 1000, 1001),
    '/d3': (0o41770, 1000, 1001), '/ro': (0o40700, 0, 0),
    '/empty': (0o40755, 1000, 1001),
    '/ro/secret': (0o100400, 0, 0), '/ro/priv': (0o100600, 0, 0),
    '/ro/none': (0o100000, 0, 0),
    '/d1/a_rw': (0o100644, 1000, 1001), '/d1/a_ro': (0o100444, 1000, 1001),
    '/d1/a_priv': (0o100600, 1000, 1001), '/d1/a_none': (0o100000, 1000, 1001),
    '/d1/a_exec': (0o100755, 1000, 1001), '/d1/a_setuid': (0o104755, 1000, 1001),
    '/d1/a_setgid': (0o102755, 1000, 1001),
    '/d1/a_other': (0o100644, 1001, 1002),
    '/d1/xattr_f': (0o100644, 1000, 1001), '/d1/hub': (0o100644, 1000, 1001),
    '/d3/s1': (0o100644, 1000, 1001), '/d3/s2': (0o100644, 1001, 1001),
    '/d3/s3': (0o100666, 1000, 1001), '/d3/s4': (0o100400, 1000, 1001),
    '/d2/sub/sub2/sub3/deep1': (0o100644, 1000, 1001),
    '/d2/sub/sub2/sub3/deep2': (0o100644, 1000, 1001),
    '/d1/fifo': (0o010664, 1000, 1001), '/d2/sub/fifo2': (0o010600, 1000, 1001),
    '/d1/sock': (0o140664, 1000, 1001), '/d3/sock3': (0o140600, 1001, 1001),
    '/d1/big1': (0o100644, 1000, 1001), '/d2/sub/big2': (0o100644, 1000, 1001),
    '/ro/big3': (0o100600, 0, 0),
}

# Symlink -> the target it must carry. debugfs prints it in the stat block.
WANT_LINKS = {
    '/d1/good_sym': '/d1/a_rw',
    '/d1/bad_sym': '/nonexistent/x',
    '/d1/loop_sym': '/d1/loop_sym',
    '/d1/long_sym': '/d2/sub/sub2/sub3/deep1/very/deep/target',
    '/d1/chain_a': '/d1/chain_b',
    '/d1/chain_b': '/d1/chain_a',
    '/d1/dangle1': '/d1/a_ro/deeper',
}

# The six names debugfs creates as hardlinks to /d1/hub; they are what makes
# unlink and rename run against nlink > 1 instead of always on the last link.
WANT_HARDLINKS = ['/d1/hl/hard1', '/d1/hl/hard2', '/d1/hl/hard3',
                  '/many/n1/alias', '/d2/sub/alias', '/d1/hub']

TYPE = {0o040000: 'directory', 0o100000: 'regular', 0o120000: 'symlink',
        0o010000: 'fifo', 0o140000: 'socket'}

# Directories whose contents are enumerated, and nothing may be in them that is
# not accounted for above.  Checking only that the expected paths exist let a
# stray entry through: a probe loop-mounted the seed read-write, created
# /d1/lnk, and every later run answered EEXIST where it should have created
# the symlink.  Nothing was wrong with the image, so nothing said so.
CHECK_DIRS = ['/', '/d1', '/d1/hl', '/d2', '/d2/sub', '/d2/sub/sub2',
              '/d2/sub/sub2/sub3', '/d3', '/many', '/many/n1', '/many/n2',
              '/ro']


def expected_names(d):
    known = {p for p in WANT} | {p for p in WANT_LINKS} \
        | {p for p in WANT_HARDLINKS} | {p for p in generated()}
    prefix = (d if d.endswith('/') else d + '/')
    return {p[len(prefix):] for p in known if p.startswith(prefix)
            and '/' not in p[len(prefix):]} | {'.', '..'}


# mkseed2.sh writes sixty filler files, m0..m59, round-robin into four
# directories, and mke2fs makes /lost+found on its own.  They are enumerated
# by pattern rather than listed, because sixty lines of table would be a worse
# place to look than one loop.
def generated():
    yield '/lost+found'
    homes = ['/many', '/many/n1', '/many/n2', '/ro']
    for i in range(60):
        yield '%s/m%d' % (homes[i % 4], i)


def listdir(img, d):
    """debugfs prints `<inode> <mode> (<nlink>) <uid> <gid> <size> <date> <name>`
    and the name is the last field.  "." and ".." are listed too."""
    r = subprocess.run(['debugfs', '-R', 'ls -l ' + d, img],
                       capture_output=True, text=True)
    names = set()
    for line in r.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 8:
            name = parts[-1].rstrip('/')
            if name not in ('.', '..'):
                names.add(name)
    return names


def stat(img, path):
    r = subprocess.run(['debugfs', '-R', 'stat ' + path, img],
                       capture_output=True, text=True)
    out = r.stdout
    mode = re.search(r'Mode:\s+(\d+)\s+Flags', out)
    own = re.search(r'User:\s+(\d+)\s+Group:\s+(\d+)', out)
    typ = re.search(r'Type:\s+(\w+)', out)
    link = re.search(r'Fast link dest:\s*"([^"]*)"', out)
    if not (mode and own and typ):
        return None
    return (int(mode.group(1), 8), int(own.group(1)), int(own.group(2)),
            typ.group(1).lower(),
            link.group(1) if link else None)


def main(img):
    if not img or not os.path.exists(img):
        print('no such image: %r' % img)
        return 2
    bad = 0
    for path, (want, uid, gid) in sorted(WANT.items()):
        s = stat(img, path)
        if s is None:
            print('MISSING  %s' % path)
            bad += 1
            continue
        got, gu, gg, gtype = s[0], s[1], s[2], s[3]
        want_type = TYPE[want & 0o170000].lower()
        if (got != (want & 0o7777) or gtype != want_type
                or (gu, gg) != (uid, gid)):
            print('MISMATCH %-24s got=%04o %-9s %d:%d   want=%04o %-9s %d:%d'
                  % (path, got, gtype, gu, gg, want & 0o7777, want_type,
                     uid, gid))
            bad += 1
    for path, target in sorted(WANT_LINKS.items()):
        s = stat(img, path)
        if s is None or s[3] != 'symlink' or s[4] != target:
            print('MISMATCH %-24s got=%r   want a symlink to %s'
                  % (path, s[4] if s else None, target))
            bad += 1
    for path in WANT_HARDLINKS:
        s = stat(img, path)
        if s is None:
            print('MISSING  %s' % path)
            bad += 1
    hub = stat(img, '/d1/hub')
    if hub and hub[0] is not None:
        n = 1 + len([p for p in WANT_HARDLINKS if p != '/d1/hub'])
        r = subprocess.run(['debugfs', '-R', 'stat /d1/hub', img],
                           capture_output=True, text=True)
        m = re.search(r'Links:\s+(\d+)', r.stdout)
        if m and int(m.group(1)) != n:
            print('MISMATCH /d1/hub nlink=%s, want %d' % (m.group(1), n))
            bad += 1
    extra = 0
    for d in CHECK_DIRS:
        got = listdir(img, d if d.endswith('/') else d + '/')
        want = expected_names(d if d.endswith('/') else d + '/')
        unexpected = sorted(got - want)
        if unexpected:
            print('EXTRA    %-20s %s' % (d, ', '.join(unexpected)))
            extra += len(unexpected)
    total = len(WANT) + len(WANT_LINKS) + len(WANT_HARDLINKS)
    print('%d paths checked, %d wrong, %d unexpected'
          % (total, bad, extra))
    return 1 if (bad or extra) else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else
                  '/home/ubuntu/asterfuzz/seed_ext2_v2.img'))