"""Cross-check the engine's L2 findings against a real Linux.

The engine's oracle is a symbolic model of the kernel. A finding says the model
predicted one errno and the Asterinas guest returned another. The model is the
reference for Linux's behaviour, so the finding is a *kernel* bug when Linux
agrees with the model and the guest is the odd one out.

This replays each finding's saved program on a real Linux kernel and reports
what Linux answers for the same call:

* Linux agrees with the **model**  -> true positive: the model described Linux
  correctly and Asterinas disagreed with both. A real kernel bug.
* Linux agrees with the **guest**  -> model artifact: Linux and Asterinas
  behave the same and only the model is out of line. The model is what needs
  fixing, and the "finding" is not a kernel bug at all.
* Linux agrees with **neither**    -> a third behaviour, inconclusive.

This ordering is the opposite of the obvious one, and getting it backwards
turns every model bug into a phantom kernel bug while burying the real ones.

The programs are the engine's own `.prog` files, so the exact bytes that
produced the finding are replayed -- no new generator is involved.

Three things have to be translated for the replay to mean anything:

* **Syscall numbers.** The programs carry Asterinas' numbers (write is 1, not
  64; openat is 257, not 56), which is what the guest dispatches. Linux
  x86-64 uses its own numbers for the same calls, so each call is looked up by
  name and renumbered on the way out.
* **Paths.** A program carries a path as bytes in its variable pool, and the
  kernel wants a pointer. The bytes are materialised under a scratch root and
  the call is pointed at the real file there.
* **The filesystem.** The guest mounts the seed image and every path in a
  program is relative to that mount point. The seed's file list
  is parsed with the same parser the oracle uses and recreated under the
  scratch root, so `openat("d1/a_rw")` finds the file it is supposed to find.

Usage:
    python3 tools/linux_crosscheck.py <findings.json> <progdir> [--seed <img>]
                                      [--kernel host|lkl] [--lkl-lib <path>]
                                      [--lkl-image <path>]
"""
import json
import os
import pathlib
import shutil
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from oracle.model.image import tree_from_image  # noqa: E402
from oracle.program import deserialize  # noqa: E402

try:
    from tools.reference_kernel import (Replayer, HostKernel, LklKernel,  # noqa: E402
                                        errname)
except ImportError:
    # Run as a script, from the tools directory, rather than imported as
    # `tools.linux_crosscheck`.
    from reference_kernel import (Replayer, HostKernel, LklKernel,  # noqa: E402
                                  errname)


# The shared pieces are re-exported here, because the cross-check's tests
# import them from the tool that uses them.
try:
    from tools.reference_kernel import (LINUX_NR, LKL_NR, LKL_ALIAS,  # noqa: E402,F401
                                        NR_TO_NAME, PATH_ARGS, XATTR_NAME_IDX,
                                        SKIP_CALLS, AT_FDCWD)
except ImportError:
    from reference_kernel import (LINUX_NR, LKL_NR, LKL_ALIAS,  # noqa: E402,F401
                                  NR_TO_NAME, PATH_ARGS, XATTR_NAME_IDX,
                                  SKIP_CALLS, AT_FDCWD)


def parse_detail(detail):
    """(op index, syscall name, model's errno, guest's errno) out of a detail."""
    parts = detail.split()
    op = int(parts[0][2:]) if parts and parts[0].startswith("op") else None
    name = parts[1] if len(parts) > 1 else None
    # The detail reads "op2 close expect errno=0 got errno=9 (r=-9)": the two
    # errnos are the model's and the guest's, in that order. They are matched
    # by position rather than by value, because a model errno of 0 is a
    # legitimate value and not a "not set yet" marker.
    want = got = None
    for p in parts:
        if p.startswith("errno="):
            v = int(p[6:])
            if want is None:
                want = v
            else:
                got = v
    return op, name, want, got

def evidence_problem(finding, seed, results, op):
    """Why the cross-check cannot say anything about this finding, or None.

    A verdict compares the guest's answer with a reference kernel's. That
    comparison only means something if the two were asked about the same
    filesystem in the same state, and two things can break that:

    * the fixture. The finding names the image the guest mounted. If the
      cross-check replays against a different image, the reference is
      answering about a filesystem the guest never saw.
    * the prefix. A call the reference skipped -- anything in `SKIP_CALLS` --
      may have changed the state the target call reads. A skipped call
      before the target makes the reference's answer a guess about the
      state, not an answer about it.

    A skipped call *after* the target is fine: the target's own state is
    what the target's answer is about.
    """
    if finding.get("fixture") or finding.get("image_id"):
        if seed is None:
            return ("the finding names a fixture but the cross-check has no "
                    "image to compare against")
        want = finding.get("image_id")
        got = image_id(seed)
        if want and got and want != got:
            return ("the finding's fixture (%s) is not the image the "
                    "cross-check replayed against (%s)" % (want, got))
    for i, entry in enumerate(results[:op]):
        name = entry[0]
        if name in SKIP_CALLS:
            return ("the reference skipped %s before op%d, so its answer is "
                    "not about the state the target call saw"
                    % (name, op))
    return None


def image_id(image_bytes):
    """The short content hash the engine records for a fixture.

    The same FNV-1a the engine uses (`engine/src/oracle.rs`), so an id
    written into a findings file can be compared with the id of the image
    the cross-check is about to replay against.
    """
    h = 0xCBF29CE484222325
    for b in image_bytes:
        h ^= b
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return "%016x" % h


def remove_tree(root):
    """Remove the scratch tree, even if part of it is read-only.

    The fixture has a read-only directory, and the modes are put back
    after the tree is built. So the second rebuild finds a directory it
    cannot write in, and `rmtree` fails on it. The permissions are opened
    up first.

    The *contents* go, not the root itself. The replay's working
    directory is the root, and a directory that is deleted under a
    process leaves that process with a working directory that does not
    exist -- and the next `chdir` into it fails with ENOENT, which looks
    like a missing tree rather than what it is.
    """
    for dirpath, dirnames, filenames in os.walk(root, topdown=False):
        for name in dirnames + filenames:
            path = os.path.join(dirpath, name)
            try:
                if not os.path.islink(path):
                    os.chmod(path, 0o700)
            except OSError:
                continue
        try:
            os.chmod(dirpath, 0o700)
        except OSError:
            continue
    for name in os.listdir(root) if os.path.isdir(root) else []:
        path = os.path.join(root, name)
        try:
            if os.path.islink(path) or os.path.isfile(path):
                os.unlink(path)
            else:
                shutil.rmtree(path, ignore_errors=True)
        except OSError:
            continue


def materialise_seed(seed_img, root):
    """Recreate the seed image's file tree under `root`.

    The guest mounts the image and every path in a program is relative to that
    mount point, so the replay has to see the same tree or every lookup
    answers ENOENT for a file that is really there.

    The tree is rebuilt with the *types* the image parser saw, and the
    directories are created before their children.

    Both matter, and the first version got both wrong. It used only the
    image's list of names, so `d1` was created as a regular file and every
    child of `d1` then failed with ENOTDIR -- 7 of the fixture's 111 names
    were recreated and the rest silently did not exist. Every replay against
    a path under a directory answered ENOTDIR, which is neither the model's
    answer nor the guest's, so the cross-check reported "Linux agrees with
    neither" for findings it had not actually compared. A cross-check that
    cannot reproduce the guest's filesystem cannot say anything about the
    guest's answers.
    """
    if not seed_img:
        return 0
    with open(seed_img, "rb") as fh:
        tree = tree_from_image(fh.read())
    return materialise_tree(tree, root)


def materialise_tree(tree, root):
    """Recreate `tree` under `root`, with its types, modes and owners.

    The directories come first, shallowest first, so that a child never has
    to create a parent that is already there as a file.

    The modes and owners have to be restored too, and the first version did
    not: every name was created with the process umask and owned by whoever
    ran the tool. The guest's filesystem has 1000-owned files in 0755
    directories, 1001-owned files, a sticky directory and setgid directories,
    so the replay was asking Linux about a filesystem that does not exist.
    A permission check then answers for the wrong tree -- `unlinkat` of a
    file in a directory the model says the caller owns came back EACCES from
    Linux because the replay's directory was root-owned and not writable.
    """
    made = 0
    nodes = tree.nodes
    dirs = sorted(
        (p for p, n in nodes.items() if p and n.get("type") == "dir"),
        key=lambda p: p.count("/"),
    )
    files = sorted(
        (p for p, n in nodes.items() if p and n.get("type") != "dir")
    )

    for rel in dirs:
        target = os.path.join(root, rel)
        try:
            os.makedirs(target, exist_ok=True)
            made += 1
        except (FileExistsError, NotADirectoryError, IsADirectoryError):
            # The seed has a name here that is a file where the tree wants a
            # directory. That is a property of the image, not a reason to
            # abandon the comparison.
            continue

    for rel in files:
        target = os.path.join(root, rel)
        if os.path.exists(target):
            continue
        # The parent may have been left read-only by the last replay --
        # a program can chmod a directory -- and the mode is restored at
        # the end anyway, so the directory is opened up for the build.
        parent = os.path.dirname(target)
        try:
            os.chmod(parent, 0o755)
        except OSError:
            pass
        try:
            if nodes[rel].get("type") == "symlink":
                # The link's target text matters: a path that resolves
                # through the link is compared against the guest's answer
                # for that path.
                tgt = nodes[rel].get("target") or ""
                os.symlink(tgt, target)
                made += 1
                continue
            if nodes[rel].get("type") == "fifo":
                os.mkfifo(target)
                made += 1
                continue
            # The content does not matter for an errno comparison; what
            # matters is that the name resolves to something.
            with open(target, "wb") as fh:
                fh.write(b"\0" * 16)
            made += 1
        except (FileExistsError, NotADirectoryError, IsADirectoryError,
                PermissionError):
            # The seed has a name here that is a file where the tree wanted a
            # directory, or the other way round. That is a property of the
            # image, not a reason to abandon the comparison.
            continue

    # The modes and owners come last, deepest first: setting a directory's
    # mode before its children are created would let the umask or a
    # read-only directory get in the way, and chown on a directory whose
    # parent is not yet owned by the right user is refused.
    for rel in sorted(nodes, key=lambda p: -p.count("/")):
        node = nodes[rel]
        target = os.path.join(root, rel) if rel else root
        if not os.path.lexists(target):
            continue
        if node.get("type") == "symlink":
            # A symlink's own mode is not settable on Linux, and its owner
            # is not what the permission check consults.
            continue
        try:
            os.chmod(target, node.get("mode", 0o644) & 0o7777)
        except OSError:
            pass
        try:
            os.chown(target, node.get("uid", 0), node.get("gid", 0))
        except (OSError, AttributeError):
            # Not running as root: the owner stays whoever created it, and
            # the comparison for that entry is not meaningful.
            pass
    return made


def make_kernel(opts, rebuild=None):
    """The reference kernel the replay is run against.

    The host kernel is the default because it needs nothing. LKL is a
    second one: a Linux kernel compiled into a library, so its answers do
    not move when the host is updated, and it is a kernel the project does
    not otherwise test against.
    """
    if opts["kernel"] == "lkl":
        lib = opts["lkl_lib"]
        image = opts["lkl_image"]
        if not lib or not os.path.exists(lib):
            raise SystemExit(
                "the LKL library is not at %r. Build it with "
                "`make -C tools/lkl` in a checkout of github.com/lkl/linux, "
                "and pass --lkl-lib <path to liblkl.so>." % lib)
        if not image or not os.path.exists(image):
            raise SystemExit("the LKL image is not at %r" % image)
        return LklKernel(lib, image)
    return HostKernel(rebuild)


def main():
    argv = sys.argv[1:]
    opts = {"kernel": "host", "lkl_lib": None, "lkl_image": None,
            "seed": None, "root": None}
    positional = []
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--kernel":
            opts["kernel"] = argv[i + 1]
            i += 2
        elif a == "--lkl-lib":
            opts["lkl_lib"] = argv[i + 1]
            i += 2
        elif a == "--lkl-image":
            opts["lkl_image"] = argv[i + 1]
            i += 2
        elif a == "--seed":
            opts["seed"] = argv[i + 1]
            i += 2
        elif a == "--root":
            opts["root"] = argv[i + 1]
            i += 2
        else:
            positional.append(a)
            i += 1

    findings = json.loads(pathlib.Path(positional[0]).read_text())
    progdir = pathlib.Path(positional[1])
    # The path and the image bytes are two different things: the tree is
    # built from the bytes, and the fixture guard hashes them. Keeping one
    # variable for both meant the guard hashed a path -- which raises on
    # the first byte, so every finding that named a fixture crashed the
    # cross-check instead of being reported.
    seed_path = opts["seed"]
    seed = pathlib.Path(seed_path).read_bytes() if seed_path else None
    root = opts["root"]

    if opts["kernel"] == "lkl":
        # LKL mounts the image itself, so there is no scratch tree to build:
        # the seed image is the filesystem the replay runs against.
        kernel = make_kernel(opts)
        print("reference kernel: LKL, on the image %s" % opts["lkl_image"])
        root = ""
    else:
        if root is None:
            root = "/tmp/linux_crosscheck_root"
        # The tree is rebuilt from the seed before every replay, because the
        # guest mounts the seed afresh for every round and a program that
        # changed the tree must not change what the next one is answered
        # about.
        tree = None
        if seed:
            tree = tree_from_image(seed)

        def rebuild(target):
            remove_tree(target)
            os.makedirs(target, exist_ok=True)
            if tree is not None:
                materialise_tree(tree, target)

        kernel = make_kernel(opts, rebuild)
        rebuild(root)
        print("scratch root: %s (rebuilt from the seed before every replay)"
              % root)
        print("reference kernel: the host's Linux")
    print()

    seen = {}
    for f in findings:
        seen.setdefault(f["dedup"], f)
    # The engine's `Finding.input` names the exact program that produced the
    # finding. That field is the only reliable way back to the bytes: the
    # `<count>_<nops>.prog` files the engine writes are overwritten as the run
    # goes, and the count is not the finding's identity.
    progs = {}
    for f in seen.values():
        inp = f.get("input")
        if inp:
            progs[f["dedup"]] = progdir / inp

    tp = mp = other = skipped = 0
    for d, f in sorted(seen.items()):
        op, name, want, got = parse_detail(f["detail"])
        p = progs.get(d)
        print("=== %s" % d)
        print("    %s" % f["detail"])
        if p is None:
            print("    -> no saved program")
            skipped += 1
            continue
        try:
            prog = deserialize(p.read_bytes())
        except Exception as e:
            print("    -> unparseable program: %s" % e)
            skipped += 1
            continue
        try:
            res = Replayer(prog, root, kernel, seed).run()
        except Exception as e:
            print("    -> replay failed: %s" % e)
            skipped += 1
            continue
        if op is None:
            # A crash or a hang is not tied to one operation: the finding
            # carries no operation index. There is nothing to place on
            # Linux, so it is skipped rather than mis-formatted.
            print("    -> not tied to a single operation; skipped")
            skipped += 1
            continue
        linux_e = None
        note = None
        for i, (nm, e, nt) in enumerate(res):
            if i == op and nm == name:
                linux_e = e
                note = nt
                break
        if linux_e is None:
            print("    -> could not place op%d on Linux (%s)"
                  % (op, note or "not in the program"))
            skipped += 1
            continue
        # A verdict needs comparable evidence. Two things can make the
        # comparison meaningless:
        #
        #  * the fixture. The finding carries the image the guest mounted
        #    (`fixture`, `image_id`). If the cross-check replays against a
        #    different image, the reference kernel is answering about a
        #    filesystem the guest never saw, and its answer says nothing
        #    about the guest's.
        #  * the prefix. A call the reference skipped -- `read`, `statfs`,
        #    anything in `SKIP_CALLS` -- may have changed the state the
        #    target call reads. A skipped call *before* the target makes
        #    the reference's answer a guess.
        #
        # Neither is a finding. Both mean the cross-check cannot say.
        guard = evidence_problem(f, seed, res, op)
        if guard:
            print("    -> %s; no verdict" % guard)
            skipped += 1
            continue
        # The model and the guest are what the finding already carries. The
        # kernel's answer is the third one.
        print("    model=%s  guest=%s  %s=%s"
              % (errname(want) if want is not None else "?",
                 errname(got) if got is not None else "?",
                 kernel.name, errname(linux_e)))
        if want == linux_e and got != linux_e:
            print("    -> TRUE POSITIVE: the model described Linux correctly "
                  "and the guest disagreed with both. A kernel bug.")
            tp += 1
        elif got == linux_e and want != linux_e:
            print("    -> MODEL ARTIFACT: Linux and the guest agree and the "
                  "model is the odd one out. The model needs fixing.")
            mp += 1
        else:
            print("    -> INCONCLUSIVE: Linux agrees with neither the model "
                  "nor the guest.")
            other += 1

    print()
    print("=== %d true positives, %d model artifacts, %d inconclusive, "
          "%d skipped" % (tp, mp, other, skipped))
    if kernel.name == "lkl":
        kernel.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
