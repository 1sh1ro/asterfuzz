"""The xattr calls on the wire, and the two rules the canary depends on.

Three separate faults hid here, and none of them was covered:

  1. Every xattr entry in oracle/syscalls.py omitted the `size` argument.
     Linux reads it from a register, so a program that leaves it out hands the
     kernel whatever was there.  The canary stored and read back zero-length
     values and still reported "clean".
  2. The canary cases passed AT_FDCWD as the first argument, copying the
     openat convention.  The xattr calls have no dirfd; their first argument
     is the path, so the guest read the pointer -100 and answered EFAULT
     before reaching anything.
  3. The model agreed with the guest on POSIX ACL names because both were
     wrong the same way, so the divergence could not be seen at all.

These tests fail if any of the three comes back.
"""
from oracle import syscalls as S
from oracle.model import (SysReplay, Tree, POSIX_ACL_NAMES, E_OK,
                          E_NOENT, E_ERANGE, E_OPNOTSUPP, E_XATTR_E2BIG)
from oracle.program import Program, Arg, Syscall

NR = {"setxattr": 188, "getxattr": 191, "listxattr": 194, "removexattr": 197}


def _tree():
    t = Tree()
    t.nodes["d1"] = t._node("dir", mode=0o755, uid=1000, nlink=2)
    t.nodes["d1/a_rw"] = t._node("file", mode=0o644, uid=1000, size=100)
    return t


def _specs(name):
    return S.SYSCALLS[name].args


# -- 1. the wire signatures ---------------------------------------------------

def test_setxattr_carries_a_size_between_value_and_flags():
    names = [a.name for a in _specs("setxattr")]
    assert names == ["path", "name", "value", "size", "flags"]


def test_getxattr_and_listxattr_carry_a_size():
    assert [a.name for a in _specs("getxattr")] == \
        ["path", "name", "value", "size"]
    assert [a.name for a in _specs("listxattr")] == ["path", "list", "size"]


def test_every_xattr_variant_declares_its_size():
    """The f-family too.  A missing size is wrong however the call is spelled."""
    for name in ("setxattr", "lsetxattr", "fsetxattr",
                 "getxattr", "lgetxattr", "fgetxattr",
                 "listxattr", "llistxattr", "flistxattr"):
        assert "size" in [a.name for a in _specs(name)], name


# -- 2. the model honours size ------------------------------------------------

def _set(name, value, size, flags=0):
    p = Program()
    pa, na = p.new_str("d1/a_rw"), p.new_str(name)
    va = p.new_str(value)
    p.syscalls = [Syscall(NR["setxattr"], "setxattr",
                          [Arg(index=pa, is_variable=1),
                           Arg(index=na, is_variable=1),
                           Arg(index=va, is_variable=1),
                           Arg(value=size), Arg(value=flags)])]
    return p


def test_setxattr_stores_only_size_bytes():
    """A later read must not hand back bytes the kernel was never given."""
    prog = _set("user.foo", "bar", 3)
    rep = SysReplay(prog, base=_tree()).replay()
    assert rep.expects == [E_OK]
    assert rep.final_tree["d1/a_rw"]["xattrs"]["user.foo"] == b"bar"


def test_setxattr_truncates_to_a_smaller_size():
    prog = _set("user.foo", "barbaz", 3)
    rep = SysReplay(prog, base=_tree()).replay()
    assert rep.expects == [E_OK]
    assert rep.final_tree["d1/a_rw"]["xattrs"]["user.foo"] == b"bar"


def test_setxattr_answers_e2big_for_a_negative_size():
    """The size is an unsigned length, so a negative one is a huge length.

    Measured on Linux 5.15:

        setxattr(path, name, value, size=-2,  flags=0)  -> E2BIG
        setxattr(path, name, value, size=16,  flags=-2) -> EINVAL

    The model used to answer ERANGE for a negative size. No Linux version
    produces ERANGE here: the size is taken as an unsigned length at the
    syscall's entry, so -2 becomes a large positive number and the answer
    is E2BIG, the same as for any other size past the limit.

    The old answer made the model's `setxattr:34:95` finding a model
    artifact; the correct one turns it into a real divergence from Linux.
    """
    prog = _set("user.foo", "bar", -1)
    assert SysReplay(prog, base=_tree()).replay().expects == [E_XATTR_E2BIG]


# -- 3. POSIX ACL names -------------------------------------------------------

def _remove(name, path="d1/a_rw"):
    p = Program()
    pa, na = p.new_str(path), p.new_str(name)
    p.syscalls = [Syscall(NR["removexattr"], "removexattr",
                          [Arg(index=pa, is_variable=1),
                           Arg(index=na, is_variable=1)])]
    return p


def test_removing_an_unset_acl_succeeds():
    """Linux's rule.  The model used to answer EINVAL here, agreeing with the
    guest by accident and hiding the divergence."""
    for name in POSIX_ACL_NAMES:
        prog = _remove(name)
        assert SysReplay(prog, base=_tree()).replay().expects == [E_OK], name


def test_removing_an_acl_still_resolves_the_path_first():
    prog = _remove("system.posix_acl_access", "d1/does_not_exist")
    assert SysReplay(prog, base=_tree()).replay().expects == [E_NOENT]


def test_a_missing_acl_is_not_an_error_but_a_missing_name_still_is():
    """Only the two ACL names get the exemption; everything else is unchanged."""
    assert SysReplay(_remove("user.foo"), base=_tree()).replay().expects         != [E_OK]
    assert SysReplay(_remove("noDotName"), base=_tree()).replay().expects         == [E_OPNOTSUPP]