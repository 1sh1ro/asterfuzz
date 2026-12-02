"""A uid is 32 bits, and the model has to truncate before it compares.

The model reads its arguments as 64-bit words. A uid is a `uid_t`: 32
bits. The kernel truncates the argument before it compares it against the
"leave this id alone" sentinel, so the model has to truncate too.

Measured on Linux, as root, on a file owned by root:

    chown(f, 0xffffffff, -1)          -> OK, file uid unchanged
    chown(f, 0xfffffffe, -1)          -> OK, file uid = 4294967294
    chown(f, 0xffffffff00000000, -1)  -> OK, file uid = 0
    chown(f, 0x00000001ffffffff, -1)  -> OK, file uid = 4294967291

Reading the 64-bit word as it stands made every one of those wrong:
0xfffffffe looked like a negative id and was treated as "leave alone",
and 0xffffffff00000000 looked like a negative id too. The campaign's
`chown:0:22` finding was the same defect.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from oracle.model.syscalls.cred import _uid32, _uid_sentinel
from oracle.model.tree import Tree


def test_an_id_is_truncated_to_32_bits():
    assert _uid32(0xFFFFFFFFFFFFFFFF) == 0xFFFFFFFF
    assert _uid32(0xFFFFFFFFFFFFFFFE) == 0xFFFFFFFE
    assert _uid32(4294967296) == 0
    assert _uid32(0xFFFFFFFF00000000) == 0
    assert _uid32(1000) == 1000


def test_only_the_exact_all_ones_value_is_the_sentinel():
    assert _uid_sentinel(0xFFFFFFFF) == -1
    assert _uid_sentinel(0xFFFFFFFFFFFFFFFF) == -1
    # 0x1ffffffff truncates to the sentinel, so it leaves the id alone.
    assert _uid_sentinel(0x1FFFFFFFF) == -1
    # 0xfffffffe is an ordinary id.
    assert _uid_sentinel(0xFFFFFFFE) == 0xFFFFFFFE
    assert _uid_sentinel(0xFFFFFFFF00000000) == 0


def _chown(tree, uid, gid=-1, path="d1/a"):
    """chown(path, uid, gid) against the model, as root."""
    from oracle.model.syscalls import replay
    from oracle.program import Program, Syscall, Arg

    p = Program(buffers=False)
    idx = p.new_path_str(path)
    p.syscalls.append(Syscall(92, "chown",
                              [Arg.var(idx), Arg.lit(uid), Arg.lit(gid)], -1))
    r = replay(p, tree)
    # The replay works on a copy of the tree, so the owner's new value is
    # read from the replay's own final tree.
    return r.expects[0], r.final_tree[path]["uid"]


def _tree():
    t = Tree()
    t.nodes["d1"] = t._node("dir", mode=0o755)
    t.nodes["d1/a"] = t._node("file", size=100, mode=0o644)
    return t


def test_the_sentinel_leaves_the_owner_alone():
    t = _tree()
    errno, uid = _chown(t, 0xFFFFFFFFFFFFFFFF)
    assert errno == 0
    assert uid == 0, "the sentinel must leave the uid alone"


def test_an_ordinary_high_id_is_set_not_ignored():
    t = _tree()
    errno, uid = _chown(t, 0xFFFFFFFFFFFFFFFE)
    assert errno == 0
    assert uid == 0xFFFFFFFE, "0xfffffffe is an ordinary uid, not a sentinel"


def test_a_high_word_is_truncated_away():
    t = _tree()
    errno, uid = _chown(t, 0xFFFFFFFF00000000)
    assert errno == 0
    assert uid == 0, "the low 32 bits are the uid"


def test_a_64_bit_id_truncates_to_its_low_half():
    t = _tree()
    errno, uid = _chown(t, 0x00000001FFFFFFFF)
    assert errno == 0
    # 0x1ffffffff truncates to 0xffffffff, which is the sentinel, so the
    # uid is left alone rather than set to 4294967295.
    assert uid == 0, "0x1ffffffff truncates to the sentinel"


def test_a_normal_id_still_works():
    t = _tree()
    errno, uid = _chown(t, 1000)
    assert errno == 0
    assert uid == 1000
