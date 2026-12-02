"""fallocate on the console is a character device, not a bad descriptor.

Measured on the guest:

    fallocate(console, mode 0) -> ENODEV (19)
    fallocate(console, mode 1) -> ENODEV (19)
    fallocate(console, mode 2) -> EOPNOTSUPP (95)
    fallocate(console, mode 3) -> ENODEV (19)

and on Linux 5.15, on a terminal, the same:

    fallocate(console, mode 0) -> ENODEV (19)
    fallocate(console, mode 2) -> EOPNOTSUPP (95)

The mode word is checked before the object type on both sides, so the
modes the filesystem does not support answer EOPNOTSUPP first.

The model used to answer EBADF for all of them: the console's
descriptor is not open onto anything in the tree, and the code that
handled "not open onto anything" answered EBADF without looking at what
kind of object the descriptor was. That was the campaign's
`fallocate:9:19` finding. The two kernels agree here, so there is no
divergence -- only a model bug.
"""

from oracle.model.syscalls import replay
from oracle.model.tree import Tree
from oracle.program import Arg, Program, Syscall

S_FALLOCATE = 285


def _fallocate(tree, fd, mode, off=0, length=4096):
    p = Program(buffers=False)
    p.syscalls.append(Syscall(S_FALLOCATE, "fallocate",
                              [Arg.lit(fd), Arg.lit(mode), Arg.lit(off),
                               Arg.lit(length)], -1))
    return replay(p, tree).expects[0]


def test_the_console_is_a_character_device():
    # Linux, on a terminal: fallocate(2, mode 0) -> ENODEV
    assert _fallocate(Tree(), 2, 0) == 19


def test_the_console_with_a_keep_size_mode():
    # Linux, on a terminal: fallocate(2, mode 1) -> ENODEV
    assert _fallocate(Tree(), 2, 1) == 19


def test_the_console_with_an_unsupported_mode():
    # Both kernels: fallocate(2, mode 2) -> EOPNOTSUPP
    assert _fallocate(Tree(), 2, 2) == 95


def test_the_console_with_a_punch_hole():
    # Linux, on a terminal: fallocate(2, mode 3) -> ENODEV
    assert _fallocate(Tree(), 2, 3) == 19


def test_a_descriptor_that_was_never_opened_is_ebadf():
    # Both kernels: fallocate(999, mode 0) -> EBADF
    assert _fallocate(Tree(), 999, 0) == 9


def test_a_negative_offset_beats_the_object_type():
    # Both kernels: fallocate(2, mode 0, -1) -> EINVAL
    assert _fallocate(Tree(), 2, 0, off=-1) == 22
