"""Symbolic filesystem model, one module per concern.

The package facade re-exports what the oracle, the tests and the tools
import by name; the split itself is by responsibility: errno/flags,
path and permission rules, the tree, replay state, the per-syscall-family
handlers, the image walk, and the shadow replay.
"""

from .errors import (
    AT_EACCESS, AT_EMPTY_PATH, AT_FDCWD, AT_NO_AUTOMOUNT, AT_REMOVEDIR,
    AT_SYMLINK_FOLLOW, AT_SYMLINK_NOFOLLOW, BUF_MAX, E_ACCES, E_AGAIN,
    E_BADF, E_BUSY, E_CHILD, E_DQUOT, E_ERANGE, E_ESPIPE, E_EXIST, E_FAULT,
    E_FBIG, E_INTR, E_INVAL, E_ISDIR, E_LOOP, E_MFILE, E_NAMETOOLONG,
    E_NFILE, E_NODATA, E_NODEV, E_NOENT, E_NOSYS, E_NOTDIR, E_NOTEMPTY,
    E_NXIO, E_OK, E_OPNOTSUPP, E_PERM, E_RANGE, E_ROFS, E_SPARSE, E_SRCH,
    E_TXTBSY, E_XATTR_E2BIG, E_XATTR_NODATA, E_XDEV, FA_COLLAPSE_RANGE,
    FA_EXT2_MODES, FA_INSERT_RANGE, FA_KEEP_SIZE, FA_PUNCH_HOLE,
    FA_SUPPORTED_MASK, FA_UNSHARE_RANGE, FA_ZERO_RANGE, LINKAT_FLAG_VALUES,
    MAX_SYMLINK_HOPS, NAME_MAX, O_ACCMODE, O_APPEND, O_CREAT, O_DIRECTORY,
    O_EXCL, O_NOFOLLOW, O_RDWR, O_TRUNC, O_WRONLY, RENAME_ALL_FLAGS,
    RENAME_EXCHANGE, RENAME_NOREPLACE, RENAME_WHITEOUT, SEEK_DATA, SEEK_HOLE,
    UNLINKAT_FLAG_VALUES, UTIME_NOW, UTIME_OMIT,
)
from .xattr_rules import (
    POSIX_ACL_NAMES, XATTR_EXT2_PREFIX, xattr_max_value, xattr_name_errno,
    xattr_ns_ok,
)
from .paths import canon, norm
from .perms import can, sticky_blocks
from .tree import Fd, Tree
from .state import CrashState, Replay
from .image import Arg_lit, _Arg, tree_from_engine_json, tree_from_image
from .shadow import ShadowReplay, shadow_tree
from .syscalls import SysReplay, replay
from ..program import Arg, PUCHAR, PVOID, STRING
