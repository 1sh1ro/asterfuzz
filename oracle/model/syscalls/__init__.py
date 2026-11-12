"""The replayer, assembled from the per-family mixins."""

from ..state import Replay
from .base import _BaseOps
from .namespace import _NamespaceOps
from .fd import _FdOps
from .legacy import _LegacyOps
from .io import _IoOps
from .meta import _MetaOps
from .xattr import _XattrOps
from .watch import _WatchOps
from .mount import _MountOps
from .cred import _CredOps
from .sync import _SyncOps


class SysReplay(
    _BaseOps,
    _NamespaceOps,
    _FdOps,
    _LegacyOps,
    _IoOps,
    _MetaOps,
    _XattrOps,
    _WatchOps,
    _MountOps,
    _CredOps,
    _SyncOps):
    """Replays a Program against the model, predicting errno per syscall."""

def replay(prog, base: "Tree | None" = None) -> Replay:
    return SysReplay(prog, base).replay()
