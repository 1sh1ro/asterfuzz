#!/usr/bin/env bash
set -euo pipefail

revision=d0f76a77e8c2ca68bd7d96190b8da09040eab072
tarball="https://codeload.github.com/lkl/linux/tar.gz/$revision"

usage() {
    cat <<'EOF'
Usage: build_lkl.sh [source-directory]
Fetch and build the Linux Kernel Library (LKL) for AsterFuzz's fixed ext2 regression.
It supplies Linux's errno for comparison with Asterinas on the same cases.
The default checkout is ../lkl-linux beside AsterFuzz. LKL_JOBS defaults to 4.
Build progress goes to stderr; stdout contains only the absolute liblkl.so path.
EOF
}

if [[ $# == 1 && ( $1 == --help || $1 == -h ) ]]; then
    usage
    exit 0
fi
if [[ $# -gt 1 ]]; then
    usage >&2
    exit 2
fi
jobs=${LKL_JOBS:-4}
if [[ ! $jobs =~ ^[1-9][0-9]*$ ]]; then
    echo 'LKL_JOBS must be a positive integer.' >&2
    exit 2
fi
repo_dir=$(cd -- "$(dirname -- "$0")/.." && pwd -P)
mkdir -p -- "${1:-$repo_dir/../lkl-linux}"
cd -- "${1:-$repo_dir/../lkl-linux}"
source_dir=$(pwd -P)
exec 9<.
flock -x 9

marker=.asterfuzz-lkl-revision
printf 'Preparing LKL for the fixed Asterinas/Linux ext2 errno comparison.\n' >&2
if [[ -f $marker ]] && existing=$(<"$marker"); then
    if [[ $existing != "$revision" ]]; then
        printf 'Existing checkout is at %s. Choose a new source directory for %s.\n' "$existing" "$revision" >&2
        exit 1
    fi
elif [[ -e .git ]] && head=$(git rev-parse --verify HEAD 2>/dev/null); then
    if [[ $head != "$revision" ]]; then
        printf 'Existing checkout is at %s. Choose a new source directory for %s.\n' "$head" "$revision" >&2
        exit 1
    fi
else
    if [[ -n $(find . -maxdepth 1 -mindepth 1 -print -quit) ]]; then
        printf 'Choose an empty directory or an LKL checkout at %s: %s\n' "$revision" "$source_dir" >&2
        exit 1
    fi
    printf 'Fetching pinned LKL source archive (%s)...\n' "$revision" >&2
    curl -sSfL "$tarball" | tar -zxf - --strip-components=1
    printf '%s\n' "$revision" > "$marker"
fi

# The upstream Makefile names the shared-library target by its absolute path.
library="$source_dir/tools/lkl/lib/liblkl.so"
make -C tools/lkl -j"$jobs" "$library" >&2
python3 - "$library" <<'PY'
import ctypes
import sys

lib = ctypes.CDLL(sys.argv[1])
for symbol in ("lkl_init", "lkl_start_kernel", "lkl_mount_dev", "lkl_syscall"):
    getattr(lib, symbol)
PY
printf '%s\n' "$library"
