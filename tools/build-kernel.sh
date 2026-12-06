#!/bin/bash
# Build the Asterinas kernel for the Rust engine's direct boot (`-kernel`).
#
# Clones Asterinas at the latest commit (or uses a tree you point it at),
# builds the kernel with `cargo osdk`, and leaves the ELF where the engine's
# `-kernel` expects it. With COVERAGE=1 the kernel is instrumented and
# prints `#### Coverage: <addr> <len>` at exit, which is what the engine's
# `-coverage` reads back through the QEMU monitor.
#
# Usage: bash tools/build-kernel.sh [OUT] [ASTERINAS_DIR]
#   OUT              where to copy the kernel ELF
#                    (default: engine/target/asterinas.elf)
#   ASTERINAS_DIR    an existing checkout to build instead of cloning
#
# Environment:
#   COVERAGE=1       build with coverage instrumentation (default: 1)
#   ASTERINAS_REF    commit/branch to check out after cloning (default: HEAD)
#   VDSO_LIBRARY_DIR directory with Linux vDSO files; cloned when unset
#
# Needs: rustup with the toolchain in Asterinas' rust-toolchain.toml,
# cargo, gcc, make, flex, bison, bc, git. `cargo-osdk` is installed by
# this script if missing. No Nix, no GRUB, no ISO.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="${1:-$ROOT/engine/target/asterinas.elf}"
mkdir -p "$(dirname "$OUT")" && OUT="$(cd "$(dirname "$OUT")" && pwd)/$(basename "$OUT")"

SRC="${2:-${ASTERINAS_DIR:-/root/asterinas}}"
COVERAGE="${COVERAGE:-1}"
PROXY="${ASTERFUZZ_PROXY:-}"

# The build host reaches GitHub and crates.io through one proxy; cargo and
# git both need it. Point ASTERFUZZ_PROXY at it if the default is unreachable.
if [ -n "$PROXY" ]; then
    export HTTPS_PROXY="$PROXY" HTTP_PROXY="$PROXY" ALL_PROXY="$PROXY"
    export https_proxy="$PROXY" http_proxy="$PROXY" all_proxy="$PROXY"
fi

if [ ! -d "$SRC/.git" ] && [ ! -d "$SRC" ]; then
    echo "cloning Asterinas into $SRC" >&2
    git clone --depth 1 https://github.com/asterinas/asterinas.git "$SRC"
fi
cd "$SRC"
if [ -n "${ASTERINAS_REF:-}" ]; then git checkout -q "$ASTERINAS_REF"; fi
echo "Asterinas: $(git rev-parse --short HEAD) $(git log -1 --format=%s | cut -c1-60)" >&2

# The kernel needs Linux's vDSO objects. The Dockerfile clones them from a
# pinned commit; do the same when the directory is not given.
if [ -z "${VDSO_LIBRARY_DIR:-}" ]; then
    VDSO="${VDSO_DIR:-/root/linux_vdso}"
    if [ ! -d "$VDSO/.git" ]; then
        git clone -q https://github.com/asterinas/linux_vdso.git "$VDSO"
    fi
    (cd "$VDSO" && git checkout -q 8af5717)
    export VDSO_LIBRARY_DIR="$VDSO"
fi

# osdk is Asterinas' own build driver; `cargo install` from its source is
# how the Makefile does it (OSDK_LOCAL_DEV=1 avoids a crates.io publish).
if ! command -v cargo-osdk >/dev/null 2>&1; then
    echo "installing cargo-osdk" >&2
    OSDK_LOCAL_DEV=1 cargo install cargo-osdk --path "$SRC/osdk" >/dev/null
fi

# The toolchain is pinned in rust-toolchain.toml; rustup reads it on entry.
cd "$SRC/kernel"
COV_ARG=()
if [ "$COVERAGE" = "1" ]; then COV_ARG=(--coverage); fi
cargo osdk build "${COV_ARG[@]}" \
    --kcmd-args="loglevel=error" --kcmd-args="earlycon" --kcmd-args="console=ttyS0" \
    2>&1 | grep -E '^(error|warning: unused)|Finished' || true
ELF="$SRC/target/osdk/asterinas-osdk-bin.elf"
[ -f "$ELF" ] || { echo "kernel ELF not produced at $ELF" >&2; exit 1; }

mkdir -p "$(dirname "$OUT")"
cp "$ELF" "$OUT"

# The profraw the instrumented kernel emits carries the LLVM version of the
# toolchain that built it, and llvm-profdata refuses any other. Record it
# next to the kernel so the engine can find the matching tools without
# being told: `<kernel>.toolchain` holds the rustup toolchain directory.
TOOLCHAIN="$(rustc --print sysroot 2>/dev/null || true)"
if [ -n "$TOOLCHAIN" ]; then
    printf '%s\n' "$TOOLCHAIN" > "$OUT.toolchain"
fi
echo "$OUT"
