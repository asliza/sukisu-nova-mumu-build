#!/usr/bin/env bash
set -euo pipefail

# Build SukiSU Nova LKM + SUSFS guard LKM + static ksu_susfs for MuMu x86_64.
# Run on Linux (or GitHub Actions ubuntu-latest). Requires: python3, make, gcc,
# flex, bison, bc, libssl-dev, libelf-dev, lz4, curl, git, strip, kmod.

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK_DIR="${WORK_DIR:-$REPO_ROOT/work}"
OUT_DIR="${OUT_DIR:-$REPO_ROOT/out}"
DL_DIR="${DL_DIR:-$WORK_DIR/downloads}"
mkdir -p "$WORK_DIR" "$DL_DIR" "$OUT_DIR"

NOVA_COMMIT="4d2be92086794b33afad813e7e032dab99a97623"
NOVA_TAR_URL="https://codeload.github.com/SukiSU-Nova/SukiSU-Nova/tar.gz/${NOVA_COMMIT}"
RELEASE_BASE="https://github.com/SukiSU-Nova/SukiSU-Nova/releases/download/v3.0.0"
SUSFS_LKM_URL="https://github.com/inforcqb/susfs4ksu-for-lkm.git"
SUSFS_LKM_COMMIT="761b93083afd846858257221453bf306465042a3"
SUSFS_BINS_URL="https://github.com/sidex15/susfs4ksu-binaries.git"
SUSFS_BINS_COMMIT="14b577368caf43c84577918f5d8ba6cae56c8d63"
KERNEL_TAG="android14-6.1-2024-08_r1"
KERNEL_TAR_URL="https://android.googlesource.com/kernel/common/+archive/refs/tags/${KERNEL_TAG}.tar.gz"
# MuMu's bzImage uses concatenated LZ4 legacy blocks. lz4 1.10's CLI fails to
# decode them, so build the patch tool from pinned lz4 1.9.4 sources instead of
# trusting whatever lz4 happens to be preinstalled on the runner.
LZ4_VER="1.9.4"
LZ4_TAR_URL="https://github.com/lz4/lz4/releases/download/v${LZ4_VER}/lz4-${LZ4_VER}.tar.gz"
LZ4_TAR_SHA256="0b0e3aa07c8c063ddf40b082bdf7e37a1562bda40a0ff5272957f3e987e0e54b"

KSUD_SHA256="1cb3bfa072ac9943da8696a3752e18fe31b1350746100ca1fb677b5f3338b083"
KSUINIT_SHA256="cc87fb5b80b58a7b975598908dd3d10dfecf53cadaca33531e1c65fdbd889f91"
APK_SHA256="d0916d8ac9ee9c154baf05aa0f124025b1eb42fe435c15096db8a2233974db21"
STOCK_SHA256="f132e5bfc6f1a7ad87508df250a09219460cc7a9addf47aad6b0ca52531e8496"

fetch() {
    local name="$1" url="$2" sha="${3:-}"
    if [[ ! -s "$DL_DIR/$name" ]]; then
        echo "[download] $name <- $url"
        curl -fL --retry 3 --retry-delay 2 -o "$DL_DIR/$name.part" "$url"
        mv "$DL_DIR/$name.part" "$DL_DIR/$name"
    fi
    if [[ -n "$sha" ]]; then
        echo "$sha  $DL_DIR/$name" | sha256sum -c -
    fi
}

fetch_repo() {
    local dir="$1" url="$2" commit="$3"
    if [[ ! -d "$dir/.git" ]]; then
        rm -rf "$dir"
        git init -q "$dir"
        git -C "$dir" remote add origin "$url"
    fi
    if [[ "$(git -C "$dir" rev-parse HEAD 2>/dev/null || true)" != "$commit" ]]; then
        if ! git -C "$dir" fetch -q --depth 1 origin "$commit"; then
            git -C "$dir" fetch -q origin '+refs/heads/*:refs/remotes/origin/*'
        fi
        git -C "$dir" checkout -q --detach "$commit"
    fi
    test "$(git -C "$dir" rev-parse HEAD)" = "$commit"
}

echo "=== [0/6] Fetching pinned inputs ==="
echo "$STOCK_SHA256  $REPO_ROOT/stock/kernel.stock" | sha256sum -c -
fetch "SukiSU-Nova-${NOVA_COMMIT}.tar.gz" "$NOVA_TAR_URL"
fetch "ksud-x86_64-linux-android" "$RELEASE_BASE/ksud-x86_64-linux-android" "$KSUD_SHA256"
fetch "ksuinit-x86_64" "$RELEASE_BASE/ksuinit-x86_64" "$KSUINIT_SHA256"
fetch "SukiSU_Nova_v3.0.0_35000-x86_64-release.apk" "$RELEASE_BASE/SukiSU_Nova_v3.0.0_35000-x86_64-release.apk" "$APK_SHA256"
fetch "${KERNEL_TAG}.tar.gz" "$KERNEL_TAR_URL"
fetch_repo "$WORK_DIR/susfs4ksu-for-lkm" "$SUSFS_LKM_URL" "$SUSFS_LKM_COMMIT"
fetch_repo "$WORK_DIR/susfs4ksu-binaries" "$SUSFS_BINS_URL" "$SUSFS_BINS_COMMIT"
fetch "lz4-${LZ4_VER}.tar.gz" "$LZ4_TAR_URL" "$LZ4_TAR_SHA256"
LZ4_DIR="$WORK_DIR/lz4-${LZ4_VER}"
if [[ ! -x "$LZ4_DIR/programs/lz4" ]]; then
    rm -rf "$LZ4_DIR"
    tar -xzf "$DL_DIR/lz4-${LZ4_VER}.tar.gz" -C "$WORK_DIR"
    make -C "$LZ4_DIR" -j"$(nproc)" lz4
fi
export PATH="$LZ4_DIR/programs:$PATH"
echo "Using $(command -v lz4): $(lz4 --version 2>&1)"
lz4 --version 2>&1 | grep -q "v${LZ4_VER}" || { echo "ERROR: expected pinned lz4 ${LZ4_VER}" >&2; exit 1; }

echo "=== [1/6] Patching MuMu kernel & extracting vmlinux ABI metadata ==="
python3 "$REPO_ROOT/scripts/kernel/patch_mumu_kernel.py" \
    "$REPO_ROOT/stock/kernel.stock" "$OUT_DIR/kernel.patched" \
    --dump-vmlinux "$WORK_DIR/vmlinux.stock"
python3 "$REPO_ROOT/scripts/kernel/extract_vmlinux_meta.py" \
    "$WORK_DIR/vmlinux.stock" \
    --symvers "$WORK_DIR/Module.symvers" \
    --kallsyms "$WORK_DIR/decoded_kallsyms.txt"
python3 "$REPO_ROOT/scripts/kernel/make_kernel_patch.py" \
    "$REPO_ROOT/stock/kernel.stock" "$OUT_DIR/kernel.patched" "$OUT_DIR/kernel.kpatch"

echo "=== [2/6] Preparing ${KERNEL_TAG} GKI x86_64 module build tree ==="
GKI_DIR="$WORK_DIR/gki"
if [[ ! -f "$GKI_DIR/.prepared_mumu" ]]; then
    rm -rf "$GKI_DIR" "$WORK_DIR/gki_extract"
    mkdir -p "$WORK_DIR/gki_extract"
    tar -xzf "$DL_DIR/${KERNEL_TAG}.tar.gz" -C "$WORK_DIR/gki_extract"
    if [[ -f "$WORK_DIR/gki_extract/Makefile" ]]; then
        GKI_SRC="$WORK_DIR/gki_extract"
    elif [[ -f "$WORK_DIR/gki_extract/common/Makefile" ]]; then
        GKI_SRC="$WORK_DIR/gki_extract/common"
    else
        GKI_MK="$(find "$WORK_DIR/gki_extract" -maxdepth 4 -name Makefile -print -quit)"
        [[ -n "$GKI_MK" ]] || { echo "GKI Makefile not found after extraction"; exit 1; }
        GKI_SRC="$(dirname "$GKI_MK")"
    fi
    echo "GKI source root: $GKI_SRC"
    mv "$GKI_SRC" "$GKI_DIR"
    rm -rf "$WORK_DIR/gki_extract"
    cp "$REPO_ROOT/stock/config.txt" "$GKI_DIR/.config"
    sed -i 's/^CONFIG_CC_IS_CLANG=y/# CONFIG_CC_IS_CLANG is not set/' "$GKI_DIR/.config"
    make -C "$GKI_DIR" ARCH=x86_64 olddefconfig
    make -C "$GKI_DIR" ARCH=x86_64 -j"$(nproc)" modules_prepare
    GENHDR="$GKI_DIR/scripts/selinux/genheaders/genheaders"
    if [[ ! -x "$GENHDR" ]]; then
        make -C "$GKI_DIR" ARCH=x86_64 scripts
    fi
    "$GENHDR" "$GKI_DIR/security/selinux/flask.h" "$GKI_DIR/security/selinux/av_permissions.h"
    touch "$GKI_DIR/.prepared_mumu"
fi
echo "GKI kernelrelease: $(cat "$GKI_DIR/include/config/kernel.release" 2>/dev/null || true)"

echo "=== [2b/6] Applying MuMu 24-byte task_struct vendor reservation ==="
python3 - "$GKI_DIR/include/linux/sched.h" <<'PY'
from pathlib import Path
import sys

p = Path(sys.argv[1])
s = p.read_text()
if "ksu_mumu_vendor_reservation" not in s:
    old = """#ifdef CONFIG_IO_URING
\tstruct io_uring_task\t\t*io_uring;
#endif

\t/* Namespaces: */
\tstruct nsproxy\t\t\t*nsproxy;"""
    new = """#ifdef CONFIG_IO_URING
\tstruct io_uring_task\t\t*io_uring;
#endif

\t/*
\t * MuMu's shipping 6.1.90-perf+ kernel has an opaque 24-byte vendor
\t * reservation between io_uring and nsproxy. The ACK source tree does
\t * not contain it, so fields from nsproxy onward (signal, sighand,
\t * seccomp, ...) would otherwise be 24 bytes too early.
\t */
\tu8 ksu_mumu_vendor_reservation[24];

\t/* Namespaces: */
\tstruct nsproxy\t\t\t*nsproxy;"""
    if old not in s:
        raise SystemExit("ERROR: sched.h anchor not found; refusing to guess layout")
    p.write_text(s.replace(old, new, 1))
    print("Inserted 24-byte vendor reservation into GKI task_struct")
else:
    print("24-byte vendor reservation already present")
PY
cp "$WORK_DIR/Module.symvers" "$GKI_DIR/Module.symvers"

echo "=== [3/6] Building hardened SukiSU Nova LKM ==="
NOVA_SRC="$WORK_DIR/nova_src"
rm -rf "$NOVA_SRC"
mkdir -p "$NOVA_SRC"
tar -xzf "$DL_DIR/SukiSU-Nova-${NOVA_COMMIT}.tar.gz" -C "$NOVA_SRC" --strip-components=1
python3 "$REPO_ROOT/scripts/build/harden_nova.py" "$NOVA_SRC/kernel"
python3 - "$NOVA_SRC/kernel/core/init.c" <<'PY'
from pathlib import Path
import sys

p = Path(sys.argv[1])
s = p.read_text()
needle = "#include <linux/random.h>\n"
if "MuMu task_struct ABI" not in s:
    if needle not in s:
        raise SystemExit("ERROR: init.c include anchor not found")
    checks = """#include <linux/random.h>

/* MuMu Android 15 x86_64 audited task_struct ABI (ACK + 24-byte vendor reservation). */
_Static_assert(sizeof(struct task_struct) == 8256, "MuMu task_struct ABI: size mismatch");
_Static_assert(__builtin_offsetof(struct task_struct, signal) == 0x858, "MuMu task_struct ABI: signal offset mismatch");
_Static_assert(__builtin_offsetof(struct task_struct, sighand) == 0x860, "MuMu task_struct ABI: sighand offset mismatch");
_Static_assert(__builtin_offsetof(struct task_struct, seccomp) == 0x8c8, "MuMu task_struct ABI: seccomp offset mismatch");
_Static_assert(__builtin_offsetof(struct task_struct, seccomp.filter) == 0x8d0, "MuMu task_struct ABI: seccomp.filter offset mismatch");
"""
    p.write_text(s.replace(needle, checks, 1))
PY
cp "$WORK_DIR/Module.symvers" "$NOVA_SRC/kernel/Module.symvers"
make -C "$GKI_DIR" M="$NOVA_SRC/kernel" ARCH=x86_64 KBUILD_MODPOST_WARN=1 \
    CONFIG_KSU=m CONFIG_KSU_DEBUG=n CONFIG_KSU_X86_PATCH_SYSCALL_DISPATCHER=y \
    KSU_RELEASE_VER=3.0.0 RELEASE_COMMITS=4004 KSU_VERSION=35000 \
    KSU_VERSION_FULL=v3.0.0-4d2be92@main \
    modules -j"$(nproc)" 2>&1 | tee "$OUT_DIR/nova_build.log"
strip --strip-debug "$NOVA_SRC/kernel/kernelsu.ko" -o "$OUT_DIR/kernelsu.ko"

echo "=== [4/6] Building x86_64 SUSFS guard LKM & static ksu_susfs ==="
SUSFS_WORK="$WORK_DIR/susfs_x86_64"
rm -rf "$SUSFS_WORK"
cp -a "$WORK_DIR/susfs4ksu-for-lkm/kernel" "$SUSFS_WORK"
python3 "$REPO_ROOT/scripts/build/port_susfs_x86_64.py" "$SUSFS_WORK"
cp "$WORK_DIR/Module.symvers" "$SUSFS_WORK/Module.symvers"
make -C "$GKI_DIR" M="$SUSFS_WORK" ARCH=x86_64 KBUILD_MODPOST_WARN=1 \
    modules -j"$(nproc)" 2>&1 | tee "$OUT_DIR/susfs_build.log"
strip --strip-debug "$SUSFS_WORK/susfs_guard_lkm.ko" -o "$OUT_DIR/susfs_guard_lkm.ko"

make -C "$WORK_DIR/susfs4ksu-binaries" CC=gcc TARGET= SYSROOT= \
    CFLAGS="-Os -Iinclude -Dst_atimensec=st_atim.tv_nsec -Dst_mtimensec=st_mtim.tv_nsec -Dst_ctimensec=st_ctim.tv_nsec -Wall -Wextra -Wno-unused-parameter" \
    OUT=ksu_susfs_x86_64
strip "$WORK_DIR/susfs4ksu-binaries/ksu_susfs_x86_64" -o "$OUT_DIR/ksu_susfs"

echo "=== [5/6] Copying userspace payload & APK ==="
install -m 0755 "$DL_DIR/ksud-x86_64-linux-android" "$OUT_DIR/ksud"
install -m 0755 "$DL_DIR/ksuinit-x86_64" "$OUT_DIR/ksuinit"
install -m 0644 "$DL_DIR/SukiSU_Nova_v3.0.0_35000-x86_64-release.apk" "$OUT_DIR/SukiSU_Nova.apk"
install -m 0755 "$REPO_ROOT/payload/boot.sh" "$OUT_DIR/boot.sh"
install -m 0644 "$REPO_ROOT/payload/ksu-emulator.rc" "$OUT_DIR/ksu-emulator.rc"

echo "=== [6/6] Verifying outputs ==="
{
    echo "Nova commit: $NOVA_COMMIT"
    echo "SUSFS LKM commit: $SUSFS_LKM_COMMIT"
    echo "SUSFS bins commit: $SUSFS_BINS_COMMIT"
    echo "Kernel tag: $KERNEL_TAG"
    echo "Kernel release: $(cat "$GKI_DIR/include/config/kernel.release" 2>/dev/null || true)"
    echo
    echo "--- kernelsu.ko ---"
    modinfo "$OUT_DIR/kernelsu.ko" || true
    echo
    echo "--- susfs_guard_lkm.ko ---"
    modinfo "$OUT_DIR/susfs_guard_lkm.ko" || true
    echo
    echo "--- file types ---"
    file "$OUT_DIR/ksu_susfs" "$OUT_DIR/ksud" "$OUT_DIR/kernelsu.ko" "$OUT_DIR/susfs_guard_lkm.ko" || true
    echo
    echo "--- sha256 ---"
    (cd "$OUT_DIR" && sha256sum kernelsu.ko susfs_guard_lkm.ko ksu_susfs ksud ksuinit SukiSU_Nova.apk kernel.patched kernel.kpatch)
} | tee "$OUT_DIR/build-info.txt"

NOVA_VERMAGIC="$(modinfo -F vermagic "$OUT_DIR/kernelsu.ko")"
SUSFS_VERMAGIC="$(modinfo -F vermagic "$OUT_DIR/susfs_guard_lkm.ko")"
echo "kernelsu.ko vermagic: $NOVA_VERMAGIC"
echo "susfs_guard_lkm.ko vermagic: $SUSFS_VERMAGIC"
if [[ "$NOVA_VERMAGIC" != "6.1.90-perf+"* || "$SUSFS_VERMAGIC" != "6.1.90-perf+"* ]]; then
    echo "ERROR: vermagic mismatch (expected 6.1.90-perf+ ...)" >&2
    exit 1
fi
echo "Build complete. Outputs in $OUT_DIR"
ls -lh "$OUT_DIR"
