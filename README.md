# SukiSU Nova for MuMuPlayer x86_64 (Windows)

GitHub Actions build pipeline for the **xiaomi** MuMu VM (Android 15, x86_64, kernel 6.1.90-perf+).

It produces:

- `kernel.patched` — stock MuMu kernel with the built-in `kernelsu_init` norc gate bypassed and 2026 banner timestamps normalized
- `kernel.kpatch` — compact delta from stock kernel to patched kernel
- `kernelsu.ko` — SukiSU Nova v3.0.0 LKM built against the stock kernel ABI, with x86_64 MuMu hardening (stays permissive on host, SELinux spoof for apps, reboot syscall-table hook incl. ia32, restricted info/safemode/install magic)
- `susfs_guard_lkm.ko` — SUSFS LKM guard ported to x86_64
- `ksu_susfs` — static x86_64 userspace SUSFS tool
- `ksud`, `ksuinit` — pinned SukiSU Nova v3.0.0 release assets
- `SukiSU_Nova.apk` — pinned SukiSU Nova Manager APK
- `boot.sh`, `ksu-emulator.rc` — MuMu late-load boot trigger payload

All upstream inputs are pinned by commit or SHA-256 in `scripts/build/build.sh`.
