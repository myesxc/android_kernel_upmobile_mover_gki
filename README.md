# Up_Mobile Mover Edition (MT6895) — GKI 5.10 + KernelSU + SUSFS CI

Automated GitHub Actions kernel builder for **Up_Mobile Mover Edition** (`Mover_Edition` / `Mover_Edition_EEA`, MediaTek MT6895 / Dimensity 8200).

## Key Architecture & Safety Gates
- **Kernel Baseline**: Official Google Certified GKI `common-android12-5.10-2026-10` (`4df93cf4113d`, `Linux 5.10.269-android12-9`, `CONFIG_LTO_CLANG_FULL=y`, `CONFIG_CFI_CLANG=y`).
- **Root & Root-Hiding**:
  - **KernelSU**: Latest `tiann/KernelSU` (`a142d896` / `v3.3.2-10-ga142d89`, Built-in `CONFIG_KSU=y` with `headers_install` hook so embedded `preinit` runner is compiled in, and static VFS hooks via SUSFS so runtime `.text` patching is removed for `mkp.ko` safety).
  - **SUSFS**: Latest `simonpunk/susfs4ksu` (`gki-android12-5.10` branch, `6f9968f2` / `v2.4.0`).
- **Device-Specific Fix**: C-level null-safe early return in `v4l2_ctrl_request_complete()` (`drivers/media/v4l2-core/v4l2-ctrls.c`) for MediaTek `mtk_aie.ko` multi-camera ISP Request API.
- **2,372-Symbol KMI CRC Gate**: Automatically audits `__ksymtab` / `__kcrctab` of the compiled `Image` against all **2,372** `vmlinux` symbols imported by the device's **395** closed-source `.ko` modules (`mismatch = 0` required before packaging).
- **KeyMint Rollback Lock**: Packs exact 64 MiB (`67,108,864` B) Android Boot Image v4 preserving `os_version = 12.0.0` & `os_patch_level = 2023-02` (`0x18000172`), stock pure generic ramdisk (`1,380,092` B), and salted `AVB0` + `AVBf` footer.
