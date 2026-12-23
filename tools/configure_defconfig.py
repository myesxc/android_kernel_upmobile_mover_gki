#!/usr/bin/env python3
import argparse
import os
import re

DESIRED_CONFIGS = [
    ("CONFIG_KSU", "y"),
    ("CONFIG_KSU_DEBUG", "n"),
    ("CONFIG_KSU_SUSFS", "y"),
    ("CONFIG_KSU_SUSFS_SUS_PATH", "y"),
    ("CONFIG_KSU_SUSFS_SUS_MOUNT", "y"),
    ("CONFIG_KSU_SUSFS_SUS_KSTAT", "y"),
    ("CONFIG_KSU_SUSFS_SPOOF_UNAME", "y"),
    ("CONFIG_KSU_SUSFS_ENABLE_LOG", "y"),
    ("CONFIG_KSU_SUSFS_HIDE_KSU_SUSFS_SYMBOLS", "y"),
    ("CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG", "y"),
    ("CONFIG_KSU_SUSFS_OPEN_REDIRECT", "y"),
    ("CONFIG_KSU_SUSFS_SUS_MAP", "y"),
    ("CONFIG_KSU_SUSFS_PRIORITY_UID_FILTER", "y"),
    ("CONFIG_KSU_SUSFS_SUS_OVERLAYFS", "y"),
    ("CONFIG_KSU_SUSFS_TRY_UMOUNT", "y"),
    ("CONFIG_KSU_SUSFS_AUTO_ADD_SUS_KSU_DEFAULT_MOUNT", "y"),
    ("CONFIG_KSU_SUSFS_AUTO_ADD_SUS_BIND_MOUNT", "y"),
    ("CONFIG_KSU_SUSFS_AUTO_ADD_TRY_UMOUNT_FOR_BIND_MOUNT", "y"),
    ("CONFIG_KSU_SUSFS_SUS_SU", "n"),
]

HEADERS_INSTALL_HOOK = 'POST_DEFCONFIG_CMDS="(cd ${KERNEL_DIR} && make \\"${TOOL_ARGS[@]}\\" O=${OUT_DIR} \\"${MAKE_ARGS[@]}\\" headers_install)"'

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--defconfig", required=True)
    ap.add_argument("--ksu-kconfig", required=True)
    ap.add_argument("--build-config", required=True)
    ap.add_argument("--setlocalversion", required=True)
    args = ap.parse_args()

    with open(args.ksu_kconfig, "r", encoding="utf-8") as f:
        kcfg_txt = f.read()
    valid_syms = {"CONFIG_" + m.group(1) for m in re.finditer(r"^\s*config\s+([A-Z0-9_]+)", kcfg_txt, flags=re.M)}
    print("[+] Valid KSU/SUSFS Kconfig options found:", sorted(valid_syms))

    with open(args.defconfig, "r", encoding="utf-8") as f:
        def_lines = f.read().splitlines()

    filtered = [ln for ln in def_lines if not any(ln.startswith(k + "=") or ln == f"# {k} is not set" for k, _ in DESIRED_CONFIGS)]
    added = []
    for k, v in DESIRED_CONFIGS:
        if k in valid_syms:
            if v == "n":
                filtered.append(f"# {k} is not set")
            else:
                filtered.append(f"{k}={v}")
            added.append(f"{k}={v}")

    with open(args.defconfig, "w", encoding="utf-8") as f:
        f.write("\n".join(filtered) + "\n")
    print("[+] Appended to gki_defconfig:", added)

    if os.path.isfile(args.build_config):
        with open(args.build_config, "r", encoding="utf-8") as f:
            bc = f.read()
        if "POST_DEFCONFIG_CMDS=" in bc:
            bc_new = re.sub(r"POST_DEFCONFIG_CMDS=.*", lambda _: HEADERS_INSTALL_HOOK, bc)
        else:
            bc_new = bc.rstrip() + "\n" + HEADERS_INSTALL_HOOK + "\n"
        with open(args.build_config, "w", encoding="utf-8") as f:
            f.write(bc_new)
        print("[+] Configured POST_DEFCONFIG_CMDS -> headers_install in", args.build_config)

    if os.path.isfile(args.setlocalversion):
        with open(args.setlocalversion, "r", encoding="utf-8") as f:
            slv = f.read()
        slv_new = slv.replace("printf '%s' -dirty", "true")
        slv_new = slv_new.replace('res="$res-dirty"', "true")
        with open(args.setlocalversion, "w", encoding="utf-8") as f:
            f.write(slv_new)
        print("[+] Cleaned -dirty suffix in", args.setlocalversion)

if __name__ == "__main__":
    main()
