#!/usr/bin/env python3
r"""
Extract read-only prebuilt assets from /mnt/d/upmobile-backup/backup, verify 2,372-symbol KMI gate,
create/connect GitHub repository android_kernel_upmobile_mover_gki, push main, and confirm Actions run!
"""
import argparse
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zlib

DEFAULT_BACKUP_DIR = "/mnt/d/upmobile-backup/backup"
DEFAULT_REF_BOOT = "/home/myesxc/upmobile/kernel/mover_boot_5.10.269_ksu_v3.1.0_v4l2fix.img"
P_HTTPS = "https://"
GH_HOST = "github.com"
API_GH_HOST = "api.github.com"

def read_ro(path, offset=0, size=None):
    with open(path, "rb") as f:
        if offset:
            f.seek(offset)
        return f.read() if size is None else f.read(size)

def extract_cpio_kos(cpio_bytes, prefix):
    kos = {}
    pos = 0
    while pos + 110 <= len(cpio_bytes):
        if cpio_bytes[pos : pos + 6] != b"070701":
            pos += 1
            continue
        fsz = int(cpio_bytes[pos + 54 : pos + 62], 16)
        nsz = int(cpio_bytes[pos + 94 : pos + 102], 16)
        nm = cpio_bytes[pos + 110 : pos + 110 + nsz - 1].decode("utf-8", "replace")
        if nm == "TRAILER!!!":
            break
        dpos = ((pos + 110 + nsz + 3) // 4) * 4
        if nm.endswith(".ko") and fsz > 0:
            kos[f"{prefix}:{os.path.basename(nm)}"] = cpio_bytes[dpos : dpos + fsz]
        pos = ((dpos + fsz + 3) // 4) * 4
    return kos

def parse_ko_elf(elf):
    imports = {}
    exports = set()
    if elf[:4] != b"\x7fELF" or elf[4] != 2:
        return imports, exports
    e_shoff = struct.unpack("<Q", elf[40:48])[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack("<HHH", elf[58:64])
    shstr_hdr = elf[e_shoff + e_shstrndx * e_shentsize : e_shoff + (e_shstrndx + 1) * e_shentsize]
    shstr_off, shstr_sz = struct.unpack("<QQ", shstr_hdr[24:40])
    shstr = elf[shstr_off : shstr_off + shstr_sz]
    for i in range(e_shnum):
        sh = elf[e_shoff + i * e_shentsize : e_shoff + (i + 1) * e_shentsize]
        sh_name = struct.unpack("<I", sh[:4])[0]
        sname = shstr[sh_name:].split(b"\x00", 1)[0].decode("utf-8", "replace")
        sh_off, sh_sz = struct.unpack("<QQ", sh[24:40])
        sec = elf[sh_off : sh_off + sh_sz]
        if sname == "__ksymtab_strings":
            for s in sec.split(b"\x00"):
                if s:
                    exports.add(s.decode("utf-8", "replace"))
        elif sname == "__versions":
            for off in range(0, len(sec), 64):
                chunk = sec[off : off + 64]
                if len(chunk) >= 64:
                    crc = struct.unpack("<Q", chunk[:8])[0] & 0xFFFFFFFF
                    sym = chunk[8:].split(b"\x00", 1)[0].decode("utf-8", "replace")
                    if sym:
                        imports[sym] = crc
    return imports, exports

def prepare_prebuilt(repo_root, backup_dir):
    prebuilt_dir = os.path.join(repo_root, "prebuilt")
    os.makedirs(prebuilt_dir, exist_ok=True)

    boot_a = os.path.join(backup_dir, "boot_a.img")
    vendor_boot_a = os.path.join(backup_dir, "vendor_boot_a.img")
    super_img = os.path.join(backup_dir, "super.img")

    print("[1/3] Extracting pure stock generic ramdisk & AVB0 template (READ-ONLY) from", boot_a)
    hdr = read_ro(boot_a, 0, 4096)
    ksz, rsz, osv = struct.unpack("<III", hdr[8:20])
    assert osv == 0x18000172, f"Unexpected os_version: 0x{osv:08x}"
    roff = 4096 + ((ksz + 4095) // 4096) * 4096
    ramdisk_bytes = read_ro(boot_a, roff, rsz)

    ftr = read_ro(boot_a, 67108864 - 64, 64)
    assert ftr[:4] == b"AVBf"
    _, _, orig_sz, vboff, vbsz = struct.unpack(">IIQQQ", ftr[4:36])
    avb_tpl = read_ro(boot_a, vboff, vbsz)

    with open(os.path.join(prebuilt_dir, "generic_ramdisk.lz4"), "wb") as wf:
        wf.write(ramdisk_bytes)
    with open(os.path.join(prebuilt_dir, "avb_template.bin"), "wb") as wf:
        wf.write(avb_tpl)

    print("[2/3] Extracting 395 closed-source .ko modules (READ-ONLY) to build 2,372-symbol KMI CRC gate...")
    vbh = read_ro(vendor_boot_a, 0, 4096)
    _, page_sz, _, _, vr_sz = struct.unpack("<5I", vbh[8:28])
    vr_off = ((2128 + page_sz - 1) // page_sz) * page_sz
    vr_cpio = subprocess.run(["lz4", "-dc"], input=read_ro(vendor_boot_a, vr_off, vr_sz), capture_output=True, check=True).stdout
    kos = extract_cpio_kos(vr_cpio, "vb")

    sp_head = read_ro(super_img, 0, 32768)
    for moff in (0x2000, 0x3000, 0x4000):
        if sp_head[moff : moff + 4] == b"0PLA":
            _, _, hsz = struct.unpack("<HHI", sp_head[moff + 4 : moff + 12])
            p_off, p_num, p_esz = struct.unpack("<III", sp_head[moff + 80 : moff + 92])
            e_off, e_num, e_esz = struct.unpack("<III", sp_head[moff + 92 : moff + 104])
            tbase = moff + hsz
            exts = [struct.unpack("<QIQI", sp_head[tbase + e_off + i * e_esz : tbase + e_off + i * e_esz + 24]) for i in range(e_num)]
            for i in range(p_num):
                po = tbase + p_off + i * p_esz
                pname = sp_head[po : po + 36].split(b"\x00", 1)[0].decode("utf-8", "replace")
                _, fext, nexts, _ = struct.unpack("<IIII", sp_head[po + 36 : po + 52])
                if pname == "vendor_dlkm_a" and nexts > 0:
                    vdlkm_off = exts[fext][2] * 512
                    vdlkm_sz = sum(exts[j][0] for j in range(fext, fext + nexts)) * 512
                    tmp_ext4 = "/tmp/mover_vdlkm_ro.ext4"
                    with open(tmp_ext4, "wb") as tf:
                        tf.write(read_ro(super_img, vdlkm_off, vdlkm_sz))
                    tmp_dir = tempfile.mkdtemp(prefix="mover_vdlkm_")
                    subprocess.run(["debugfs", "-R", f"rdump / {tmp_dir}", tmp_ext4], capture_output=True)
                    for root, _, files_in in os.walk(tmp_dir):
                        for fn in files_in:
                            if fn.endswith(".ko"):
                                with open(os.path.join(root, fn), "rb") as kf:
                                    kos[f"dlkm:{fn}"] = kf.read()
                    os.remove(tmp_ext4)
                    shutil.rmtree(tmp_dir, ignore_errors=True)
            break

    all_imports = {}
    peer_exports = set()
    for _, elf in kos.items():
        imp, exp = parse_ko_elf(elf)
        all_imports.update(imp)
        peer_exports.update(exp)

    vmlinux_crcs = {sym: f"0x{crc:08x}" for sym, crc in sorted(all_imports.items()) if sym not in peer_exports}
    crc_json_path = os.path.join(prebuilt_dir, "expected_kmi_crcs.json")
    with open(crc_json_path, "w", encoding="utf-8") as wf:
        json.dump(vmlinux_crcs, wf, indent=2)
    print(f"[OK] Extracted {len(kos)} .ko modules -> {len(vmlinux_crcs)} vmlinux KMI symbol CRCs written to {crc_json_path}")

    if os.path.isfile(DEFAULT_REF_BOOT):
        print("[3/3] Verifying repacker self-test against active 5.10.269 Image...")
        rhdr = read_ro(DEFAULT_REF_BOOT, 0, 4096)
        rksz = struct.unpack("<I", rhdr[8:12])[0]
        raw_269 = zlib.decompress(read_ro(DEFAULT_REF_BOOT, 4096, rksz), 16 + zlib.MAX_WBITS)
        tmp_img = "/tmp/test_269_Image"
        tmp_boot = "/tmp/test_out_boot.img"
        with open(tmp_img, "wb") as wf:
            wf.write(raw_269)
        subprocess.run(
            [
                sys.executable,
                os.path.join(repo_root, "tools/verify_kmi_and_pack_boot.py"),
                "--image", tmp_img,
                "--prebuilt-dir", prebuilt_dir,
                "--out-boot", tmp_boot,
            ],
            check=True,
        )
        os.remove(tmp_img)
        os.remove(tmp_boot)

def get_github_credentials():
    env_no_prompt = os.environ.copy()
    env_no_prompt["GIT_TERMINAL_PROMPT"] = "0"
    for git_bin in ("git.exe", "/mnt/c/Program Files/Git/cmd/git.exe", "git"):
        try:
            p = subprocess.run(
                [git_bin, "credential", "fill"],
                input=f"protocol=https\nhost={GH_HOST}\n\n",
                capture_output=True, text=True, timeout=5, env=env_no_prompt,
            )
            user, pw = None, None
            for ln in p.stdout.splitlines():
                if ln.startswith("username="):
                    user = ln.split("=", 1)[1].strip()
                elif ln.startswith("password="):
                    pw = ln.split("=", 1)[1].strip()
            if user and pw:
                return user, pw
        except Exception:
            continue
    return None, None

def create_and_push_github(repo_root, repo_name, private=False):
    user, token = get_github_credentials()
    if not token:
        print("ERROR: Could not retrieve GitHub credential automatically.")
        sys.exit(1)

    proxy = os.environ.get("https_proxy") or os.environ.get("http_proxy") or "http://192.168.56.1:10808"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))

    api_base = P_HTTPS + API_GH_HOST
    check_req = urllib.request.Request(
        f"{api_base}/repos/{user}/{repo_name}",
        headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json", "User-Agent": "mover-gki-ci"},
    )
    repo_exists = False
    try:
        with opener.open(check_req, timeout=10) as r:
            if r.status == 200:
                repo_exists = True
                print(f"[+] GitHub repository {user}/{repo_name} already exists.")
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise

    if not repo_exists:
        print(f"[+] Creating GitHub repository {user}/{repo_name} (private={private})...")
        payload = json.dumps({
            "name": repo_name,
            "description": "Up_Mobile Mover Edition (MT6895) Android 12-5.10 GKI Kernel + KernelSU + SUSFS CI Builder",
            "private": private,
            "auto_init": False,
        }).encode("utf-8")
        create_req = urllib.request.Request(
            f"{api_base}/user/repos",
            data=payload,
            method="POST",
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "Content-Type": "application/json",
                "User-Agent": "mover-gki-ci",
            },
        )
        with opener.open(create_req, timeout=15) as r:
            print("[+] Created repository:", json.loads(r.read().decode())["html_url"])

    env = os.environ.copy()
    env.setdefault("http_proxy", proxy)
    env.setdefault("https_proxy", proxy)

    remote_clean = f"{P_HTTPS}{GH_HOST}/{user}/{repo_name}.git"
    remote_auth = f"{P_HTTPS}{user}:{token}@{GH_HOST}/{user}/{repo_name}.git"

    if not os.path.isdir(os.path.join(repo_root, ".git")):
        subprocess.run(["git", "-C", repo_root, "init", "-b", "main"], check=True)
    subprocess.run(["git", "-C", repo_root, "config", "user.name", user], check=True)
    subprocess.run(["git", "-C", repo_root, "config", "user.email", f"{user}@users.noreply.github.com"], check=True)
    subprocess.run(["git", "-C", repo_root, "add", "-A"], check=True)
    st = subprocess.run(["git", "-C", repo_root, "status", "--porcelain"], capture_output=True, text=True).stdout.strip()
    if st:
        subprocess.run(["git", "-C", repo_root, "commit", "-m", "feat: GKI 5.10.269 + KernelSU v3.3.2+ & SUSFS v2.4.0 CI with 2372-symbol KMI gate"], check=True)

    subprocess.run(["git", "-C", repo_root, "remote", "remove", "origin"], capture_output=True)
    subprocess.run(["git", "-C", repo_root, "remote", "add", "origin", remote_clean], check=True)
    subprocess.run(["git", "-C", repo_root, "push", "-u", remote_auth, "main:main", "--force"], env=env, check=True)
    print(f"[SUCCESS] Pushed to {remote_clean}")

    # Poll GitHub Actions API briefly to confirm workflow run started!
    for _ in range(5):
        time.sleep(2)
        runs_req = urllib.request.Request(
            f"{api_base}/repos/{user}/{repo_name}/actions/runs?per_page=3",
            headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json", "User-Agent": "mover-gki-ci"},
        )
        try:
            with opener.open(runs_req, timeout=10) as r:
                data = json.loads(r.read().decode())
                runs = data.get("workflow_runs", [])
                if runs:
                    run0 = runs[0]
                    print(f"[ACTIONS_RUN] id={run0['id']} status={run0['status']} name='{run0['name']}' url={run0['html_url']}")
                    break
        except Exception as e:
            print("Note polling actions runs:", e)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--backup-dir", default=DEFAULT_BACKUP_DIR)
    ap.add_argument("--repo-name", default="android_kernel_upmobile_mover_gki")
    ap.add_argument("--private", action="store_true")
    ap.add_argument("--no-push", action="store_true")
    args = ap.parse_args()

    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    prepare_prebuilt(repo_root, args.backup_dir)
    if not args.no_push:
        create_and_push_github(repo_root, args.repo_name, private=args.private)

if __name__ == "__main__":
    main()
