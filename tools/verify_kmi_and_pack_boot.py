#!/usr/bin/env python3
"""
Strict KMI Symbol CRC Gate (2,372 symbols across 395 closed-source MT6895 .ko modules)
& 64 MiB Android Boot Image v4 + Salted AVB0 / AVBf Repacker for Up_Mobile Mover Edition.
"""
import argparse
import gzip
import hashlib
import io
import json
import os
import re
import struct
import sys

BOOT_PARTITION_SIZE = 67108864  # Exact 64 MiB
PAGE_SIZE = 4096
EXPECTED_OS_VERSION_RAW = 0x18000172  # os_version=12.0.0, os_patch_level=2023-02 (KeyMint rollback lock)
EXPECTED_RAMDISK_LEN = 1380092

def extract_image_kcrctab(img_bytes, expected_crcs):
    cand_offsets = []
    pos = 0
    while True:
        idx = img_bytes.find(b"module_layout\x00", pos)
        if idx < 0:
            break
        if idx == 0 or img_bytes[idx - 1] == 0:
            cand_offsets.append(idx)
        pos = idx + 1

    ksym_entry_pos = None
    for off in range(0, len(img_bytes) - 24, 4):
        name_rel = struct.unpack("<i", img_bytes[off + 4 : off + 8])[0]
        if (off + 4 + name_rel) in cand_offsets:
            n2_rel = struct.unpack("<i", img_bytes[off + 16 : off + 20])[0]
            t2 = off + 16 + n2_rel
            if 0 <= t2 < len(img_bytes) - 64 and re.match(rb"^[A-Za-z_][A-Za-z0-9_]{1,60}\x00", img_bytes[t2 : t2 + 64]):
                ksym_entry_pos = off
                break

    if ksym_entry_pos is None:
        raise RuntimeError("Could not locate __ksymtab PREL32 table in compiled Image!")

    start = ksym_entry_pos
    while start >= 12:
        rel = struct.unpack("<i", img_bytes[start - 8 : start - 4])[0]
        t = (start - 8) + rel
        if 0 <= t < len(img_bytes) - 64 and re.match(rb"^[A-Za-z_][A-Za-z0-9_]{1,63}\x00", img_bytes[t : t + 64]):
            start -= 12
        else:
            break

    syms = []
    cur = start
    while cur + 12 <= len(img_bytes):
        rel = struct.unpack("<i", img_bytes[cur + 4 : cur + 8])[0]
        t = cur + 4 + rel
        if 0 <= t < len(img_bytes) - 64:
            m = re.match(rb"^([A-Za-z_][A-Za-z0-9_]{1,63})\x00", img_bytes[t : t + 64])
            if m:
                syms.append(m.group(1).decode("ascii"))
                cur += 12
                continue
        break

    ml_crc = int(expected_crcs["module_layout"], 16) & 0xFFFFFFFF
    ml_idx = syms.index("module_layout")
    needle = struct.pack("<I", ml_crc)
    spos = cur
    while True:
        cpos = img_bytes.find(needle, spos)
        if cpos < 0:
            raise RuntimeError("Could not locate __kcrctab matching module_layout CRC in compiled Image!")
        crc_start = cpos - ml_idx * 4
        if 0 <= crc_start and crc_start + len(syms) * 4 <= len(img_bytes):
            ok = 0
            for probe in ("printk", "__kmalloc", "kfree", "mutex_lock", "filp_open"):
                if probe in syms and probe in expected_crcs:
                    p_idx = syms.index(probe)
                    val = struct.unpack("<I", img_bytes[crc_start + p_idx * 4 : crc_start + p_idx * 4 + 4])[0]
                    if val == (int(expected_crcs[probe], 16) & 0xFFFFFFFF):
                        ok += 1
            if ok >= 3:
                return {s: struct.unpack("<I", img_bytes[crc_start + i * 4 : crc_start + i * 4 + 4])[0] for i, s in enumerate(syms)}, start, crc_start
        spos = cpos + 4

def patch_avb0_block(avb_template, body_bytes):
    if avb_template[:4] != b"AVB0":
        raise ValueError("Invalid AVB0 template magic")
    avb = bytearray(avb_template)
    auth_sz, aux_sz, alg = struct.unpack(">QQI", avb[12:32])
    desc_off, desc_sz = struct.unpack(">QQ", avb[96:112])
    pos = 256 + auth_sz + desc_off
    tag, nbytes = struct.unpack(">QQ", avb[pos : pos + 16])
    if tag != 2:
        raise ValueError(f"Expected AvbHashDescriptor (tag=2), got tag={tag}")
    bstart = pos + 16
    plen, slen, dlen = struct.unpack(">III", avb[bstart + 40 : bstart + 52])
    salt_off = bstart + 116 + plen
    digest_off = salt_off + slen
    salt = bytes(avb[salt_off : salt_off + slen])
    new_digest = hashlib.sha256(salt + body_bytes).digest()
    if len(new_digest) != dlen:
        raise ValueError("Digest length mismatch")
    struct.pack_into(">Q", avb, bstart, len(body_bytes))
    avb[digest_off : digest_off + dlen] = new_digest
    return bytes(avb), salt.hex(), new_digest.hex()

def build_avbf_footer(orig_img_sz, vbmeta_off, vbmeta_sz):
    ftr = bytearray(64)
    ftr[0:4] = b"AVBf"
    struct.pack_into(">IIQQQ", ftr, 4, 1, 0, orig_img_sz, vbmeta_off, vbmeta_sz)
    return bytes(ftr)

def align_up(x, a=PAGE_SIZE):
    return ((x + a - 1) // a) * a

def self_check(prebuilt_dir):
    crc_p = os.path.join(prebuilt_dir, "expected_kmi_crcs.json")
    ram_p = os.path.join(prebuilt_dir, "generic_ramdisk.lz4")
    avb_p = os.path.join(prebuilt_dir, "avb_template.bin")
    for p in (crc_p, ram_p, avb_p):
        if not os.path.isfile(p):
            raise FileNotFoundError(f"Missing required prebuilt asset: {p}")
    with open(crc_p, "r", encoding="utf-8") as f:
        crcs = json.load(f)
    ram_sz = os.path.getsize(ram_p)
    avb_sz = os.path.getsize(avb_p)
    with open(avb_p, "rb") as f:
        avb = f.read()
    assert len(crcs) >= 2300, f"Unexpected KMI CRC count: {len(crcs)}"
    assert ram_sz == EXPECTED_RAMDISK_LEN, f"Unexpected generic_ramdisk.lz4 size: {ram_sz}"
    assert avb[:4] == b"AVB0" and avb_sz == 1664, f"Unexpected avb_template.bin ({avb_sz} B)"
    print(f"[OK] Pre-flight check passed: {len(crcs)} KMI symbol CRCs, pure generic ramdisk ({ram_sz} B), AVB0 template ({avb_sz} B).")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-check", metavar="PREBUILT_DIR", help="Verify prebuilt assets only")
    ap.add_argument("--image", help="Path to uncompressed compiled arm64 Image")
    ap.add_argument("--prebuilt-dir", help="Path to prebuilt/ directory")
    ap.add_argument("--out-boot", help="Output 64 MiB boot.img path")
    ap.add_argument("--out-gz", help="Output Image.gz path")
    ap.add_argument("--out-report", help="Output KMI CRC audit report path")
    args = ap.parse_args()

    if args.self_check:
        self_check(args.self_check)
        return

    self_check(args.prebuilt_dir)
    with open(os.path.join(args.prebuilt_dir, "expected_kmi_crcs.json"), "r", encoding="utf-8") as f:
        expected_crcs = json.load(f)
    with open(args.image, "rb") as f:
        raw_img = f.read()

    m_banner = re.search(rb"Linux version 5\.[0-9]+[^\x00\n]+", raw_img)
    banner = m_banner.group(0).decode("utf-8", "replace") if m_banner else "UNKNOWN"
    print("[+] Compiled Image banner:", banner)

    kcrctab, ksym_off, kcrc_off = extract_image_kcrctab(raw_img, expected_crcs)
    missing = []
    mismatched = []
    for sym, exp_hex in sorted(expected_crcs.items()):
        exp_val = int(exp_hex, 16) & 0xFFFFFFFF
        if sym not in kcrctab:
            missing.append(sym)
        elif kcrctab[sym] != exp_val:
            mismatched.append((sym, hex(exp_val), hex(kcrctab[sym])))

    report_lines = [
        "Up_Mobile Mover Edition (MT6895) — KMI Symbol CRC & Boot v4 Packaging Audit",
        "===========================================================================",
        f"Kernel Banner        : {banner}",
        f"Uncompressed Image   : {len(raw_img)} bytes ({len(raw_img)/1048576:.2f} MiB)",
        f"Exported Symbols     : {len(kcrctab)} (__ksymtab @ 0x{ksym_off:x}, __kcrctab @ 0x{kcrc_off:x})",
        f"Required Vendor KMI  : {len(expected_crcs)} symbols (from 395 closed-source .ko modules)",
        f"Matched Symbols      : {len(expected_crcs) - len(missing) - len(mismatched)} / {len(expected_crcs)}",
        f"Missing Symbols      : {len(missing)}",
        f"Mismatched CRCs      : {len(mismatched)}",
    ]

    if missing or mismatched:
        for s in missing[:30]:
            report_lines.append(f"  [MISSING] {s}")
        for s, e, g in mismatched[:30]:
            report_lines.append(f"  [MISMATCH] {s}: expected={e}, got={g}")
        rep = "\n".join(report_lines) + "\n"
        print(rep, file=sys.stderr)
        if args.out_report:
            with open(args.out_report, "w", encoding="utf-8") as wf:
                wf.write(rep)
        sys.exit(2)

    print(f"[OK] 100% KMI CRC match: {len(expected_crcs)}/{len(expected_crcs)} symbols verified (0 missing, 0 mismatch)!")

    gz_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, compresslevel=9, mtime=0) as gz:
        gz.write(raw_img)
    k_gz = bytearray(gz_buf.getvalue())
    k_gz[9] = 0x03
    k_gz = bytes(k_gz)
    if args.out_gz:
        with open(args.out_gz, "wb") as wf:
            wf.write(k_gz)

    with open(os.path.join(args.prebuilt_dir, "generic_ramdisk.lz4"), "rb") as f:
        ramdisk = f.read()
    with open(os.path.join(args.prebuilt_dir, "avb_template.bin"), "rb") as f:
        avb_tpl = f.read()

    hdr = bytearray(PAGE_SIZE)
    hdr[0:8] = b"ANDROID!"
    struct.pack_into("<IIII", hdr, 8, len(k_gz), len(ramdisk), EXPECTED_OS_VERSION_RAW, 1584)
    struct.pack_into("<II", hdr, 40, 4, 0)
    struct.pack_into("<I", hdr, 48 + 1536, 0)

    body = io.BytesIO()
    body.write(hdr)
    body.write(k_gz)
    body.write(b"\x00" * (align_up(len(k_gz)) - len(k_gz)))
    body.write(ramdisk)
    body.write(b"\x00" * (align_up(len(ramdisk)) - len(ramdisk)))
    body_bytes = body.getvalue()
    orig_img_sz = len(body_bytes)

    avb_block, salt_hex, digest_hex = patch_avb0_block(avb_tpl, body_bytes)
    avb_padded = avb_block + b"\x00" * (align_up(len(avb_block)) - len(avb_block))
    if orig_img_sz + len(avb_padded) + 64 > BOOT_PARTITION_SIZE:
        raise RuntimeError(f"Boot image exceeds 64 MiB ({orig_img_sz} B)!")

    footer = build_avbf_footer(orig_img_sz, orig_img_sz, len(avb_block))

    full_img = bytearray(BOOT_PARTITION_SIZE)
    full_img[0:orig_img_sz] = body_bytes
    full_img[orig_img_sz : orig_img_sz + len(avb_block)] = avb_block
    full_img[BOOT_PARTITION_SIZE - 64 : BOOT_PARTITION_SIZE] = footer

    with open(args.out_boot, "wb") as wf:
        wf.write(full_img)
    boot_sha = hashlib.sha256(full_img).hexdigest()

    report_lines.extend([
        f"Gzipped Kernel Size  : {len(k_gz)} bytes ({len(k_gz)/1048576:.2f} MiB)",
        f"Pure Generic Ramdisk : {len(ramdisk)} bytes",
        f"KeyMint Header Lock  : 0x{EXPECTED_OS_VERSION_RAW:08x} (os_version=12.0.0, patch=2023-02)",
        f"AVB0 Salt            : {salt_hex}",
        f"AVB0 Salted SHA-256  : {digest_hex}",
        f"AVBf orig_img_sz     : {orig_img_sz} bytes",
        f"Output Boot Image    : {os.path.basename(args.out_boot)} ({len(full_img)} bytes)",
        f"Output Boot SHA-256  : {boot_sha}",
        "Result               : PASS (Ready for fastboot flash boot_a)",
    ])
    rep = "\n".join(report_lines) + "\n"
    print(rep)
    if args.out_report:
        with open(args.out_report, "w", encoding="utf-8") as wf:
            wf.write(rep)

if __name__ == "__main__":
    main()
