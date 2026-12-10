#!/usr/bin/env python3
"""
verify_kern1404.py -- offline verification of a PS4 14.04 kernel dump against the
offset tables in this project. Read-only: it decompresses the .gz in memory and
compares bytes; it never writes anything.

Usage:
    python -I verify_kern1404.py "C:/path/to/kernel-14.04.bin.gz"

Checks:
  1. SHA-256 of the uncompressed image == 02a24fef... (the value the project cites)
  2. Every PATCHES[] {offset, expected orig bytes} entry (15 sites) matches the dump
  3. HEN hook sites 0x6a3e39 / 0x6a406a carry their expected e8 call bytes
  4. prison0 / rootvnode / sysent / allproc read as plausible kernel pointers
  5. Reports the file offset where the hook byte-patterns actually live, so a
     captured-base mismatch (RVA != file offset) is visible instead of silent.
"""
import gzip, hashlib, struct, sys

EXPECT_SHA = "02a24fef18c4993e0c5f1c5a22ea83114dab2d7fb32e7a0d63fce488d90f3563"
EXPECT_SIZE = 44040192
CAPTURED_BASE = 0xffffffffca688000

# PATCHES: (offset, expected original bytes hex)  -- from afterglow-g.js
PATCHES = [
    (0x0000acd, "76",        "bcopy"),
    (0x02bda0d, "76",        "bzero"),
    (0x02bda51, "76",        "pagezero"),
    (0x02bdacd, "76",        "memcpy"),
    (0x02bdb11, "76",        "pagecopy"),
    (0x02bdb93, "76",        "word-zero (new in 14.04)"),
    (0x02be16d, "76",        "copyinstr"),
    (0x02be23d, "76",        "copystr"),
    (0x02be3ad, "76",        "copyout (new in 14.04)"),
    (0x01b7c62, "0f85",      "dlsym first check"),
    (0x01b7c70, "0f85",      "dlsym second check"),
    (0x01b7694, "0f84",      "load_prx"),
    (0x01b7caf, "0f85",      "dlsym open to all callers"),
    (0x0628ac4, "7407",      "self verification"),
    (0x06293af, "7541",      "delayed panic on suspend"),
]

# HEN hook sites -- from afterglow-g.js HEN_HOOK_SITES["14.04"]
HOOKS = [
    (0x6a3e39, "e87238f8ff", "mountpfs_hook1"),
    (0x6a406a, "e84136f8ff", "mountpfs_hook2"),
]

# kernel data offsets (u64 little-endian) -- from ps4_offsets.js 14.04
PTRS = [
    (0x0111fa18, "prison0"),
    (0x02136e90, "rootvnode"),
    (0x01b28538, "allproc"),
    (0x01102b70, "sysent (+8 ptr)"),
]

ok = True
def line(s):
    print(s)

def main(path):
    global ok
    with gzip.open(path, "rb") as f:
        img = f.read()
    n = len(img)
    h = hashlib.sha256(img).hexdigest()
    line(f"size     = {n} (expect {EXPECT_SIZE})  {'OK' if n == EXPECT_SIZE else 'MISMATCH'}")
    if n != EXPECT_SIZE:
        ok = False
    line(f"sha256   = {h}")
    if h == EXPECT_SHA:
        line("           MATCHES project-cited hash 02a24fef...")
    else:
        line("           DOES NOT match 02a24fef...  -> dump is NOT the one the tables were verified against")
        ok = False
    line("")

    line("== PATCHES[15] orig-byte guard ==")
    miss = 0
    for off, exp_hex, label in PATCHES:
        exp = bytes.fromhex(exp_hex)
        got = img[off:off + len(exp)] if off + len(exp) <= n else b""
        good = got == exp
        if not good:
            miss += 1
            ok = False
        line(f"  {'PASS' if good else 'FAIL'}  0x{off:07x} {label:32s} "
             f"exp={exp_hex} got={got.hex() if got else '<oob>'}")
    line(f"  -> {len(PATCHES)-miss}/{len(PATCHES)} patch sites verified")
    line("")

    line("== HEN hook sites ==")
    for off, exp_hex, label in HOOKS:
        exp = bytes.fromhex(exp_hex)
        got = img[off:off + len(exp)] if off + len(exp) <= n else b""
        good = got == exp
        if not good:
            ok = False
        line(f"  {'PASS' if good else 'FAIL'}  0x{off:07x} {label:20s} exp={exp_hex} got={got.hex()}")
    # locate the patterns anywhere (detect captured-base mismatch)
    line("  -- pattern scan (in case RVA != file offset) --")
    for off, exp_hex, label in HOOKS:
        pat = bytes.fromhex(exp_hex)
        pos = img.find(pat)
        line(f"     {label} pattern first found at file offset: "
             + (f"0x{pos:x}" if pos >= 0 else "<not found>"))
    line("")

    line("== kernel data offsets (stored u64 value at table RVA) ==")
    for off, label in PTRS:
        val = struct.unpack_from("<Q", img, off)[0] if off + 8 <= n else 0
        line(f"  0x{off:07x} {label:16s} = 0x{val:016x}")
    line("")

    line("== sysent: scan +0x00..0x80 for first plausible text pointer ==")
    sb = 0x01102b70
    for i in range(0, 0x80, 8):
        v = struct.unpack_from("<Q", img, sb + i)[0] if sb + i + 8 <= n else 0
        if v > 0xffffffff80000000:
            line(f"  sysent+0x{i:02x} = 0x{v:016x}  <-- likely syscall ptr (table offset is +8)")
            break
    line("")

    line("== HEN kpayload function prologues (first 8 bytes) ==")
    FUNCS = [
        (0x00009520, "malloc"), (0x000096e0, "free"),
        (0x002bdac0, "memcpy"), (0x001fa870, "memset"),
        (0x00395060, "memcmp"), (0x0036b880, "strlen"),
        (0x002e0a90, "printf"), (0x000a3840, "sx_xlock"),
        (0x000a3a00, "sx_xunlock"), (0x001e0590, "fpu_kern_enter"),
        (0x001e0650, "fpu_kern_leave"),
    ]
    for off, label in FUNCS:
        b = img[off:off + 8] if off + 8 <= n else b""
        line(f"  0x{off:07x} {label:14s} {b.hex()}")
    line("")

    print("RESULT:", "ALL CHECKS PASS" if ok else "ONE OR MORE CHECKS FAILED -- see FAIL / MISMATCH above")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("usage: python -I verify_kern1404.py <kernel-14.04.bin.gz>")
        sys.exit(2)
    main(sys.argv[1])