#!/usr/bin/env python3
"""Fetch and verify the official PS4-HEN main-184 file before serving anything.

This script NEVER executes HEN or the PS4 exploit. An existing invalid file is
left untouched (not used), and a failed download is never installed.
"""
import hashlib
import os
from pathlib import Path
import sys
import urllib.request

OFFICIAL_RELEASE = 'https://github.com/Scene-Collective/ps4-hen/releases/tag/pre-release-main-184'
OFFICIAL_ASSET = 'https://github.com/Scene-Collective/ps4-hen/releases/download/pre-release-main-184/hen.bin'
EXPECTED_SHA256 = '3be46ac549ce044354809d096b0368f88ad5c54e8495a6b59b276380ba284a62'
EXPECTED_SIZE = 764096
DEST = Path(__file__).resolve().parent / 'hen1402_184.bin'

def validate(data):
    return len(data) == EXPECTED_SIZE and hashlib.sha256(data).hexdigest() == EXPECTED_SHA256 and data[:1] == b'\xe9'

def explain_manual_download():
    print('')
    print('MANUAL FIX (on the Windows PC):')
    print('  1. Open: ' + OFFICIAL_RELEASE)
    print('  2. Under Assets download hen.bin (from release pre-release-main-184).')
    print('  3. Rename it to hen1402_184.bin and put it here:')
    print('     ' + str(DEST))
    print('  4. Re-run START_HEN_1402_EXPERIMENTAL.bat.')
    print('  Expected size: 764096 bytes (PhantomHEN build)')
    print('  Expected SHA-256: ' + EXPECTED_SHA256)
    print('  Use the PhantomHEN hen1402_184.bin from this project.')
    print('')

def ensure_hen184(allow_download=True):
    if DEST.is_file():
        raw=DEST.read_bytes()
        if validate(raw):
            print('[PASS] Official 14.02 HEN184 verified on disk: ' + DEST.name)
            return True
        print('[FAIL] Found hen1402_184.bin, but its size, SHA-256 or format is incorrect.')
        print('  Found size: ' + str(len(raw)))
        print('  Found SHA-256: ' + hashlib.sha256(raw).hexdigest())
        explain_manual_download()
        return False
    print('[INFO] hen1402_184.bin is missing; the Lite ZIP intentionally does not contain it.')
    explain_manual_download()
    return False
    if not allow_download or os.environ.get('AKATSUKI_SKIP_DOWNLOAD') == '1':
        return False
    print('[INFO] Downloading the official HEN184 asset from GitHub...')
    try:
        req=urllib.request.Request(OFFICIAL_ASSET,headers={
            'User-Agent':'Mozilla/5.0 (compatible; AkatsukiHEN184-VerifiedAsset/2.0)',
            'Accept':'application/octet-stream',
        })
        with urllib.request.urlopen(req,timeout=30) as response:
            raw=response.read(EXPECTED_SIZE+1)
    except Exception as exc:
        print('[FAIL] Official GitHub download failed: ' + str(exc))
        explain_manual_download()
        return False
    if not validate(raw):
        print('[FAIL] Download did NOT match the official HEN184 digest. File was NOT saved.')
        print('  Downloaded size: '+str(len(raw)))
        print('  Downloaded SHA-256: '+hashlib.sha256(raw).hexdigest())
        explain_manual_download()
        return False
    temp=DEST.with_name('hen1402_184.bin.tmp')
    try:
        temp.write_bytes(raw)
        temp.replace(DEST)
    finally:
        if temp.exists(): temp.unlink()
    print('[PASS] Downloaded, installed and SHA-256 verified '+str(DEST))
    return True

# ── 14.04 HEN (locally rebuilt, no upstream digest to pin) ─────────────────────
# hen1404.bin is built from yxbxO/ps4-hen (1404.c) and is not an official release
# asset, so we cannot pin a SHA-256. Instead we do a structural sanity check:
# raw-payload entry (0xe9) and the presence of the two mountpfs hook RVAs the
# beacon watches. This is NON-FATAL — a mismatch only warns; it never blocks the
# server, because the user may deliberately swap in a different 14.04 build.
HEN1404 = Path(__file__).resolve().parent / 'hen1404.bin'
HEN1404_SIZE = 515328
HEN1404_SHA256 = '345f559871cde914b8d95c99f823708e9d86f792dcb8141424b14a09911e4d46'
HOOK1_LE32 = (0x006a3e39).to_bytes(4, 'little')
HOOK2_LE32 = (0x006a406a).to_bytes(4, 'little')

def verify_hen1404(verbose=True):
    """Non-fatal structural check of the 14.04 HEN payload. Returns a status str."""
    if not HEN1404.is_file():
        if verbose:
            print('[WARN] hen1404.bin missing; 14.04 runs will stop at preflight.')
        return 'missing'
    raw = HEN1404.read_bytes()
    problems = []
    if raw[:1] != b'\xe9':
        problems.append('entry byte is not 0xe9')
    if HOOK1_LE32 not in raw:
        problems.append('mountpfs_hook1 0x6a3e39 not found')
    if HOOK2_LE32 not in raw:
        problems.append('mountpfs_hook2 0x6a406a not found')
    digest = hashlib.sha256(raw).hexdigest()
    if verbose:
        print('[INFO] hen1404.bin: %d bytes, sha256 %s' % (len(raw), digest))
        if digest == HEN1404_SHA256:
            print('[PASS] hen1404.bin matches the known 2026-12-09 build.')
        else:
            print('[INFO] hen1404.bin differs from the known build (custom rebuild?).')
        if problems:
            print('[WARN] hen1404.bin structural check: ' + '; '.join(problems))
        else:
            print('[PASS] hen1404.bin structure OK (e9 entry + 14.04 hook RVAs present).')
    return 'ok' if not problems else 'warn'

if __name__=='__main__':
    ok = ensure_hen184()
    verify_hen1404()
    sys.exit(0 if ok else 2)
