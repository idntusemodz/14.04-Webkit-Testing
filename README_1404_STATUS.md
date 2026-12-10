# PS4 14.04 Jailbreak — Status & Run Notes

**Date:** 2026-12-06 (updated 2026-12-09)  
**Base:** Akatsuki v3 (afterglow kernel exploit, browser delivery)  
**Target firmware:** 14.04

---

## What is confirmed

| Component | Status | Evidence |
|---|---|---|
| WebKit exploit chain (UAF → R/W primitive) | WORKING on 14.02 | 20+ hardware log entries |
| Kernel exploit (Afterglow, 15-site patch) | WORKING on 14.02 | All log entries reach `[9] uid 0` |
| Kernel offset table for 14.04 | DUMP-VERIFIED | `ps4_offsets.js` comment, 2026-12-04 against sha256:02a24fef |
| HEN hook-site offsets for 14.04 | DUMP-VERIFIED | 8 hook sites confirmed `e8 CALL` instructions in dump |
| `patchset-1404.bin` (655 bytes, ends `c3`) | Present | In folder |
| `hen1404.bin` (515,328 bytes, starts `e9`) | Rebuilt 2026-12-09, statically verified, hardware-unverified | Contains all 14.04 offsets + hook RVAs; see provenance below |
| HEN beacon | ADDED 2026-12-06 | Reads hook sites 4s after thread start |

---

## Fixes applied 2026-12-09

| Fix | File | Detail |
|---|---|---|
| HEN beacon false positive | `afterglow-g.js` | `HEN_HOOK_SITES` hook2 `orig` bytes were wrong (`e8 41 34 fe ff` / `e8 41 36 fe ff`). Correct rel32 for both FWs is `e8 41 36 f8 ff` (`-0x7c9bf`). Old table made an untouched call site read as "changed", so the beacon reported HOOKED before HEN did anything. |
| Padding offset mismatch | `afterglow-g.js` | `teardown()` hardcoded `0x0b3a300`; 14.04 needs `0x0b3a258`. Added `padding` to the base `K` table and made `teardown()` use `K.padding`. On 14.04 the stub/clone tables previously landed 0xa8 bytes off. |
| Quick-launch shims bounced to home | `jb-g.js` | `FROM_LANDING` referrer guard rejected `go.html` / `go-s.html`, so those shims redirected to `index.html` instead of launching. Guard now accepts them. |
| Version / cache-buster drift | `go.html`, `go-s.html`, `launch.js`, `launch.html`, `index.html` | Normalised all to `?v=phantom1404f`; added 14.04 to launch/index branding. |
| Dangerous 14.02 fallback on 14.04 | `afterglow-g.js` | **Removed.** Preflight and `loadPayload` no longer fall back to `hen1402_184.bin` on a 14.04 kernel. That binary hardcodes 14.02 RVAs and would write HEN hooks into unrelated 14.04 code — a guaranteed crash. 14.04 now stops before touching the kernel if `hen1404.bin` is absent/invalid. |

---

## What is NOT confirmed

| Gap | Detail |
|---|---|
| **14.04 never run on hardware** | Zero log entries for 14.04. The 14.04 path is new code. |
| **WebKit offsets unverified for 14.04** | Inherited from 13.52 table, stable across 11.50–13.52. 14.04 not independently checked. |
| **`.text` patch RVAs for 14.04** | `SceShellCore`/`SceShellUI` userland addresses from `ps4_offsets.js` come from yxbxO/ps4-hen@0c44032. Not in kernel dump, not independently verified. |
| **HEN initializes on either FW** | Thread starts (rc=0) but initialization was never confirmed. The new HEN beacon (added 2026-12-06) will confirm this on the next run. |

---

## hen1404.bin provenance (rebuilt 2026-12-09)

`hen1404.bin` in this folder is a **freshly rebuilt** firmware-agnostic HEN:  
- Size: **515,328 bytes**  
- SHA256: `345f559871cde914b8d95c99f823708e9d86f792dcb8141424b14a09911e4d46`  
- Format: raw payload (starts with `e9`, jmp rel32), installer stub with embedded `XDAOLYAP` kpayload at file offset `0x3ad4` (15060)

**Source & build:** `yxbxO/ps4-hen` (main, contains genuine `1404.c`/`1404.h`), cross-compiled on Windows with LLVM/clang 22.1.8 targeting `x86_64-unknown-freebsd`, linked with `ld.lld`. The kpayload is firmware-agnostic: it carries every offset table (4.74 → 14.04) and selects the correct one at runtime via `get_offsets_for_fw()`. Case `1404` → `offsets_1404`.

### Binary verification 2026-12-09 (PASS — static)

All 14.04 values present as little-endian 32-bit constants in the built binary:

| Symbol | Value | LE32 hits |
|---|---|---|
| `mountpfs_hook1` | `0x006a3e39` | 1 |
| `mountpfs_hook2` | `0x006a406a` | 1 |
| `sceSblPfsSetKeys` | `0x006276b0` | 1 |
| `prison0` | `0x0111fa18` | 14 |
| `rootvnode` | `0x02136e90` | 14 |

The two hook RVAs (`0x6a3e39`, `0x6a406a`) are exactly the ones `HEN_HOOK_SITES["14.04"]` reads in the beacon — a correct build must contain them, and it does. Every shared offset (42 of 42) matches `ps4_offsets.js` with zero diffs.

The previous 293,532-byte file (sha256 `0aaccf0b…`, backed up as `hen1404.bin.orig`) had **no** 14.04 RVAs in cleartext and ~7.98 entropy — it was a wrong/packed build and could never have hooked 14.04. It is retained only for reference.

**Status:** statically verified. **Not yet run on 14.04 hardware** — the only proof is a console run showing the beacon reach `2/2 HOOKED` and a `.pkg` load.

**Do NOT substitute `hen1402_184.bin` for 14.04** — its hooks are 14.02 addresses and will corrupt 14.04 code. The code refuses that substitution.

---

## How to run on 14.04 hardware

1. Close any existing Akatsuki server windows (port 8000 must be free).
2. Run `START_HEN_1402_EXPERIMENTAL.bat` — it will auto-download and verify HEN binaries.
3. On the PS4 (14.04 firmware), open the browser and navigate to the printed URL.
4. The exploit log will show on-screen. Expected successful sequence:
   ```
   Akatsuki KERNEL PORT v4: FW 14.04 — K offsets + PATCHES + BOOTSTRAP from afterglow-web (VERIFIED)
   [7b] kernel patch preflight PASS (14.04-verified): 15 original, 0 already matching
   [8]  15 of 15 kernel patches in place
   [9]  jailbroken, uid 0
   [10] kernel interface is live -- N handles held open
   handles defused -- this page may close
   [p]  Attempting ps4-hen raw payload (hen1404.bin) for fw 14.04
   [p]  HEN thread created; waiting 4s then reading hook sites for verification
   ... (4 second pause) ...
   [hen-beacon] mountpfs_hook1 @ 0x6a3e39 HOOKED (got=e8XXXXXXXX) -- HEN active at this site
   [hen-beacon] mountpfs_hook2 @ 0x6a406a HOOKED (got=e8XXXXXXXX) -- HEN active at this site
   [hen-beacon] ALL 2/2 HEN hook sites confirmed ACTIVE on 14.04 -- HEN INITIALIZED
   ```

---

## Failure modes and triage

| Symptom | Likely cause | Fix |
|---|---|---|
| Browser crashes or tab closes at `[core]` / before `[1]` | WebKit gadget offset wrong for 14.04 | Dump `libSceNKWebKit.sprx` from console, verify `wk_expm1_builtin` and `wk_CSSFontFace_vtable` |
| Reaches `[7b]` but `kernel signature mismatch` | Kernel patch RVA wrong for this 14.04 build | Confirm kernel dump sha256 matches `02a24fef` |
| `[preflight] hen1404.bin is missing -- refusing to load the 14.02 HEN` | `hen1404.bin` not served/valid | Put a genuine 14.04-built `hen1404.bin` next to the page. Do **not** substitute the 14.02 binary. |
| `[hen-beacon] UNCHANGED` on both hook sites | `hen1404.bin` did not initialize | Check `hen1404.bin` was built for 14.04 offsets; rebuild from yxbxO/ps4-hen `1404.c`. Do **not** fall back to `hen1402_184.bin`. |
| `[hen-beacon] UNREADABLE` | Kernel interface lost after teardown | Bug — k object should survive teardown; file an issue |
| Console freezes after `[8]` | Patch RVA hit live code at wrong point | Reboot; check `PATCHES` table against 14.04 kernel binary |
| `[core] NORMAL-CLONE-MISS` on every manual try | WebKit heap groom missing for this console's heap state | Automatic with `?autoprobe=1` (now on by default from the landing page); see below |

### Autoprobe (`?autoprobe=1`)

A `normal-clone-miss` (and the other `[core]` groom misses) is a heap lottery,
**not** a wrong `wk_*` offset — the miss fires before `PRIMITIVE-OK`, so no
kernel offset is even consulted. The groom either lands or it doesn't for a
given heap layout. `?autoprobe=1` walks the `?mem` heap profiles **1 → 5**
automatically on such a miss, reloading onto the next profile so the user does
not have to retry by hand. It only retries a failure that actually reached the
WebKit primitive and did not clear it; a preflight refusal or a failure *after*
the primitive is **not** reloaded (the kernel may already be modified). The
ladder index lives in `sessionStorage["jb1404-autoprobe-mem"]` and is cleared on
primitive success and when the ladder is exhausted (mem=5), after which the
normal retry notice appears. On reload the autoprobe URL strips any `?g=`
overrides so the profile sizes actually take effect.

---

## Next steps to reach 100%

1. **Run on 14.04 hardware once** — the HEN beacon will confirm initialization or identify the failure point.
2. **If WebKit fails:** dump `libSceNKWebKit.sprx` from a 14.04 console and diff gadget addresses. Update `ps4_offsets.js` with verified 14.04-specific `wk_*` entries.
3. **If HEN beacon shows UNCHANGED:** the rebuilt `hen1404.bin` already contains the correct 14.04 RVAs (see provenance), so the failure would point to a runtime issue (kpayload load, jmp target, or the clang-vs-gcc build difference) rather than a wrong offset table. Disassemble around the `e9` entry and the `XDAOLYAP` kpayload, or rebuild with the upstream gcc CI toolchain.
4. **Once beacon shows HOOKED:** load a debug package (`.pkg`) to confirm fPKG is active — that is the definitive 100% confirmation.
