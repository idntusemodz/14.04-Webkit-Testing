# Handoff — PhantomHEN 14.04 Jailbreak Changes

**For:** the next AI/engineer picking this up
**Project:** `C:\Users\iDntUseModz\Desktop\PS4_1402_v3` — PS4 browser jailbreak (afterglow kernel exploit, Akatsuki/PhantomHEN theme)
**Date of changes:** 2026-12-09
**Target firmware:** PS4 14.04 (14.02 also supported)

---

## READ THIS FIRST — verification honesty

**These changes have NOT been verified on 14.04 hardware.** No 14.04 console was
available. Everything below is static analysis + JS syntax checking only
(`node --check` on the edited files). The project's own
`README_1404_STATUS.md` states 14.04 has **never** been run on hardware.

**Do not describe this chain as "working" or "100% error-free" until you have:**

1. Booted it on a real 14.04 console, and
2. Seen the HEN beacon print `ALL 2/2 HEN hook sites confirmed ACTIVE`, and
3. Loaded a `.pkg` to confirm fPKG is actually active.

Until all three pass, the correct status is **"fixed as far as static analysis
can reach; hardware run pending."**

---

## Files changed and why

### 1. `afterglow-g.js` — HEN beacon `orig` bytes (false positive fix)

`HEN_HOOK_SITES` is a table of kernel call sites the beacon reads 4 s after the
HEN thread starts, to decide whether HEN actually installed its `e8` (CALL)
hooks. Each entry stores the **original** 5 bytes so the beacon can tell
"unchanged" from "hooked".

The `hook2` original bytes were **arithmetically wrong**:

| FW | Old (wrong) | New (correct) |
|---|---|---|
| 14.02 | `e8 41 34 fe ff` | `e8 41 36 f8 ff` |
| 14.04 | `e8 41 36 fe ff` | `e8 41 36 f8 ff` |

Correct rel32 = target − (site + 5):

- 14.04 hook2: `0x6276b0 − (0x6a406a + 5) = −0x7c9bf` → `41 36 f8 ff`
- 14.02 hook2: `0x627270 − (0x6a3c2a + 5) = −0x7c9bf` → `41 36 f8 ff`

**Why it mattered:** with the wrong bytes, an *untouched* call site failed to
match "orig" and was reported as `HOOKED`. The beacon claimed success before HEN
had done anything. Current table (both FWs now share the same hook2 bytes):

```js
const HEN_HOOK_SITES = {
  "14.02": [
    { rva: 0x06a39f9, orig: [0xe8, 0x72, 0x38, 0xf8, 0xff], label: "mountpfs_hook1" },
    { rva: 0x06a3c2a, orig: [0xe8, 0x41, 0x36, 0xf8, 0xff], label: "mountpfs_hook2" },
  ],
  "14.04": [
    { rva: 0x6a3e39, orig: [0xe8, 0x72, 0x38, 0xf8, 0xff], label: "mountpfs_hook1" },
    { rva: 0x6a406a, orig: [0xe8, 0x41, 0x36, 0xf8, 0xff], label: "mountpfs_hook2" },
  ],
};
```

> ⚠️ Note: this means a **false positive was fixed, but a real positive was not
> yet proven.** A beacon that now reads `UNCHANGED` on 14.04 means HEN did *not*
> initialize — which is the likely outcome until the payload issue below is
> resolved.

### 2. `afterglow-g.js` — padding offset for 14.04 (staging-area fix)

The exploit stages a fake-ops stub and clone/device/queue tables at a fixed
kernel offset ("padding"). `teardown()` hardcoded `0x0b3a300`, but 14.04 needs
`0x0b3a258`. On 14.04 the staging tables therefore landed **0xa8 bytes past**
where `take()` pointed.

Fix: added `padding` to the base `K` table (14.00/14.02 = `0x0b3a300`),
14.04 overrides it via `K_1404.padding = 0x0b3a258`, and `teardown()` now reads:

```js
const pad = (typeof K.padding === "number") ? K.padding : 0x0b3a300;
```

`K_1404` object (verify against `ps4_offsets.js` / afterglow-web):

```js
const K_1404 = {
  anchor:    0x00e6c30,
  swap_rbp:  0x0a81418,
  prison0:   0x0111fa18,
  rootvnode: 0x02136e90,
  padding:   0x0b3a258,
  ghKmem:    0x0466920,
};
```

### 3. `afterglow-g.js` — removed dangerous 14.02→14.04 payload fallback

This was the **most important safety fix**. Both the preflight and the
`loadPayload` call site previously fell back to `hen1402_184.bin` if
`hen1404.bin` was missing/failed on a 14.04 kernel.

**That fallback is now gone.** `hen1402_184.bin` hardcodes **14.02** kernel RVAs;
loading it on 14.04 makes HEN write its hooks at addresses holding unrelated
14.04 code — a guaranteed crash, not a degraded run.

New preflight behaviour on 14.04 with a missing/invalid `hen1404.bin`:

```
[preflight] hen1404.bin is missing -- refusing to load the 14.02 HEN on a 14.04 kernel
[preflight] place a 14.04-built hen1404.bin next to this page; no kernel operations performed
```

and it returns `false` **before any kernel operation**. The payload load site no
longer retries with the 14.02 binary either.

### 4. `jb-g.js` — `FROM_LANDING` referrer guard accepted quick-launch shims

`go.html` / `go-s.html` are deliberate quick-launch shims that redirect straight
to `launch.html`. The referrer guard only accepted `""` and `index.html`, so
these shims tripped the "browser restore" refusal and bounced to `index.html`
instead of launching. Guard now:

```js
return file === "" || file === "index.html" ||
  file === "go.html" || file === "go-s.html";
```

### 5. Version / cache-buster normalisation + branding

All entry pages now use `?v=phantom1404f` consistently, and branding shows 14.04:

- `go.html`: redirect URL → `?v=phantom1404f`
- `go-s.html`: meta-refresh URL + body text → `phantom1404f`
- `launch.js`: `DEST` → `?v=phantom1404f`; status text → "14.02 / 14.04 kernel exploit loaded"
- `launch.html`: subtitle "FW 14.00 · 14.02 · 14.04"; imports `./jb-g.js?v=phantom1404f`
- `index.html`: version line "FW 14.00 · 14.02 · 14.04 | PhantomHEN v1.84"; subtitle updated; loads `matrix.js`/`launch.js` at `?v=phantom1404f`

---

## RESOLVED — `hen1404.bin` rebuilt 2026-12-09

The former blocker (a 293,532-byte binary with **no** 14.04 RVAs and ~7.98 entropy)
has been **rebuilt from source**.

**New `hen1404.bin`:**
- Size: **515,328 bytes**, starts `e9` (jmp rel32) — passes `loadPayload`'s raw check.
- SHA256: `345f559871cde914b8d95c99f823708e9d86f792dcb8141424b14a09911e4d46`
- Built from `yxbxO/ps4-hen` main (genuine `1404.c`/`1404.h`), cross-compiled with
  LLVM/clang 22.1.8 → `x86_64-unknown-freebsd`, linked with `ld.lld`.
- Kpayload (`XDAOLYAP`) embedded at file offset `0x3ad4`; the kpayload is
  firmware-agnostic and selects `offsets_1404` at runtime via `get_offsets_for_fw()`.

**Static verification (PASS):** all 14.04 values are present as LE32 in the binary —

| Symbol | Value | LE32 hits |
|---|---|---|
| `mountpfs_hook1` | `0x006a3e39` | 1 |
| `mountpfs_hook2` | `0x006a406a` | 1 |
| `sceSblPfsSetKeys` | `0x006276b0` | 1 |
| `prison0` | `0x0111fa18` | 14 |
| `rootvnode` | `0x02136e90` | 14 |

The two hook RVAs are exactly what `HEN_HOOK_SITES["14.04"]` watches, so a correct
build must contain them — and it does. All 42 shared offsets match `ps4_offsets.js`
with zero diffs.

The old 293,532-byte file is preserved as `hen1404.bin.orig` (sha256 `0aaccf0b…`)
for reference only; it is a wrong/packed build and must not be served.

**Caveat:** this is **static** verification only. The binary was produced with clang
(not the upstream gcc CI toolchain) and has **never executed on a 14.04 console**.
The remaining proof is a hardware run — see below. Do **not** restore the 14.02
fallback as a "workaround."

---

## Also note (not wired in)

- `patchset-1404.bin` (655 bytes, ends `c3`) is a standalone kernel-mode patch
  stub. It is **NOT used** by the current code path — `afterglow-g.js` uses its
  own in-JS 15-entry `PATCHES` table. Left as-is (documented, not wired in).
- `prepare_hen184.py` fails closed if the 14.02 binary fails
  SHA256/size/`0xe9` checks (expected size 764096, sha256 `3be46ac5…`). It does
  **not** verify `hen1404.bin`. The rebuilt `hen1404.bin` (sha256 `345f5598…`) is
  served as-is; if you want a startup guard for it too, add a size/`0xe9`/hash
  check mirroring `ensure_hen184`.

---

## What the next AI should do to *prove* 14.04 works

1. ~~Obtain/rebuild a genuine 14.04 `hen1404.bin`.~~ **Done 2026-12-09** — see the
   "RESOLVED" section. Re-confirm anytime by scanning the binary for `0x6a3e39` /
   `0x6a406a` / `0x6276b0` as LE32 (each appears once).
2. **Run on a 14.04 console.** Open the printed URL in the PS4 browser.
3. Confirm the log reaches `[9] jailbroken, uid 0`.
4. Wait 4 s; confirm:
   ```
   [hen-beacon] mountpfs_hook1 @ 0x6a3e39 HOOKED …
   [hen-beacon] mountpfs_hook2 @ 0x6a406a HOOKED …
   [hen-beacon] ALL 2/2 HEN hook sites confirmed ACTIVE on 14.04 -- HEN INITIALIZED
   ```
5. **Load a `.pkg`** to confirm fPKG is active — the definitive 100% check.
6. Update `README_1404_STATUS.md` with real log output, replacing "never run".

If the beacon reads `UNCHANGED`, the payload did not initialize → back to step 1.
If the browser crashes before `[1]`, the WebKit gadget offsets are wrong for
14.04 (inherited from 13.52, never verified) — dump `libSceNKWebKit.sprx` and
diff `wk_expm1_builtin` / `wk_CSSFontFace_vtable`.

---

## Quick change inventory (for diff review)

| File | Change |
|---|---|
| `afterglow-g.js` | `HEN_HOOK_SITES` hook2 orig → `e8 41 36 f8 ff` (both FWs) |
| `afterglow-g.js` | added `padding: 0x0b3a300` to base `K`; `K_1404.padding = 0x0b3a258` |
| `afterglow-g.js` | `teardown()` uses `K.padding` instead of hardcoded `0x0b3a300` |
| `afterglow-g.js` | removed 14.02 fallback in preflight **and** payload load (14.04) |
| `jb-g.js` | `FROM_LANDING` accepts `go.html` / `go-s.html` |
| `jb-g.js` | added `?autoprobe=1`: auto-cycles `?mem=1..5` heap profiles on a WebKit primitive miss (see below) |
| `launch.js` | `DEST` adds `autoprobe=1` |
| `go.html`, `go-s.html`, `launch.js`, `launch.html`, `index.html` | `?v=phantom1404f` + 14.04 branding |
| `hen1404.bin` | rebuilt 2026-12-09: 515,328 B, sha256 `345f5598…`, embeds 14.04 offsets + hook RVAs |
| `README_1404_STATUS.md` | documents all fixes + rebuilt hen1404.bin verification |

All edited JS files pass `node --check`. No runtime/hardware test performed.
