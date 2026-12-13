# PS4 14.04 Webkit Jailbreak — PhantomHEN / Akatsuki

**Target:** PS4 Firmware 14.04 (also supports 14.00, 14.02)  
**Method:** Browser-based WebKit exploit → afterglow kernel exploit → GoldHEN / PS4-HEN  
**Status:** WebKit userland stage works; kernel escalation still open (see [research/](research/))

---

## What this is

A browser-delivered PS4 jailbreak based on the **Akatsuki v3** / **PhantomHEN** framework, targeting firmware 14.04. The exploit chain:

1. Navigate to the hosted URL in the PS4 browser
2. WebKit UAF exploit establishes read/write primitive
3. Afterglow kernel exploit applies 15 kernel patches → uid 0 / jailbroken
4. `hen1404.bin` payload installs HEN hooks for fPKG support

---

## Files

| File | Purpose |
|---|---|
| `index.html` / `go.html` / `go-s.html` | Entry pages (use `go.html` for quick launch) |
| `launch.html` / `launch.js` | Exploit launcher |
| `jb-g.js` | WebKit exploit chain (UAF → R/W primitive) |
| `afterglow-g.js` | Kernel exploit + HEN payload loader |
| `ps4_offsets.js` | Kernel offsets for all supported FWs (11.00–14.04) |
| `hen1404.bin` | PS4-HEN payload built for 14.04 (515,328 bytes) |
| `hen1402_184.bin` | PS4-HEN payload for 14.02 (do NOT use on 14.04) |
| `core.js` / `int64.js` / `mem.js` | Exploit primitives |
| `matrix.js` / `style.css` | UI |
| `serve.py` | Local HTTP server for testing |
| `research/` | Kernel escalation research, findings and probe write-ups (see below) |
| `probe/` | **p16 capability probe** — open on the PS4 browser (no PC needed) |

---

## Running it

```
python serve.py
```

Then on the PS4 (14.04), open the browser and navigate to `http://<your-pc-ip>:8000/go.html`.

Alternatively run `START_HEN_1402_EXPERIMENTAL.bat` if present — it starts the server and prints the URL.

---

## Expected console output (success)

```
Akatsuki KERNEL PORT v4: FW 14.04
[7b] kernel patch preflight PASS (14.04-verified): 15 original, 0 already matching
[8]  15 of 15 kernel patches in place
[9]  jailbroken, uid 0
[p]  Attempting ps4-hen raw payload (hen1404.bin) for fw 14.04
[hen-beacon] mountpfs_hook1 @ 0x6a3e39 HOOKED
[hen-beacon] mountpfs_hook2 @ 0x6a406a HOOKED
[hen-beacon] ALL 2/2 HEN hook sites confirmed ACTIVE on 14.04 -- HEN INITIALIZED
```

---

## 14.04 fixes applied (2026-12-09)

| Fix | File | Detail |
|---|---|---|
| HEN beacon false positive | `afterglow-g.js` | hook2 `orig` bytes corrected to `e8 41 36 f8 ff` |
| Padding offset | `afterglow-g.js` | 14.04 needs `0x0b3a258`, not `0x0b3a300` |
| Dangerous 14.02 fallback | `afterglow-g.js` | Removed — 14.02 HEN must never load on 14.04 |
| Quick-launch shims | `jb-g.js` | `go.html` / `go-s.html` now accepted by referrer guard |
| Cache-buster | all entry pages | Normalised to `?v=phantom1404f` |

Kernel offsets verified against mansoor0x/ps4-ps5-kernel-exploitation:
- `swap_rbp` / stack pivot: `0x0a81418` ✓
- `padding` (executable): `0x0b3a258` ✓
- `prison0`: `0x0111fa18` ✓

---

## Kernel offsets (14.04)

```js
anchor:    0x00e6c30
swap_rbp:  0x0a81418
prison0:   0x0111fa18
rootvnode: 0x02136e90
padding:   0x0b3a258
```

Full offset table in `ps4_offsets.js` (FW 11.00–14.04).

---

## hen1404.bin provenance

- Size: **515,328 bytes**
- SHA256: `345f559871cde914b8d95c99f823708e9d86f792dcb8141424b14a09911e4d46`
- Built from `yxbxO/ps4-hen` (main, genuine `1404.c`/`1404.h`)
- Contains: `mountpfs_hook1 @ 0x6a3e39`, `mountpfs_hook2 @ 0x6a406a`, `sceSblPfsSetKeys @ 0x6276b0`

---

## Status

| Check | Result |
|---|---|
| JS syntax (`node --check`) | ✅ All 4 files pass |
| 14.04 kernel offsets | ✅ Dump-verified (sha256:02a24fef) |
| `hen1404.bin` hook RVAs | ✅ Both present as LE32 |
| Referrer guard fix | ✅ |
| Hardware run on 14.04 | ⏳ Pending |
| Kernel escalation lane mapped | ✅ 2026-12-12 (see `research/`) |

See `HANDOFF.md` and `README_1404_STATUS.md` for full technical details and failure triage.

---

## Kernel escalation research (2026-12-12)

The WebKit userland stage (UAF → arbitrary read/write) is byte-identical to
14.02 and works. The **kernel escalation is the open problem**. The research
folder records every lane that was tested against the decrypted 14.04 kernel
and a hardware panic corpus.

Headline results:

| Lane | Verdict |
|---|---|
| `apm_clone` UAF (the 14.02 chain) | ❌ handler deleted in 14.04 |
| `/dev/dce` AIO race (CumHen "glycerin") | ❌ structurally dead (read completes on submit, delete only reaps completed) |
| `/dev/dce` + `/dev/dipsw` kqueue | ❌ EINVAL for every filter |
| kevent/knote UAF (Peabl) | ❌ no reachable device with a working kqfilter |
| AIO multi-wait mode-0 | ❌ patched |
| `ffs_mount` overflow / CVE-2026-49415 / umtx | ❌ not portable |
| `/dev/dce` ioctl `0x80088209` (knote) | ❌ hardcoded `return 0`; callee is a knlist drop |
| `/dev/dce` ioctl `0xc0588212` | ❌ clean handle table — no double free (p15) |
| **`/dev/dce` ioctl `0xc0308203`** | ⏳ **38 ungated flip sub-commands — p16 probe shipped** |

Key structural fact: 14.04 enforces a **provenance gate** at syscall entry,
keyed on `PT_DYNAMIC`. Dynamic SELFs (the WebKit content process) are gated;
static SELFs are not. Any browser-lane bug must therefore be reachable from a
dynamic process.

Start with:

- **[probe/](probe/)** — the live p16 probe. Open on the PS4 browser:
  `https://idntusemodz.github.io/14.04-Webkit-Testing/probe/`
- [research/README.md](research/README.md) — index + executive summary
- [research/SESSION_2026-12-12_SUMMARY.md](research/SESSION_2026-12-12_SUMMARY.md) — session narrative
- [research/FINDING_1404_dce_ioctl.md](research/FINDING_1404_dce_ioctl.md) — p14 verdict + the create/destroy table
- [research/FINDING_1404_dce_flip.md](research/FINDING_1404_dce_flip.md) — the 38-command flip table
- [research/PROBE_p16_flip_census.md](research/PROBE_p16_flip_census.md) — the open probe
- [research/findings/](research/findings/) — individual write-ups

---

## References

- [mansoor0x/ps4-ps5-kernel-exploitation](https://github.com/mansoor0x/ps4-ps5-kernel-exploitation) — kernel exploitation methodology, confirms 14.04 offsets
- [yxbxO/ps4-hen](https://github.com/yxbxO/ps4-hen) — HEN source (hen1404.bin built from this)
