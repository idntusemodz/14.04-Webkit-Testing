# FINDING 1404 — Sploitus / hit2345 Peabl is our own WIP fork, not a working exploit

Date: 2026-12-12

Source: https://sploitus.com/exploit?id=8296D9FD-3B8E-5902-AA96-B6E29F78B44E
Repo:   https://github.com/hit2345/Peabl

## What the listing is

Auto-generated summary of `hit2345/Peabl`, which is a **fork of our own lineage**.
Its README credits literally read:

> Afterglow exploit chain — well0nez
> Kernel offset research — yxbxO
> 14.04 port — iDntUseModz / PhantomHEN

## It does NOT work — its own status table says so

| Stage | Status (from README) |
|---|---|
| WebKit UAF (Math.expm1) | PASS |
| Kernel read primitive | PASS |
| Kernel patch preflight | PASS (14.04 tables) |
| **dipsw spray / UAF** | **in progress** |
| **uid 0 + RWX mmap** | **pending** |

The kernel escalation — the only missing piece — is explicitly unfinished.

## sp_hx_krw.js / sp_hx_tables.js are dead code

- `sp_hx_krw.js` line 1: `import { hxBridge } from "./hx_kevent.js";`
- `hx_kevent.js` **does not exist** in the repo (404 on raw fetch) and does not
  exist locally.
- Nothing loads them: not in `launch.html`, not in `jb-g.js`. They are not in
  any `<script>` / import graph.
- `sp_hx_tables.js` is just `HX1400_TABLES` (the P/PG/PGL/PGN/PGW/PKB gadget +
  patch-blob table) — the same HX1400 data we already have.

So the two "new" files the listing advertises are a stub + a data table.

## The one genuinely new idea: kevent/knote UAF — and it is CLOSED

Peabl's `afterglow-g.js` (73 KB) is a *different, more evolved* kernel stage than
our local copy: it has a `_kqDevice` device probe and a `KNOTE_SIZES = [96,104,112]`
knote-size rotation spraying `EV_ADD` kevents on pipes. Its own comment admits
the guesswork:

> knote size is unknown without a dump. Rotate through 96/104/112 each attempt.

Decisive kernel + hardware evidence that this cannot work in the WebKit sandbox:

1. **Sandbox `/dev` census** (seed-voll.txt, devprobe):
   ```
   dev /dev/dce   fd=9
   dev /dev/dipsw fd=9
   dev /dev/apm   open=NO e=2/2      <- ENOENT, apm not even present
   ... all other 24 nodes: open=NO e=2/2
   devprobe: open=2/26 mit kqfilter=2
   ```
   Only `dce` and `dipsw` open. The 11 devices that *do* have real kqfilters
   (`apm bpf bt mbus mbus_av pltauth0/1 zlib ctrlp hmd_cmd`) are **all ENOENT**
   in the sandbox.

2. **`dce` and `dipsw` kqfilter return an error for every filter**:
   ```
   dev /dev/dce   kqfilter=-16,-17,-19,-20,-21,-22
   dev /dev/dipsw kqfilter=-16,-17,-19,-20,-21,-22
   ```
   No knote is ever created ⇒ nothing to free ⇒ no knote UAF.

3. **`dce` `d_kqfilter` disasm** (`0xffffffffcab95d70`) confirms it:
   ```
   cmp word ptr [rsi+0x38], -0xd   ; only EVFILT_USER-ish path
   jne .ret
   call 0xffffffffca76ea00         ; (best case) knlist_add
   .ret: mov eax, 0x16             ; EINVAL — ALWAYS
         ret
   ```
   It returns EINVAL unconditionally.

## Verdict

Peabl adds no capability. The knote/kevent lane is closed in the browser sandbox
for the same reason glycerin is: no reachable device exposes a working kqfilter,
and the only two openable nodes reject every filter. Confirms the earlier
`FINDING_1404_bonk_dce_closed.md` conclusion.
