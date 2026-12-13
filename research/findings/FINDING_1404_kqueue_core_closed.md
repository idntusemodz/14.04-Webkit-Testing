# PS4 14.04 — kqueue / kevent core lane is CLOSED

Date: 2026-12-13
Status: **DECISIVE NEGATIVE** — closes the `kern_event.c` core audit as an
Option-B source for the 14.04 kernel escalation.

## TL;DR

After the apm cdev lane closed (`FINDING_1404_apm_cdevpriv_closed.md`), the last
device-free kqueue idea was: maybe the bug lives in the kqueue/kevent *core*
(`kern_event.c`), not in a device. That is now audited and closed:

- The 14.04 `kern_event.c` cluster (`0xffffffffca76c330`–`0xffffffffca770df0`,
  link VA `0xffffffff822e4330`–`0xffffffff822e8df0`) is **stock FreeBSD 9.x
  code**, decoded function-by-function against the 9.3 source.
- 14.02 and 14.04 place the whole cluster at **the same link VAs** (delta +0 in
  `addr_map_1402_1404.txt`). A raw byte diff of the cluster shows only
  relink-time RIP-displacement noise (548 single/double-byte runs, every one a
  relative-offset high byte) — **the logic is identical in both firmwares**.
  Any core bug here therefore *does* port with a fixed delta. The problem is not
  portability; it is that no core bug gives the primitive we need.
- The only pre-9.3 core kqueue UAF that is known and present in both is the
  **vnode-filter lifetime bug** (FreeBSD r255880, fixed 2013-09-26, i.e. *after*
  the PS4's 9.0 base). Its reclaimed object is a whole `struct vnode`, not a
  small sprayable chunk, so it cannot feed afterglow's
  `setsockopt(IPV6_RTHDR)` reclaim. **Impractical.**
- The fd-close / kevent-register race (modern PR 293382 class) is also present
  but needs two threads and produces a `kn_fp`/`kn_id` *mismatch*, not a
  controllable free. **Not a primitive.**

## 1. What was decoded

Full prologue/string/call table for the 73 functions in the `kern_event.c`
cluster (`C:\Users\iDntUseModz\Desktop\kdiff\kevent_funcs.txt`), mapped to the
14.04 image and disassembled:

| 14.04 image VA | FreeBSD 9.3 symbol | notes |
|---|---|---|
| `ca76c760` | `kqueue_register` | full body decoded; matches 9.3 source |
| `ca76cf20` | `sys_kqueue` / `kqueue_create` | malloc `0x108`, `mtx_init`, `knlist_init_mtx`, `TASK_INIT` |
| `ca76d9d0` | `kqueue_scan` | 2992 bytes, marker-knote scan loop |
| `ca76d1c0` | `knote_drop` / `knote_free` path | frees knote |
| `ca76e580` | `knote_fdclose` | walks `kq_knlist[fd]`, drops knotes |
| `ca76ea00`/`ca76ea80`/`ca76eb20` | `knlist_add`/`knlist_remove`/`knlist_scan` | |
| `ca76ee70` | `knote_drop` | detach + free |
| `ca76cf20`..`ca76d120` | `filt_fileattach`, `kqueue_kqfilter`, `filt_kqueue` | |

`kqueue_register` (`ca76c760`) was read end-to-end: `kqueue_fo_find` →
`fget`/`kqueue_expand` loop → knlist/hash lookup → `KN_INFLUX` wait →
`knote_attach` → drop kq lock → `f_attach` → `KN_LIST_LOCK` → `f_event` →
re-lock → activate → `KN_LIST_UNLOCK`. Every branch matches the stock 9.3
`kqueue_register()` text, including the `KQ_GLOBAL_LOCK`/`filedesc_unlock`
dance from r256074 (already in 9.3).

## 2. Why the core has no usable primitive

afterglow's stage-[1] primitive needs, in order:

1. a kernel object of a **known small size** (128 B) that is freed while a knote
   still points at it (the apm softc),
2. that hole **reclaimable** by the `setsockopt(IPV6_RTHDR, 128)` spray with
   attacker-controlled bytes,
3. a later kernel dereference through the reclaimed object that follows a
   **function pointer** taken from those bytes (the `kn_fop`/ops table pivot).

The apm lane supplied all three because `apm_close` freed the shared `si_drv1`
softc without detaching the knlist, and that softc is a 128-byte malloc.

The core `kern_event.c` never frees a small object that a knote still holds:

- **timer filter** — `kn_hook` is a `callout` owned by the knote; `filt_timerdetach`
  does `callout_drain` + `free`. Detach always precedes free.
- **user filter** — `kn_hook = NULL`, no allocation.
- **proc filter** — `kn_hook`/`p_proc` points at a `struct proc` held by ref;
  not sprayable.
- **socket filters** — `kn_hook` is the socket, kept alive by the file ref the
  knote holds; closing the fd cannot free it out from under the knote.
- **vnode filter** — the one real UAF (no `vhold`, r255880), but the reclaimed
  object is a `struct vnode` (large, UMA zone), not a 128-byte spray target.

So even though the core is identical across 14.02/14.04, **no core path yields
the apm-style "free 128 B + reclaim with IPV6_RTHDR + pivot through a function
pointer" chain.**

## 3. What this rules out / leaves

Closed by this finding:

- kqueue core (`kern_event.c`) as an afterglow-style UAF source.
- vnode-filter lifetime as a practical vector (reclaim cost).
- fd-close/register race (threaded, mismatch only).

Still open (not addressed here): the 14.02→14.04 *source-level* delta. Every
device/syscall/kqueue lane has now been closed by construction, which points the
remaining probability at a **Sony-specific handler** rather than stock FreeBSD —
but that needs the stock 14.02 kernel to diff against (the local
`kernel_1402.bin` is a HEN-patched dump, unusable for diffing).
