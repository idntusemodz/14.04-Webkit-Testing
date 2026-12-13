# PS4 14.04 — `apm` cdevpriv audit: lane CLOSED (with mechanism)

Date: 2026-12-13
Author: analysis session
Scope: `apm` d_open / d_close / d_ioctl / d_poll / d_kqfilter / destructor, 14.02 vs 14.04

## TL;DR

The `apm_clone` removal is **not** just a stubbed entry point. Sony **rewrote the
lifetime model** of the `apm` driver between 14.02 and 14.04:

| | 14.02 | 14.04 |
|---|---|---|
| per-device state | one `softc` in `cdev->si_drv1` (`[dev+0xa8]`), **shared by all opens** | one `softc` per open file, stored via `devfs_set_cdevpriv` |
| who frees | `d_close` frees whatever is in `si_drv1` | per-fd destructor `ca7cd1f0`, run by `fdrop` |
| multi-open | 2nd open overwrites `si_drv1`; 1st close frees the 2nd's softc → **double-free / UAF** | each fd owns its own softc → **no cross-fd alias** |
| knotes | attached to a knlist inside the shared softc | knlist inside per-fd softc, `f_detach = ca7cd2b0` (real `knlist_remove`) |

**Conclusion: the 14.02 afterglow `apm` UAF vector is structurally fixed in
14.04, not merely gated. No refcount hole is created by the `d_close` stub.**
The "stubbed d_close leaves a lifetime hole" hypothesis is **DISPROVEN**.

## Evidence 1 — 14.04 has a real per-fd object lifecycle

`apm_open` (`ca7cca70`) ends with:

```
call caaf1290            ; devfs_set_cdevpriv(softc, dtor=ca7cd1f0)
```

`devfs_set_cdevpriv` (`caaf1290`) mallocs a 0x28 cdevpriv node, stores
`[node+0x08]=priv`, `[node+0x10]=dtor`, links it on `dev->[0x170]` list, and sets
`file->[0x38]=node` (per-fd). So the softc is owned by the **file**, not by the
cdev.

`devfs_get_cdevpriv` (`caaf1250`) reads `curthread->[0x2a8]->[0x38]->[8]` and
writes the softc to the caller's out-param. Returns 0 / 9 (EBADF) / 2 (ENOENT).

## Evidence 2 — the destructor does the full cleanup

`ca7cd1f0` (destructor, passed to `set_cdevpriv`):

1. `softc->[0x18] = dev`
2. if `dev->[0x80] != 0 && softc->[0x14] != 2` → `ca81f420(softc, 0)` (release/refcount path)
3. unlink softc from `dev->[0x90]` list
4. `ca895440(softc+0x20)` — mtx_destroy
5. `ca76ec90(softc+0x30)` — zero the knlist head
6. `ca6916e0(softc)` — free

This is the same body as 14.02 `apm_close` (`96954c60`) minus the trailing
`96b9cd50(dev)` call (which only cleared `si_drv1`; 14.04 never sets it).

## Evidence 3 — destructor ordering is safe

`fdrop` (`ca74a8e0` region) does, in order:

```
call [fileops+0x38]        ; fo_close -> devfs_close_f -> d_close
cmp  [file+0x38], 0
je   skip
call caaf1470              ; devfs_destroy_cdevpriv -> dtor
```

`kern_close` calls `knote_fdclose()` **before** `closef()`/`fdrop()`, so every
knote attached to this fd is already detached when the softc (and its knlist)
is freed. The destructor's `knlist_zero` therefore cannot orphan a live knote.
`auditpipe`-style "detach before free" is not even needed here.

## Evidence 4 — ioctl/poll/kqfilter are logically unchanged

14.04 `apm_ioctl` (`ca7ccb90`) jump table base `0xcae24ff0`, 12 entries
(`0x20005001..0x2000500c`), targets `ca7ccbf6 / ca7ccee7 / ca7ccd18 /
ca7ccd33 / ca7ccf93 / ca7ccd4e`. Handlers, write offsets and error codes match
14.02 (`96954d50`) instruction-for-instruction after accounting for the
recompiled register allocation. The **only** semantic delta is the softc
lookup: `[dev+0xa8]` → `devfs_get_cdevpriv`.

`apm_kqfilter` (`ca7cd150`) sets `kn_hook[+0x70]=softc`,
`kn_fop[+0x68]=0xffffffffcc0c7510`; that fops struct is
`{ version=1, f_detach=ca7cd2b0, f_event=ca7cd310, ... }` — a real
`knlist_remove` on detach, identical to 14.02 `969552c0`.

## Residual micro-lead (low value, recorded for completeness)

All four 14.04 handlers call `devfs_get_cdevpriv(out=&stack_slot)` and
**ignore the return status**, then dereference the out-param. If
`set_cdevpriv` had failed at open (its return is also unchecked at
`ca7ccb56`), the handlers would use uninitialized stack. But
`set_cdevpriv` only fails on `malloc(M_WAITOK)` (cannot fail) or when
`file->[0x38] != NULL` (only possible on a second `set` for the same fd —
`apm_open` sets exactly once per fd). Not reachable. **Not a bug.**

## Consequence for the port

The whole `apm` / `apm_clone` / kqueue-on-apm lane is dead in 14.04:

- clone handler removed,
- per-fd state model replaces the shared `si_drv1`,
- close stub is harmless because the destructor is the real free,
- knotes are detached before the free.

No further work on `apm`. Any 14.04 escalation must come from a bug that exists
**identically** in 14.02 and 14.04 (a "shared" bug), reachable from the
sandboxed WebProcess syscall surface.
