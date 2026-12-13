# FINDING 1404 — device-node `d_ioctl` audit (final verdict)

Date: 2026-12-13
Kernel: `mkv_gen\_scratch\kernel_1404.bin` (stock 14.04, text base
`0xffffffffca688000`)
Scope: the `d_ioctl` of every device node the WebKit sandbox can actually
`open()`, as opposed to the wider 105-entry `cdevsw` triage in
`FINDING_1404_device_ioctl_lane_live.md`.

## TL;DR

The browser's `/dev` allowlist is six names:

```
/dev/dipsw  /dev/random  /dev/urandom  /dev/dmem0  /dev/dce  /dev/rng
```

Five of the six are **closed** — either no real `d_ioctl`, or a handler with
no memory-safety defect. The sixth, **`/dev/dmem0`, is the only live surface**,
and the one thing that distinguishes it is a *gate asymmetry*: its `mmap`
methods run a third credential predicate that its `d_ioctl` never runs.

Nothing here is a demonstrated escalation. The lane's remaining question is
purely reachability, which probe **p35** answers on hardware.

## Per-node verdict

| node | `d_ioctl` | user copies | verdict |
|---|---|---|---|
| `random` / `urandom` | `0xca84c230` | none (10 insns) | **clean** — no user memory touched |
| `rng` | `0xcacd1da0` | fixed `0x44` / `0x40` | **clean** — two commands, no user length |
| `dipsw` | `0xcacde970` | fixed `0x20` ×3 | **closed** — four read-only boolean getters |
| `dce` | `0xcab956a0` | none in first `0x800` B | **closed** — handle table is correctly locked (p15) |
| `dmem0` | `0xca90c320` | none in-body; dispatches to map/copy helpers | **open** — reachability probe p35 |

### `random` / `urandom` — clean

`0xca84c230` is ten instructions: it fills a fixed kernel buffer and copies it
out. No `copyin`, no user-supplied length. Nothing to corrupt.

### `rng` — clean

Two commands:

* `0x40445301` → fills `0x40` bytes at `user+4`, writes a status dword at
  `user+0`. Fixed.
* `0x40445302` → builds five `0x14`-byte records on the stack and copies them
  out at fixed offsets. Fixed.

No length is read from user memory. The ioctl ABI carries no size argument, so
the handler trusts the caller's buffer — which is the caller's own memory, not
a kernel corruption primitive.

### `dipsw` — closed

`d_open`/`d_close` are `xor eax,eax; ret`. `d_read`/`d_write`/`d_mmap`/
`d_kqfilter` are the generic ENODEV stub. The unprivileged ioctl surface is
four read-only boolean getters with fixed `0x20`-byte copies. No bug at any
privilege level. (See `FINDING_1404_dipsw.md`.)

### `dce` — closed

`0xc0588212` (`0xcab9591f`) is a correctly locked handle table. On hardware
(p15) it behaved exactly as designed:

```
q0=e22 d0=e22 bi=e22 bm=e22 new=0x0 dup=e16
q1=0x0  d1=0x0 d2=e22 r1=0x0 d3=0x0 created=y
```

`dup=e16` (EBUSY) proves ids are tracked; `d2=e22` proves no double free;
`r1=0x0` proves the free is correct. The flip dispatcher is 38 ungated
sub-commands but none of them reach a bad free. (See
`FINDING_1404_dce_flip.md`, `FINDING_1404_bonk_dce_closed.md`.)

### `dmem0` — the one live surface

`d_open` (`0xca90c280`) is a **denylist of two credential types**, not an
allowlist:

```
if (0xffffffffcaa3b6f0(cred)) return EPERM;   /* cred[0x6f]&0x40 && cred[0x82]&0x80 */
return 0xffffffffcaa3b730(cred) != 0;         /* cred[0x6f]&0x20 && cred[0x82]&0x40 */
```

A WebKit content process matches neither predicate, so the open succeeds —
which is why the hardware log shows `open=rw` (see the lane-live correction
doc). `d_ioctl` (`0xca90c320`) begins with those same two calls, so it passes
them for the same reason.

**The asymmetry.** `dmem d_mmap` (`0xca90d510`) and `dmem d_mmap_single`
(`0xcaa158b0`) run a *third* predicate, gate3 (`0x3b35c0`), after the first
two. Gate3 denies only three authids:

```
0x3800000010000004, 0x3800000010000011, 0x3800000010000012
```

The browser matches one of them — that is the source of the observed
`mmap = EPERM (e1)`. **`dmem_ioctl` never calls gate3.** So the command
dispatch runs even though mmap is refused.

**Why that is not yet an exploit.** Two commands in the dispatch create or
back mappings without any credential test:

* `0xc0408013` → `0x377f90` — a `vm_map_insert` wrapper. It creates a *fresh*
  dmem object at a caller-chosen **virtual** address, 2 MB aligned, with no
  physical offset and no copy length.
* `0x80108017` → `0x3781d0` — a page-backing helper. It does `vm_map_lookup`,
  requires the entry object type to be 9 (dmem), `mode ≤ 0xa`,
  `prot & 0xffffffcc == 0`, then does page-index math.

Neither takes a copy length from the user, and neither accepts a physical
offset. That is the natural shape of a dmem mapping API, not a `memcpy` bug.
So the ioctl path is *reachable where mmap is not*, but no physmem read/write
primitive is yet demonstrated from it.

The remaining dmem question is only whether the dispatch is reachable at all
for `/dev/dmem0`, because a device-index test at `0x2843b7`
(`0x3b3270(cred) || proc->[0x8a4] == idx`) sits in front of it. Probe p35
fires an unknown command and three query commands with a zeroed buffer; every
one fails its own argument validation before allocating, mapping or freeing
anything. The baseline errno is the whole result:

```
e25 ENOTTY -> devfs never called d_ioctl (lane closed)
e1  EPERM  -> d_ioctl ran but the device-index test refused us
e22 EINVAL -> d_ioctl ran AND passed -> full dispatch reachable
```

## Method note

`_dev_ioctl.py` / `_dev_ioctl_scan.py` enumerate the `cdevsw` table, extract
each `d_ioctl`, disassemble the body, and list user-copy call sites. All
scratch disassembly uses **file offsets as addresses** (helper constants such
as `0x2bdcb0` = `copyin` are file offsets in this image), which is why a naive
first pass reported zero copies. `cdevsw` layout: `+0x38` `d_ioctl`, `+0x48`
`d_mmap`, `+0x50` `d_mmap_single`, `+0x68` `d_kqfilter`.
