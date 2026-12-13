# PS4 14.04 — Kernel Diff Finding: afterglow is patched via `apm_clone` removal

Date: 2026-12-11
Author: analysis session

## TL;DR

The **working 14.02 jailbreak (afterglow)** uses a **kqueue + `/dev/apmN` cdev
use-after-free**, NOT the lapse AIO race. Diffing the real 14.02 kernel
(`fw/baseline/kernel_1402.bin`, build `14.020 Oct 23 2026`) against the real
14.04 kernel (`mkv_gen/_scratch/kernel_1404.bin`, build `14.040 Nov 26 2026`)
shows Sony **removed the `apm_clone` device-clone handler between 14.02 and
14.04** — the exact primitive afterglow relies on.

## Evidence

Device-clone handler name table (`cdevsw` registration strings):

| handler | 14.02 | 14.04 |
|---|---|---|
| audit_pipe_clone | ✅ | ✅ |
| ctty_clone | ✅ | ✅ |
| dsp_clone | ✅ | ✅ |
| fuse_device_clone | ✅ | ✅ |
| mixer_clone | ✅ | ✅ |
| **apm_clone** | ✅ | ❌ **REMOVED** |
| dev_clone (framework) | ✅ | ✅ |

`dev_clone` count: 14.02 = 7, 14.04 = 6.

14.02 string blob @ file 0x79d060:
```
apmdev \0 dev_clone \0 apm_clone \0 acpi \0 W:\Build\J02700521\...\acpi_apm.c \0 apmctl \0 apm \0 apmctl%d \0 apm%d \0 ...
```
14.04 same region (0x79d020): `apm_clone` is gone; `apmctl`, `apm`, `apmctl%d`
remain, but there is **no `apm%d` and no clone handler** → `/dev/apmN` nodes no
longer get created per-open.

## Why this kills afterglow

afterglow's `shooter().take()`:
1. opens `/dev/apm` and `/dev/apm<unit>` — relies on the clone handler creating
   per-unit device nodes
2. `kqueue()` + `kevent()` arms a watch on the `/dev/apm<unit>` fd
3. `close(doomed)` frees the apm clone's `struct cdev`-backed allocation
4. 126× `setsockopt(IPV6_RTHDR)` reclaim the freed 128-byte object with an
   attacker-controlled `ip6_rthdr`
5. second `kevent()` trips the stale queue entry → fake vtable → ring0 ROP

With `apm_clone` gone, **step 1 fails**: `/dev/apmN` are not created, `take()`
returns `"the clone node refused to open"`, and the UAF never happens.

## Consequence for a 14.04 port

The bug *shape* (cdev close UAF reclaimed by rthdr spray + kqueue pivot) is
generic. The missing piece is **a clone-capable cdev that still exists in
14.04**. Survivors: `dsp_clone` (audio `/dev/dsp`), `mixer_clone` (audio
`/dev/mixer`), `fuse_device_clone`, `ctty_clone`, `audit_pipe_clone`.

Port target: rewrite afterglow's `take()` to drive **`/dev/dsp` or `/dev/mixer`** clone devices instead of `/dev/apmN`, keeping the same close->rthdr-reclaim->kqueue-pivot structure.  **SUPERSEDED -- see "Probe results" below: neither node exists in the 14.04 browser sandbox.**

## Status

- 14.02 chain: WORKS (afterglow + raw13g + patchset + GoldHEN).
- 14.04: apm_clone removed → afterglow as-is fails at clone open.
- Next: test whether `/dev/dsp`/`/dev/mixer` clone path is reachable and
  reclaimable the same way on 14.04.

---

# Probe results on hardware (14.04, browser sandbox)

Raw console capture, launch.html?log=1&afterglow=probe, build p4/p6:

    AG probe /dev   dipsw random urandom dmem0 dce rng
    AG probe dev    /dev/random   clones=20 units=0 [none]
    AG probe dev    /dev/urandom  clones=20 units=0 [none]
    AG probe dev    /dev/rng      clones=20 units=0 [none]
    AG probe dev    /dev/dipsw    clones=20 units=0 [none]
    AG probe dev    /dev/dmem0    clones=20 units=0 [none]
    AG probe dev    /dev/dce      clones=20 units=0 [none]
    AG probe cap    /dev/random   size=0 open=rw rd=e22 rw=e22
    AG probe cap    /dev/urandom  size=0 open=rw rd=e22 rw=e22
    AG probe cap    /dev/rng      size=0 open=ro rd=e22 rw=-
    AG probe cap    /dev/dipsw    size=0 open=ro rd=e22 rw=-
    AG probe cap    /dev/dmem0    size=0 open=rw rd=e1  rw=e1
    AG probe cap    /dev/dce      size=0 open=rw rd=e13 rw=e13

## What this settles

1. **The clone vector is dead.** No node in the sandbox creates numbered units
   (`units=0` for all six, with 20 descriptors held). `dsp`, `mixer`,
   `fuse`, `ctty`, `audit_pipe` are all **ENOENT** -- the clone handlers
   that survive in the kernel image are not reachable from this jail. The
   earlier "port to dsp/mixer" plan is therefore void.
2. **mmap is refused everywhere, but the errno splits the six in two:**

   | errno | meaning | nodes |
   |---|---|---|
   | `e22` EINVAL | no `d_mmap` method at all | random, urandom, rng, dipsw |
   | `e1` EPERM | method exists, credential refused | **dmem0** |
   | `e13` EACCES | method exists, credential refused | **dce** |

   EINVAL is "this device cannot be mapped". EPERM/EACCES are "it can, not for
   you" -- a policy check, not an absent handler.

3. **dmem0 and dce both open `O_RDWR`** from inside the sandbox, which a
   memory device should not allow. A writable descriptor with a refused mapping
   is the only remaining device lead: if `read()`/`write()` honour offsets,
   that is an arbitrary-read primitive with no mmap involved.

## Live question

Does `/dev/dmem0` (EPERM) or `/dev/dce` (EACCES) serve `read()`/`write()`
at an offset? Tested by p6 `probe rd` / `probe rdw` (O_NONBLOCK, 64-bit
seeks, identity write-back). If both refuse, **the device route is closed** and
the port needs a fresh non-device kernel bug (syscall/socket race) reusing the
close->rthdr-spray->kqueue-pivot shape.

## Status (updated)

- 14.02 chain: WORKS.
- 14.04: apm_clone removed; no reachable clone cdev; mmap refused on all six.
- Remaining device lead: dmem0/dce read/write path (p6), else device route dead.

---

# p6 result: device route effectively closed (ENODEV on all four survivors)

launch.html?log=1&afterglow=probe on hardware, build p6:

    probe rd  /dev/random   mode=rw o0=d82f1c32.. stable=no  adv=yes
    probe rd  /dev/urandom  mode=rw o0=79de9356.. stable=no  adv=yes
    probe rd  /dev/rng      mode=ro o0=e19 ...
    probe rd  /dev/dipsw    mode=ro o0=e19 ...
    probe rd  /dev/dmem0    mode=rw o0=e19 ...
    probe rd  /dev/dce      mode=rw o0=e19 ...

## Correction to the p4 reading

The p4 cap errnos were read as "mmap method exists but refuses us" (EPERM e1 /
EACCES e13). That was wrong. The *read* path answers **e19 = ENODEV** on
dmem0, dce, rng and dipsw -- on a character device ENODEV means the driver has
no instance for this unit, i.e. the devfs node is a vestigial entry with
nothing wired behind it. These are not gated memory windows; they are dead.

Only random/urandom genuinely serve bytes, and they are entropy sources
(`stable=no`, `adv=yes`) -- no offset, no memory, no primitive.

## p6's own bug

p6 seeked before every read and printed whichever errno came back, so read()
was never actually called on the four ENODEV nodes. The e19 may be lseek's,
not read's. p7 separates the two (`raw=` = read with no preceding seek) and
also retries mmap across shared/private and r/w/offset permutations, in case a
policy refusal is flag-dependent rather than final.

## Status

- apm_clone gone in 14.04; no reachable clone cdev; no mappable memory node.
- Device route: p7 confirms or closes. If dmem0 turns out MAPPABLE in some
  permutation, that reopens it; otherwise the port needs a fresh non-device
  kernel bug, reusing the close->rthdr-spray->kqueue-pivot shape.

---

# p7+p8 result on hardware: DEVICE ROUTE CLOSED

launch.html?log=1&afterglow=probe on hardware, build p8 (p7 read-path fixes
included). Exact lines from the console:

    AG probe cap  /dev/dmem0 size=0 open=rw rd=e1  rw=e1
    AG probe cap  /dev/dce   size=0 open=rw rd=e13 rw=e13
    AG probe rd   /dev/dmem0 mode=rw seek=ok raw=e19 o0=e19 o1k=e19 o1m=e19 o4g=e19 adv=no stable=no
    AG probe rd   /dev/dce   mode=rw seek=ok raw=e19 o0=e19 o1k=e19 o1m=e19 o4g=e19 adv=no stable=no
    AG probe mmap /dev/dmem0 rd/priv=e22 rw/priv=e22 wr/priv=e22 rd/shr+4k=e1 rw/shr+4k=e1 rd/shr+1m=e1
    AG probe mmap /dev/dce   rd/priv=e22 rw/priv=e22 wr/priv=e22 rd/shr+4k=e13 rw/shr+4k=e13 rd/shr+1m=e13

## What p7/p8 settle

- **`raw=e19` on dmem0 and dce is a real read() errno, not a seek artifact.**
  p7's `raw=` field reads with *no* seek in front, so this is the read path
  answering ENODEV on its own. The p6 ambiguity is gone: these nodes have no
  handler behind them. Dead.
- **All six mmap permutations refused** on both nodes (private and shared, at
  +4k and +1m). No flag combination makes them mappable. The p4 "EPERM/EACCES
  = gated window" reading is fully retracted.
- **random/urandom still serve bytes but are entropy** (`stable=no adv=no` this
  run). No memory, no offset. Not a primitive.
- **rng/dipsw: `seek=ok raw=e19`, `rd=e22`** -- same dead-node answer.

**Verdict: the entire `/dev` surface is closed on 14.04.** No clone, no memory
node, no mappable window. This is now proven on hardware, not inferred.

## The one thing p8 found: the Sony syscall surface is live in libkernel

p8's zero-risk stub scan found **117 Sony-range stubs** in libkernel, including
the exact entries the non-device route needs:

    AG probe sys  libkernel sony-stubs 117 [522,532,533,534,535,536,538,...]
    AG probe sys  present regmgr_call=532 jitshm_create=533 jitshm_alias=534
                  batch_map=547 osem_create=548 namedobj_create=556
                  dmem_container=585 ...
    AG probe sys  absent  evf_create=537 virtual_query=571

`jitshm_create = 533` has a **real libkernel stub on this exact console** --
the third independent confirmation of the number (image pointer array + `#531`
marker + now the live stub). It also resolves the number to a *callable entry
point*, not just a table row.

Caveat, stated plainly: **a libkernel stub existing means the number is wired
into libkernel, not that the kernel permits the call.** Sony ships stubs for
syscalls it then refuses unprivileged callers. Reachability past the permission
check is the opt-in `&jitshm=1` run's job, and that was **not** part of this
pass (no `probe jitshm` lines in the capture).

## Status

- 14.02 chain: WORKS.
- 14.04 device surface: **CLOSED** (hardware-proven, p7/p8).
- 14.04 exploit as-is: BLOCKED, `no clone device opens with per-open numbered
  units` -- expected, and now understood rather than mysterious.
- Non-device route: **`jitshm_create=533` stub confirmed present**; next test is
  whether the kernel lets us call it (opt-in probe), then `struct jitshmrgn`.

## See also

- `FINDING_1404_jitshm.md` — full disassembly of `sysent[533]`/`[534]`, the
  `sysent` table location (base `0xffffffffcb78ab78`, stride 48), the real
  `jitshm_create(addr, size, flags)` prototype, and the p8 call-order bug
  (p8 put `size` in the ignored arg0; p9 fixes it).
- `SCOPING_1404_nondevice_bug.md` §4.1a — why the RO segment being encrypted
  blocks arity-based `sysent` scoring, and why jitshm looks more like a leak
  than a UAF in the fd lifecycle.

---

# Kernel-wide diff: the `apm_clone` removal is the ONLY code change

Page-by-page comparison of all 3326 text pages (`kdiff_pagemap3.py`) plus
per-page classification (`kdiff_classify.py`) and instruction-level diffs
(`kdiff_siteA2.py`, `kdiff_others.py`):

- 3243/3326 pages (97.5%) are relocated-but-identical code; the only byte
  differences are `call`/`jmp rel32` displacements that moved with the code
  (`0x3d146` bytes of pure displacement churn).
- Of the 83 differing pages, most are **string tables / build-path data**
  (string density 40–78%).
- The one real code edit is the `apm_clone` handler deletion at file
  `0x144000`–`0x146000`. The removed block contains the strings `dev_clone`,
  `apm_clone`, `apmctl`, `apmctl%d`, `apm%d` — confirming it is exactly the
  clone handler, not something adjacent.
- **All candidate replacement handlers are in unchanged pages:**
  `jitshm_create` `0xffffffff82306ed0`, `jitshm_alias` `0xffffffff82307310`,
  `physhm_open` `0xffffffff823ff260`, `physhm_unlink` `0xffffffff8248f490`.

**Why this matters:** because the kernels are otherwise byte-identical, *any
kernel bug present in 14.04 is also present, unchanged, in 14.02*. The port is
therefore not "did the bug survive" but "find a bug Sony did not fix." The
`apm_clone` UAF was patched because it was the known 14.02 vector; everything
else was left intact. This means the replacement bug's code transfers with a
**fixed address delta** (e.g. `-144` in the early text region), not a rewrite —
only the exploit's object choice changes.

