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

## MEASURED (p35, console 192.168.1.59, 2026-12-13)

```
AG probe dmioctl dmem0 bad=e22 q2=0x0 q15=0x0 q17=e2
```

Interpretation:

* **`bad=e22` (EINVAL)** — the unknown command `0xdeadbeef` reached
  `dmem_ioctl`'s final `EINVAL` arm. That means `d_ioctl` was called **and the
  device-index / gate4 test at `0x2843b7` passed**. The full dmem command
  dispatch **is reachable from the WebKit sandbox.** This is new: the device
  lane was previously declared closed on `read`/`mmap` evidence alone.
* **`q2=0x0`, `q15=0x0`** — `0x80108002` / `0x80108015` returned **success**
  (not `-1`). With a zeroed buffer, `addr=0`, `len=0`, so `0x278320` computed
  `r15 = min(0x500000000-0, 0) = 0` and took the empty-range exit
  (`0x2786b9`, returns `r13d = 0`). So these are a **no-op success**, not a
  primitive — but they prove the range handlers are entered and their
  parameter validation accepts our arguments.
* **`q17=e2` (ENOENT)** — `0x80108017` → `0x3781d0` (`trcmem_pager.c`) did a
  `vm_map_lookup` on address 0 and found nothing. Exactly the expected
  "lookup miss" path. Confirms the pager helper is reached and rejects a
  non-trcmem address cleanly.
* mmap is still refused: `o0=e1 o1000=e1 o100000=e1` — gate3 (`0x3b35c0`)
  keeps blocking `d_mmap`, while `d_ioctl` keeps working. **The asymmetry is
  now proven on hardware, not just statically.**

### What the range handlers actually are

`0x278320(dev, proc, addr, len, flag)` is in **`kern_dmem.c`**, not
`trcmem_pager.c`. Decoded:

```
if ((addr | len) & 0x8000000000003fff) return EINVAL   /* 16 KB aligned, bit63 clear */
if (addr > 0x4fffffffff)               return EINVAL
r15 = min(0x500000000 - addr, len)
if (!r15)                              return 0        /* empty range */
if (dev == -1) dev = proc->[0x8a4]
inst = dmem_table + dev*0x1e0
obj  = 0x276030(proc, inst, 0)          /* per-process dmem object (ACL) */
bzero(inst+0x190, 0x43f)                /* fixed scratch clear */
/* walk vm_map entries, match entry->object == obj, range overlap, */
/* then 0x277130(map,entry,addr) / 0x2786d0(map,entry) per entry */
```

It operates **only on entries whose `entry->object` is the caller's own dmem
object**, so it is scoped to our process. `flag=1` (`0x80108002`) takes the
complex per-entry branch; `flag=0` (`0x80108015`) the simpler one.

### The other map command

`0x80188008` validates `offset` (16 KB aligned, `offset+size ≤ 0xfc00000000`,
region index `≤ 0x3a`, `region ≤ 2`, `size ≥ 0`) then does:

```
vt = *[0x1a21b70]          /* BSS global, set at runtime */
vt[0x30](region+1, offset, size)
```

i.e. a vtable dispatch to the dmem instance's map method. The global is zero
in the static image, so the target cannot be resolved offline — it has to be
observed on hardware.

### Verdict

Reachability: **proven**. Primitive: **not demonstrated.** Every dmem handler
audited so far is scoped to the caller's own dmem object and takes no
attacker-controlled copy length. The ioctl arg buffer is allocated by devfs
at `IOCPARM_LEN(cmd)` bytes and every handler reads within it (checked: the
one zero-length command `0x2000800b` is `_IO` and never dereferences `data`).
So the ioctl ABI is well-formed; the open question is only what `vt[0x30]`
does with `offset`.

### The direct-map translator (`0x278f80`) — new

Cross-referencing callers of the range function found an internal helper that
reveals what `addr` means:

```
0x278f80(phys, len, flag):
  for each window base W in {P1, P2, P3, P4} (BSS globals):
      if W <= phys < W + size_W:
          return 0x278320(dev, proc, (phys - W) + VA_BASE, len, flag)
VA_BASE ∈ { 0x2000000000, 0x2500000000, 0x2600000000, 0x3000000000 }
```

So there are four **physical windows**, each with its own **direct-map VA base**.
`0x278320`'s `addr` is therefore a *dmem-window VA*, not a raw physical
address. The `[0, 0x4fffffffff]` bound in the ioctl covers all four windows,
which is why it looked permissive.

This is also the reason the ioctl cannot be turned into a physmap by simply
passing `0x3000000000 + phys`: `0x278320` only acts on `vm_map` entries whose
`entry->object` is **the caller's own dmem object** (found via
`0x276030(proc, dmem_table + dev*0x1e0, 0)`). A foreign or absent object ends
the walk with `ENOENT` (r13d = 2) — exactly what `q17=e2` shows.

### Why `0xc0408013` alone is not a physmap

`0x377f90` was read in full. It:

* validates `mode <= 0xa`, VA 2 MB aligned, and a flag mask
  (`andn`/`and 0xe0ffbf6f`/`or` at `0x377feb`),
* rejects GPU-accessible allocations when `disable_razor` is on
  (`0x378019`),
* `malloc(0x102)` + `strlcpy(obj+0xd, name, 0x20)`, `obj->mode = mode`,
* then `vm_map_insert(proc->vm_map, ..., prot, prot&0xff, flags|1, 0)`.

The object it inserts is **fresh and has no page list**. The page-backing
helper `0x3781d0` walks `obj->pages` (`[rbx+0x58]`) and wires the pages that
are *already* in the object. A freshly inserted object has none, so
`0xc0408013` + `0x80108017` cannot manufacture pages out of a physical
offset. **No physmem primitive from this pair.**

### `0x80188008` RESOLVED — it is a bounds register, not a mapper

The vtable global is **not** zero-initialised at runtime. It holds
`0xffffffffcc144220`; slot `+0x30` is `0xffffffffcab5f480`, a tail jump to
`0x4d0ac0`, which decodes in full:

```
0x4d0ac0(idx, addr, len):
  if (idx > 3) return EINVAL
  start = addr >> 12
  end   = ((addr + len) >> 12) - 1        /* 0 when len == 0 */
  mtx_lock(...)
  tableA[idx] = start
  tableB[idx] = end
  mtx_unlock(...)
  return 0
```

Slot `+0x38` (`0xffffffffcab5f490`) is the matching reader:

```
0x4d7490(idx, out_start, out_end):
  out_start[0] = tableA[idx] << 12
  out_end[0]   = (tableB[idx] - tableA[idx]) << 12 + 0x1000
```

Both slots touch the **same two globals** (`0x23d45b0`, `0x23d45d0`), so
`0x80188008` is a per-region bounds register and nothing more:

* no `vm_map` operation, no `pmap`, no page-table write;
* no `copyin`/`copyout`, no length-driven copy;
* `idx` is bounded to `1..3`;
* the four helper calls in the body are mutex lock/unlock pairs
  (`lock cmpxchg qword ptr [obj+0x18]`).

**No primitive.** The device lane is closed.

### The matching query command is `0xc018800c`

`0x80108014` is **not** a handled command — it appears in the dispatch only as
a comparison boundary (`cmp r12, 0x80108014 ; jg ...`), and firing it falls
through to the common `EINVAL` return. The real reader is jump-table entry 0
of `0xc018800c..f` (table at `0x7c2f4c`), which does:

```
0x2844f3:
  region = data[0x10] ; if (region > 2) return EINVAL
  call [[0x1a5a170] + 0x38](region + 1, data, data + 8)
  → data[0] = start VA
    data[8] = length
```

`IOCPARM_LEN(0xc018800c)` is 24 bytes, so both outputs fit. Note the handler
passes `out_start = data` and `out_end = data + 8` (not `data+8`/`data+0x10`),
so the answers land at offsets **0 and 8**.

Because the register is global and writable from the sandbox, the probe now
queries regions 0..2 with `0xc018800c`, picks the first *set* region, writes
its own `(start, length)` back through `0x80188008` — which recomputes exactly
`tableA = start >> 12` and `tableB = ((start+len) >> 12) - 1`, the values
already there — and then re-queries to prove it is byte-identical. If no
region is set the write is skipped rather than creating one. A true no-op.

### Hardware result (p37 run, console 192.168.1.59)

```
probe dmemmap neg r3=e22 va0=e22 algn=e22 szal=e22
probe dmemmap reg none none none
probe dmemmap dmem0 r3=e22 va0=e22 algn=e22 szal=e22 wb=skip-unset chk=e22
```

* The four negatives all return **`e22` (EINVAL)**, exactly as the static
  decode of `0x80188008`'s validation predicts. Decode confirmed on hardware.
* `reg`/`chk` are **p37 artifacts**: p37 read the bounds with `0x80108014`,
  which is a comparison boundary, not a command. p39 uses `0xc018800c`.
* `wb=skip-unset` — no region was set, so `0x80188008` was **never fired**.
  Nothing was written to the bounds register. Console unaffected.

### Correction: the T1/T2 tables need NO sign extension

I briefly assumed the two jump tables were indexed by sign-extended 64-bit
commands and therefore unreachable. That is wrong — the range constants are
exactly complementary to the command bases:

```
0xffffffff3fd77fff + 0xc0288001+i  ≡ i  (mod 2^64)   -> T1, table 0x7c2f5c
0xffffffff3fe77ff4 + 0xc018800c+i  ≡ i  (mod 2^64)   -> T2, table 0x7c2f4c
```

so **ordinary zero-extended 32-bit commands index both tables**. The hardware
confirms the ABI zero-extends: `0x80108002` matched a `mov eax, imm` compare
(`q2=0x0`), which only happens for a zero-extended value. Resolved commands:

| command | target | note |
|---|---|---|
| `0xc0288001` | `0x28487e` → `0x284e97` | region info query |
| `0xc0288002..0x0f` | `0x284376` | EINVAL |
| `0xc0288010` | `0x28446a` | gate4-gated |
| `0xc0288011` | `0x284e97` | region info query |
| `0xc0288012..0x1a` | `0x284376` | EINVAL |
| `0xc028801b`, `0xc028801c` | `0x28446a` | gate4-gated |
| `0xc018800c` | `0x2844f3` | bounds query |
| `0xc018800d` | `0x284c59` | dmem op |
| `0xc018800e` | `0x284a38` → `0x2794c0` | dmem op |
| `0xc018800f` | `0x284aa5` → `0x2822a0` | dmem op |

### Audit of the newly reachable handlers

These were previously written off as unreachable, so they are audited here for
the first time.

* **`0x284e97`** (`0xc0288001` / `0xc0288011`) — region info query. Writes VA
  bases such as `0x2600000000` and `0x262c00000` into `data[0]` / `data[8]`.
  No `copyin`/`copyout`, no mapping, no free.
* **`0x28446a`** (`0xc0288010`, `0xc028801b`, `0xc028801c`) — `gate4`
  (`0x3b3270`, bit 62 of `cred+0x60`) gated.
* **`0x284c59`** (`0xc018800d`) — `dmem_obj` + a fixed `0x43f`-byte `bzero`;
  `data[0x10] <= 3`.
* **`0x2794c0`** (360 insns, `0xc018800e`) — calls `bzero`,
  `vm_entry_lookup`, `0x277130`, `0x2786d0`. **No `copyin`/`copyout`/`memcpy`.**
* **`0x2822a0`** (385 insns, `0xc018800f`) — calls `malloc`, `dmem_obj`,
  `vm_entry_lookup`, `0x277130`, `0x1405c0`. **No `copyin`/`copyout`/`memcpy`.**

Every one operates on the caller's **own** dmem object, obtained via
`dmem_obj(proc, dmem_table + dev*0x1e0, 0)`.

### The bounds register has no validator

A whole-kernel scan for the two globals (`0x23d45b0`, `0x23d45d0`) finds
exactly **three** sites:

```
0x4d0bd0 / 0x4d0bd7   writer   (vt+0x30, 0x4d0ac0)
0x4d74e2 / 0x4d74bf   reader   (vt+0x38, 0x4d7490)
0x4cbd80              snapshot copier: [obj + r12 + 0x14b0 / 0x14c0]
```

The third is a copy-out loop (`r12 = 0,4,8,0xc`) that mirrors the table into an
object. **No code validates a mapping against the bounds.** Writing them from
the sandbox is therefore inert.

### Verdict

Device lane **closed**, now with the T1/T2 handlers actually audited rather
than assumed unreachable. The complete reachable dmem surface is: four info
queries, one fixed-size clear, two gate4-gated commands, one bounds register
that nothing validates, and the self-scoped range/pager helpers.

## Method note

`_dev_ioctl.py` / `_dev_ioctl_scan.py` enumerate the `cdevsw` table, extract
each `d_ioctl`, disassemble the body, and list user-copy call sites. All
scratch disassembly uses **file offsets as addresses** (helper constants such
as `0x2bdcb0` = `copyin` are file offsets in this image), which is why a naive
first pass reported zero copies. `cdevsw` layout: `+0x38` `d_ioctl`, `+0x48`
`d_mmap`, `+0x50` `d_mmap_single`, `+0x68` `d_kqfilter`.
