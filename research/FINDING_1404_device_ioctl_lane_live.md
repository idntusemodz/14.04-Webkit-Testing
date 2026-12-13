# FINDING 1404 — device-node ioctl lane is LIVE (correction)

Date: 2026-12-13
Kernel: `mkv_gen\_scratch\kernel_1404.bin` (stock 14.04, text base `0xffffffffca688000`)
Scope: `d_ioctl` of every cdevsw entry, triaged against the browser sandbox's
device allowlist.

## TL;DR — a previous conclusion was too strong

`FINDING_1404_apm_clone_removed.md` / `FINDING_1404_dmem_and_cred_gates.md`
declared the `/dev` route **closed** on 14.04. That verdict was based on
`read()` and `mmap()` results only. **`open()` and `ioctl()` were never tested.**

The p7/p8 hardware log actually shows the opposite:

```
AG probe cap  /dev/dmem0 size=0 open=rw rd=e1  rw=e1
AG probe cap  /dev/dce   size=0 open=rw rd=e13 rw=e13
```

Reading the probe source (`probe/afterglow-g.js`), `open=rw` is printed **only
when the `O_RDWR` open returned a valid fd** (mode falls back to `ro` otherwise),
and `rd=`/`rw=` are the **mmap** errnos, not open/read errnos. So:

* `/dev/dmem0` and `/dev/dce` **open successfully** from the browser process.
* Only `mmap` is refused (`EPERM` / `EACCES`).

A valid fd means `d_ioctl` is reachable. The device lane is **not** closed.

## Why the open succeeds — the gate is a denylist

`dmem d_open` (`0xffffffffca90c280`) is:

```
if (0xffffffffcaa3b6f0(cred)) return EPERM;   /* cred[0x6f]&0x40 && cred[0x82]&0x80 */
return 0xffffffffcaa3b730(cred) != 0;         /* cred[0x6f]&0x20 && cred[0x82]&0x40 */
```

That is a **deny-list of two specific credential types**, not an allow-list.
A WebKit content process matches neither predicate, so both return 0 and the
open succeeds. (The earlier finding read this as an allow-list and therefore
expected `EPERM`.)

## `dmem_ioctl` passes the same gates

`dmem d_ioctl` (`0xffffffffca90c320`) begins with exactly the same two calls:

```
0x28434d  call 0x3b36f0   ; == 0xffffffffcaa3b6f0
0x284352  mov r8d,1 ; test eax,eax ; jne ret1      ; EPERM if set
0x284367  call 0x3b3730   ; == 0xffffffffcaa3b730
0x28436c  test eax,eax ; je 0x284388               ; continue if clear
```

Since `d_open` already returned 0, both predicates are false here too, so the
handler proceeds into the command dispatch. **`dmem_ioctl` is fully reachable
from the browser.**

A third gate at `0x2843b7` (`0x3b3270(cred)` or `proc->[0x8a4] == device index`)
only selects a per-instance path.

## Full d_ioctl triage (105 cdevsw entries)

102 entries have a real `d_ioctl`. Scanning each function body for
`copyin`/`copyout`/`memcpy` call sites gives **31 devices that take user
copies**. Intersecting with the six nodes the sandbox actually allows
(`dipsw random urandom dmem0 dce rng`):

| device | d_ioctl | opens? | user copies | status |
|---|---|---|---|---|
| `random`/`urandom` | `0xca84c230` | yes | none (10 insns) | clean |
| `rng` | `0xcacd1da0` | yes | fixed 0x44 struct | clean (see below) |
| `dipsw` | `0xcacde970` | yes | fixed 0x20 ×3 | not yet audited |
| `dmem0` | `0xca90c320` | **yes** | none in-body; dispatches to map/copy helpers | **audit in progress** |
| `dce` | `0xcab956a0` | **yes** | none in first 0x800 B | **audit in progress** |

Everything else in the 31-device list is unreachable from the sandbox
(`open` → ENOENT/EPERM before any ioctl).

### `rng_ioctl` — CLEAN

`0x649da0`. Two commands:

* `0x40445301` → `0x649c60(user+4, 0x40)` (fills 0x40 bytes) and writes a status
  dword at `user+0`. Fixed.
* `0x40445302` → builds five 0x14-byte name records on the stack and copies
  them to `user+4`, `+0x18`, `+0x2c` and 4 bytes to `+0x40`. All fixed sizes.

No length is read from user memory. The ioctl ABI has no size argument, so the
handler trusts the caller's buffer — which is the caller's own memory, not a
kernel corruption primitive.

## `dmem_ioctl` command map (file offsets)

Binary-search dispatch on `cmd`. Live commands:

| cmd | path | shape |
|---|---|---|
| `0xc0208003` | `0x28442c` | table 1 |
| `0xc0288000..1b` | `0x284451` → T1 @`0x7c2f5c` | most return `EINVAL`; live: `0`, `0xf`, `0x10`, `0x1a`, `0x1b` |
| `0xc018800c..f` | `0x2844e3` → T2 @`0x7c2f4c` | 4 live targets |
| `0x2000800b` | `0x2848ab` | walks a global region list in 0x4000 steps |
| `0x4008800a` | `0x284989` | per-instance path |
| `0x80108002`, `0x80108015` | `0x2847e9` | checks region index / address range |
| `0x80108017` | `0x2849c0` → tail `0x3781d0` | `(addr=[data], mode=[data+8], prot=[data+0xc])` |
| `0x80188008` | `0x284548` | validates 2 MB alignment, offset+size ≤ 0xfc00000000, region index ≤ 0x3a, then `call [table+0x30]` |
| `0xc010801a` | `0x2845f8` | requires `proc->[0x440]&1`; user qword & mask must be 0 |
| `0xc0208016` | `0x284729` → tail `0x279f90` | `(2, [data], [data+8], [data+0x10], data+0x18)` |
| `0xc0388014` | `0x28479d` → `0x284e71` | |
| `0xc0408013` | `0x2847bf` → tail `0x3781a0` | `(data+0x20, data, [data+8], data+0x10, [data+0x18], [data+0x1c])` |
| `0x80288012` | `0x2845dc` → `0x2849e2` → `0x279890` | |
| `0xc028801b/1c` | `0x2844a9`/`0x2844bd` | `0x284f79`/`0x284f83` |

Two jump tables decoded with the correct rule (`target = table_base + rel`,
because the code does `add rax, rcx`):

* T1 `0x7c2f5c`, 28 entries, `cmd = 0xc0288000 + i`.
* T2 `0x7c2f4c`, 4 entries, `cmd = 0xc018800c + i`.

### The two map helpers

`0x3781a0` is a thin shim: it retargets `(a,b,c,d,e,f)` to
`0x377f90(curthread->td_proc, a, b, c, d, e, 0x33)`.

`0x377f90` is a **`vm_map_insert` wrapper**:

```
r13 = proc; r14d = mode; r12 = ptr to length; rcx = *[rdx]
require r14d <= 0xa
require (*[rdx] & 0x1fffff) == 0          ; 2 MB aligned
malloc(0x102)                             ; M_TEMP
0x43fc10(obj+0xd, name, 0x20)             ; copy object name
0x1fbe30(proc->vm_map, ..., 9)            ; vm_map_insert
0x3034b0(map, start, start+len, obj)      ; vm_map_protect?
0x2ff640(map, start, start+len, 0xb)      ; vm_map_wire?
write back *[r14] = start ; *[r12] = len
```

`0x3781d0` is the page-backing helper:

```
require mode <= 0xa ; (prot & 0xffffffcc) == 0 ; mode==0xa ⇒ (prot & 0x22)==0
vm_map_lookup(proc->vm_map, addr, &entry)
require object type == 9 (dmem) at entry->object
0x3787f0 / 0x378840 / 0x378890             ; index / page-offset math
```

Neither helper takes a copy length from the user; both work in whole 2 MB
objects. That is the natural shape of a dmem mapping API, not a memcpy bug.

## What is proven vs open

Proven:

* The browser can `open("/dev/dmem0", O_RDWR)` and `open("/dev/dce", O_RDWR)`.
* Both devices' `d_ioctl` are therefore reachable.
* `dmem_ioctl`'s credential gates are the same predicates `d_open` already
  passed, so the handler runs its dispatch.
* The gate is a denylist of two cred types, not an allowlist.

Open (audit in progress):

* Whether any dmem command lets the caller choose a **physical** dmem offset
  (rather than a 2 MB-aligned object) and thereby map foreign memory. The
  `0x80188008` path validates `offset+size ≤ 0xfc00000000` and a region index
  ≤ 0x3a — the same shape as `dmem_mmap_single`, which the extra cred gates
  blocked. If the ioctl path lacks those two extra gates, it is the mmap
  bypass.
* `dce_ioctl` (`0xcab956a0`) — not yet read past its first 0x800 bytes.

## Method note

`_dev_ioctl.py` / `_dev_ioctl_scan.py` (kdiff) enumerate the cdevsw table,
extract `d_ioctl`, disassemble each body, and list user-copy call sites. All
scratch disassembly uses **file offsets as addresses** (the kernel's own call
targets are file offsets in this image), which is why the first pass reported
zero copies — the helper constants are file offsets, not VAs.
