# FINDING: the Sony syscall argument ABI is registers, not a parameter struct

Status: **measured on hardware, both firmwares agree**
Date: 2026-12-13
Applies to: every `sysent` entry from 537 (`obs_{`) upward, on 14.02 and 14.04.

## The claim

The Sony syscalls (`evf_*`, `osem_*`, `namedobj_*`, `blockpool_*`, `thr_*`,
`virtual_query*`, `mname`, `set_chicken_switches`, …) take their arguments in
the ordinary six argument registers, exactly like a normal FreeBSD syscall.
The handler receives `rdi = struct thread *` and `rsi = uap`, where `uap`
points at the saved argument registers:

```
[uap + 0x00] = arg0   (was rdi at the syscall instruction)
[uap + 0x08] = arg1   (rsi)
[uap + 0x10] = arg2   (rdx)
[uap + 0x18] = arg3   (rcx, forwarded through r10 by the libkernel stub)
[uap + 0x20] = arg4   (r8)
[uap + 0x28] = arg5   (r9)
```

They do **not** take a single pointer to a packed parameter struct. The
`[rsi + N]` loads in the disassembly are reads of `uap[N]`, not fields of a
caller-supplied struct.

## Why this matters

Two earlier probe builds (p21, p22) encoded the opposite belief — one pointer
per call, pointing at a struct the probe built — and every object case failed
on hardware with `EINVAL (22)`. The handler was reading `uap[1]` (the leftover
contents of `rsi` from the previous gadget) as the attribute word, so the
attribute mask check rejected the call before it ever looked at the name.

## The measurement

`?afterglow=fuzz&case=diag` on a cold-booted 14.02 console, p27 build
(ids are sequential in the process, so 98..101 are four objects created in a
row, all of which came back as a plain return value in `rax`):

| call | result | meaning |
|---|---|---|
| `is_in_sandbox()` (585) | `rv = 1` | handler reachable, no arguments needed |
| `set_chicken_switches(0)` (643) | `rv = 0` | handler reachable, returns success |
| `evf_create(name, 0)` | `rv = 98` | **created** |
| `evf_create(name, 0x100)` | `rv = 99` | **created** — bit 8 is legal, exclusive branch |
| `evf_create(block, 0)` | `rv = 100` | created — block is just "a readable name" |
| `osem_create(name, 0, 0, 1)` | `rv = 101` | **four arguments arrive** |
| `osem_delete(101)` | `rv = 0` | delete takes the bare id |
| `evf_delete(98)` | `rv = 0` | delete takes the bare id |
| `evf_create(block)` (p26) | `EINVAL` | attr = leftover register junk, mask fails |
| `evf_create(block, block)` (p26) | `EINVAL` | attr = low bits of a heap address |
| `virtual_query(block)` (p26) | `EINVAL` | same cause |

`evf_create(name, 0)` succeeding while `evf_create(block)` fails is decisive:
the first register is the name, the second is the attribute. The p26 failure
and the p27 success differ only in what sat in register 2.

## The allowed attribute bits are 0x133, not "almost nothing"

`0xfffffecc` leaves bits 0, 1, 4, 5 and 8 clear, so the only legal attribute
words are combinations of `0x133`. The p27 run proved this the hard way:
`evf_create(name, 0x100)` **created** (id 99), and so did
`evf_create(block, 0)` (id 100) — the block form works whenever the block
happens to contain a readable NUL-terminated string, because arg0 is only ever
"a pointer to a name". That is precisely why the block model looked plausible
for two builds.

Bit 8 is the interesting one: it takes the exclusive branch in the handler
(`[obj + 0x50] = 1` plus a call to `caad3f90`) instead of the plain one. It
succeeded, so that branch is exercised and safe.

The genuine rejections are `attr & 0xfffffecc != 0`, `(attr & 3) == 3`, and
`(attr & 0x30) == 0x30` — so `0x4`, `0x3` and `0x30` are the three negative
controls p28 uses.

## One more consequence: `set_chicken_switches` takes a word

Its argument is a **mask OR-ed into `proc + 0xb44`**, not a pointer. The p26
diag passed a heap address there, which OR-ed that address's low bits into the
calling process's flags. That is a self-inflicted change to the probe process
only, it disappears with the process, and it does not touch the kernel image.
From p27 on the argument is the literal `0`.

## Consequence for the probe code

Every case in `afterglow-g.js` was rewritten in p27 to pass values one per
register:

| call | argument order |
|---|---|
| `evf_create` | `(name, attr)` |
| `evf_set` / `evf_clear` | `(id, value)` |
| `evf_delete` / `evf_close` | `(id)` |
| `osem_create` | `(name, attr, init, max)` |
| `osem_post` / `osem_trywait` | `(id, count)` |
| `osem_delete` / `osem_close` | `(id)` |
| `namedobj_create` | `(name, attr, type)` |
| `namedobj_delete` | `(id, type)` |
| `blockpool_open` | `(flags)` |
| `blockpool_map` | `(offset, size, a, b, 0)` |
| `thr_get_ucontext` | `(tid, out_buf)` |
| `thr_get_name` | `(tid, out_buf)` |
| `virtual_query` | `(addr, len, out_buf, out_len)` |
| `virtual_query_all` | `(out_buf, entry_size, max_entries, count_out, 0x40000000)` |
| `mname` | `(addr, len, user_buf)` |
| `utc_to_localtime` / `localtime_to_utc` | `(time, out1, out2, out3)` |
| `get_phys_page_size` | `(page_aligned_addr, out_qword)` |
| `set_chicken_switches` | `(mask)` |

## Caveats

- `cpumode_yield` (676) still returns `EINVAL` with no arguments on 14.02,
  while 14.04's handler is a bare `xor eax,eax; ret`. Either the 14.02 body
  differs or 676 is not the slot we think it is. Informational only — no case
  depends on it.
- `get_phys_page_size` returns `EPERM (1)` for an address the handler does not
  consider pool-backed. Not a probe defect.
- The syscall **number → name** map is unaffected: the 143-entry name table at
  file offset `0x1a64318` is identical in 14.02 and 14.04, zero differences.
