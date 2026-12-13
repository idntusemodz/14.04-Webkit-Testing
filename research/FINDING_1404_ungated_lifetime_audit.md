# PS4 14.04 — ungated Sony handler lifetime audit (pass 1)

Date: 2026-12-12
Status: **CLEAN so far** — no free-while-referenced / type-confusion primitive
found in the handlers audited in this pass. This is a running record, not a
final closure.

Method: every handler below is from the 81-entry ungated list
(`_ungated.txt`), disassembled with `aio_disasm.py` and read against the
`orbis_idt` lock discipline already decoded (`id_rlock ca8d6bb0`,
`id_wlock ca8d71b0`, `id_unlock ca8d6b70`, `id_delete ca8d6ae0`,
`id_alive ca8d63e0`).

## Family 1 — event flags `evf_*` (538–546): CLEAN

Object model: per-process idt at `proc+0xab8`, entry stride `0x110`,
object pointer at `[entry+8]`, open-refcount at `[obj+0x50]`,
open-flag byte `[obj+0x49]&1`, name buffer freed separately.

| sys | handler | note |
|---|---|---|
| 538 create | `ca6f4500` | flag mask `0xfffffecc` must be 0; rest in `ca6f4320` |
| 539 delete | `ca6f4750` | rlock→check→unlock→wlock→`id_delete`→unlock→free |
| 540 open | `ca6f4d40` | `copyinstr` name (0x20), returns 0 |
| 541 close | `ca6f4e80` | wlock→`id_delete`→unlock→refcount dec→free at 0 |
| 542 wait | `ca6f4880` | holds entry read-lock across `ca6f38c0` wait; copyout 8B |
| 543 trywait | `ca6f4a30` | same, non-blocking `ca6f3e50` |
| 544 set | `ca6f4b50` | rlock, `ca6f41f0` |
| 545 clear | `ca6f4bd0` | rlock, `ca6f41f0` |
| 546 cancel | `ca6f4c90` | rlock, `ca6f41f0`, copyout status |

Why it is safe:
- **Free is always preceded by `id_delete` under the write-lock** (`ca6f4803`,
  `ca6f4ee4`), so the id is dead and generation-bumped before either `kfree`.
- **delete/close only free when the open-refcount reaches 0** (`dec [obj+0x50]`,
  `setne` guard) — an open handle keeps the object alive.
- **wait/trywait hold the entry read-lock across the wait call**, so a
  concurrent delete's write-lock upgrade cannot run until the waiter releases;
  delete then refuses while `[req+0x50]` is linked (same shape as AIO).
- No user-controlled length: `copyinstr` capped at 0x20, copyout fixed 8B.

## Family 2 — semaphores `osem_*` (549–556): CLEAN

Structurally a byte-for-byte clone of `evf_*`: idt stride `0x120`,
refcount `[obj+0x54]`, open-flag `[obj+0x45]`, same `id_delete`-before-free
ordering in delete (`ca771f93`) and close (`ca772514`). The wait/post/cancel
bodies (`ca772010`, `ca772130`, `ca772220`, `ca7722b0`) all take the entry
read-lock, operate, and release; none frees. Same verdict as evf.

## Family 3 — named objects `namedobj_*` (557–558): CLEAN

- `create ca6f... cab12590`: kmalloc 0x20 name, `copyinstr`, kmalloc 0x18
  object, `ca8d6500` allocates id, `ca8d6aa0` initialises entry. All error
  paths free the two buffers. No dangling publish.
- `delete cab12700`: `id_wlock` → grab object → `id_delete` → `id_unlock` →
  `kfree([obj])` (name) → `kfree(obj)`. **No refcount**, but the id is deleted
  under the write-lock before the frees, so no concurrent reader can hold the
  pointer across the free.

## Family 4 — `thr_*_ucontext` (632–634): CLEAN

- `thr_suspend_ucontext ca6d57a0`, `thr_resume_ucontext ca6d5a10`: resolve the
  target thread by tid (`ca6d7aa0`), reject self (`tid == [curthread+0x88]`),
  lock the thread mutex, flip state words `[thread+0xd8]`/`[thread+0xd4]`/
  `[thread+0x390]`. After a sleep (`ca7c85a0`) the thread pointer is
  **re-resolved and compared** (`cmp rbx,rax`) before reuse — no stale-pointer
  use across the sleep.
- `thr_get_ucontext ca6d5b20`: fixed 0x4c0-byte copyout from a fully bzero'd
  stack buffer; no user length.
- `thr_set_ucontext` (635) is an 11-byte `mov eax,0x4e; ret` stub.

## Family 5 — `dynlib_*` (591–599, 608, 649, 656, 659, 660, 672): CLEAN

All operate only on the process's own module list `[proc+0x340]` and require
`[[proc+0x340]+0x10+0x150] != 0` (list initialised). Highlights:
- `dynlib_get_list ca83ff90`: allocates `count*4`, walks the list, and bounds
  every write with **both** `r12 > count` (`ja`) and `r12 >= user_count`
  (`jae`) checks before `mov [buf + r12*4]`.
- `dynlib_get_info ca840270` / `_ex ca840750`: `copyin` a size word, require it
  **exactly** 0x160 / 0x1a8, allocate that fixed size, fill, copy out. No
  user-length.
- `dynlib_unload_prx ca83f980`: two-phase rlock→wlock on the id; revalidates by
  generation-tagged id before `id_delete`. Same safe pattern as AIO/evf.

## Family 6 — misc user-shaped handlers: CLEAN

| sys | handler | result |
|---|---|---|
| 620 `free_stack` | `ca8870b0` | derives an address from `[thread+0xc0]` aligned down, `ca980430` lookup, bounded `shr 0xe`, `ca926960`; no user pointer/length |
| 622 `ipmimgr_call` | `cad8f110` | count field must be `< 0x41` before dispatch; no unchecked index |
| 624 `get_vm_map_timestamp` | `ca887170` | reads `vm_map+0x114`, stores to `[frame+0x398]`; no copyout |
| 637 `set_phys_fmem_limit` | `ca8877c0` | requires arg size ≥ 0x11, validates pid==curproc, fixed 8B value into `vm+0x268` under mutexes |
| 674 `virtual_query_all` | `ca8856a0` | stride/count user-supplied but each copyout is `min(0x48, stride)` bytes at `base + i*stride`, so writes never exceed the caller's own stride; magic `0x40000000` required |
| 607 `get_self_auth_info` | `ca886670` | fixed 0x88-byte copyout after cred check |
| 588 `mname` | `ca8862a0` | bounds addr/len against `vm_map` min/max, `copyinstr` 0x20, no overflow |

## Family 7 — `blockpool_*` (653–657, 673): likely reachable, not yet fully cleared

`blockpool_open caab0050`: flag mask `0xffafffff` must be 0; kmalloc 0x10480;
global list under a mutex; per-proc-type counter array with a cap
(`[type] >= limit → EMFILE`); refcount `[obj+0x58]` with `lock add`/`lock xadd`;
fd created via `ca74bf00`. Refcount discipline looks correct.
`blockpool_map/unmap/move` (`caab1cf0`, `caab24b0`, `caab3810`) enforce 64K
alignment and `vm_map` bounds before calling stock VM helpers. This family is
the only remaining place with user-shaped memory arguments; a dedicated pass
is still owed (VM-internal helper semantics, not just the wrapper checks).

## Consequence

The high-signal **lifetime** surfaces on the ungated list (`evf`, `osem`,
`namedobj`, ucontext, dynlib) are all hardened the same way the AIO2 subsystem
was: delete-under-write-lock, generation-tagged ids, refcount-before-free, and
fixed/bounded copy sizes. This is consistent with the kernel-wide diff result —
Sony's own handlers are the *hardened* part of the image.

**Where the remaining probability lives:** stock FreeBSD-9-era core code
(syscall table entries outside Sony's 500–679 range, sockets, vnodes, `kern_event`
internals) is older and less uniformly hardened than the Sony handlers. The next
concrete step is therefore the known-CVE replay against the core, not more Sony
handler disassembly.
