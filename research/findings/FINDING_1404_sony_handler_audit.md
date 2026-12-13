# PS4 14.04 — Sony-specific reachable-handler audit (Path A)

Date: 2026-12-12
Status: audit pass. No memory-safety bug confirmed. Documents what was
checked and closed, and what remains.

Scope: the 109 UNGATED NONE-class syscall handlers reachable from a real
`libkernel_web` stub (see `FINDING_1404_reachable_surface.md`). This pass
covers the Sony-proprietary cluster that had not yet been read:
physhm (629/630), blockpool (673), aio (663/665/666), process_terminate
(652), reserve_2mb_page (675), virtual_query (572).

Kernel image: `mkv_gen/_scratch/kernel_1404.bin` (decrypted). VA→file:
file = VA − 0xffffffffca688000.

---

## 1. Result summary

| sys | name | verdict |
|---|---|---|
| 572 | virtual_query | **closed** — address masked, bounded copyout (min(len,0x48)), sanitized map fields (no kernel pointers leaked) |
| 629 | physhm_open | **closed** — copyinstr 0x400, path must start `/`, list lookup strcmp bounded 0x400 |
| 630 | physhm_unlink | **closed** — copyinstr 0x400, list walk + destroy under lock |
| 652 | process_terminate | **closed** — gated on cred helper `caa3b270` + global-id match; then pfind+signal |
| 663 | aio_multi_wait | **no unbounded copy** — count 1..0x80, stack alloca count*4, kernel completion array, copyout min(len,0x48) |
| 665 | aio_get_data | **closed** — literal stub, `jmp ca848710` (unimplemented / EOPNOTSUPP) |
| 666 | aio_multi_cancel | **no unbounded copy** — copyin 4, copyout 0x10, final copyout 4 (r15=4) |
| 673 | blockpool_move | **closed** — offsets/length/alignment fully bounds-checked vs pool base/size |
| 675 | reserve_2mb_page | **closed** — gated on cred-capability `caa3b430` + global flag; set-only |

Bottom line: every Sony-specific handler reachable from the browser is
either a readout, an infoleak of non-pointer data, or an operation that is
hard-gated behind a kernel credential/capability predicate we cannot forge
from the sandbox. **No write primitive surfaced.**

---

## 2. Details worth keeping

### 572 `virtual_query` @ `0xffffffffca885050`
- `addr = [uap] & ~0x3fff`; rejects `addr > vmspace->vm_maxsaddr`.
- Walks the vm_map, then `copyout(min(entry.len, 0x48))` of a stack struct.
- The struct is filled from entry start/end/protection — user addresses and
  flags, **not** kernel pointers. No ASLR-defeating leak.
- Length is clamped both by the 0x48 stack buffer and by `cmovae`/`cmovb`.

### 629 `physhm_open` @ `0xffffffffca917400`
- Flags masked (`& 3`, must be 1 or 3; `test edx, 0xffdff1fc` rejects other bits).
- Name `copyinstr(dst=0x400 malloc, src=user, len=0x400)`; first byte must be `/`.
- Name lookup walks global list at `0xffffffffcc8b2610`, `strncmp(...,0x400)`.
- `/SceWebCore/` prefix path is special-cased; creation path allocates a
  pager object, registers in the list under lock `0xffffffffcc8b2588`.
- All buffers fixed 0x400. No length from user reaches a copy.

### 630 `physhm_unlink` @ `0xffffffffca917d40`
- Same 0x400 copyinstr, list walk, then `ca9fb3f0` (pager destroy) under lock.
- Bounded.

### 663 `aio_multi_wait` @ `0xffffffffca7a7f60`
- Wrapper splits uap: arg1=user id array, arg2=count, arg3=timeout, arg4=mode,
  arg5=out ptr.
- `count` validated `1..0x80` (`lea eax,[r13-1]; cmp eax,0x80; jb ok`).
- Stack alloca `count*4`, `bzero`, then `copyin(dst=stack, src=user, len=count*4)`.
- Completion array is a kernel allocation (`ca691520`) freed at end
  (`ca6916e0`); entries are 0x38 bytes; per-entry pointers are looked up and
  unlocked in the teardown loop (`ca7a8b89`..`ca7a8b91`).
- Final `copyout` lengths come from clamped stack fields (min(len,0x48) pattern).
- No user-controlled length reaches a raw copy. The remaining theoretical
  surface is an id-reuse race across threads, but the id lookup + per-entry
  lock discipline makes a single-threaded trigger implausible.

### 666 `aio_multi_cancel` @ `0xffffffffca7a9180`
- `copyin(dst=stack, src=user, len=4)` — constant.
- `copyout(dst=user, src=stack, len=0x10)` — constant.
- Final `copyout` length `[rbp-0xb8] = r15 = 4` — constant.
- Bounded.

### 673 `blockpool_move` @ `0xffffffffcaab3810`
- Pool base `[vmspace+0x168]`; checks `off < size`, `off2 < size`,
  `off & 0xffff == 0`, `off2 & 0xffff == 0`, `len & 0xffff == 0`,
  `base-off > 0`, `base-off2 > 0`, `base-off >= len`, `base-off2 >= len`,
  `[uap+0x18]==0`. Fully bounds-checked.

### 652 `process_terminate` @ `0xffffffffca88ef30`
- `pid = (int)[uap]`.
- Gated: `caa3b270(td->td_cred)` must be nonzero, and
  `proc->[0xb0] == global 0xffffffffcc8599e8`, else EPERM.
- Then `pfind(pid)` + signal delivery to the found process's threads.
- Not reachable without the credential predicate.

### 675 `reserve_2mb_page` @ `0xffffffffca98c620`
- Gated on `caa3b430(td->td_cred)` (cred capability helper) AND global
  `0xffffffffcc0e21e8 == 1` AND global pointer `0xffffffffcc8c4000 == 0`.
- Only sets globals; no user memory touched.

---

## 3. Strategic read

The reachable Sony surface is well-hardened: fixed-size copyins, clamped
copyouts, and credential gates on anything that would write. The afterglow
shape (clone device + kqueue knote UAF) is **unreachable**: the sandbox
devfs exposes only `dipsw random urandom dmem0 dce rng`, and `auditpipe`
(ENOENT) / `dsp` / `mixer` / `ctty` / `fuse` are not present, so the
clone-driver family cannot be opened from the browser.

What is left for Path A is a subtle *generic* FreeBSD bug reachable through a
specific syscall argument shape (a race in the aio2 cluster, or a type
confusion in a copyin/copyout path), not an obvious unbounded copy. Those are
low-probability to find by static reading alone and require runtime
confirmation.

Recommendation: before spending more static effort, read the p12 hardware
census log (the only remaining hardware dependency) to confirm the exact
reachable stub set on the retail 14.04 `libkernel_web`, then decide between
(a) targeted fuzzing of the aio2 cluster, (b) Path B/C, or (c) waiting for a
public 14.04 primitive.
