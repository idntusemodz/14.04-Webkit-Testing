# PS4 14.04 — the real syscall reachability gate (kernel-side, proven)

Date: 2026-12-12
Kernel: `mkv_gen\_scratch\kernel_1404.bin` (identical to 14.02 except `apm_clone`)
Disassembled: `amd64_syscall` @ `0xffffffffca6881c0`, body `0xffffffffca688390`,
and the user-address fetch helper `0xffffffffca688950`.

## TL;DR

Sony does **not** trust userland to pick a syscall number. Every syscall entry
checks, in the kernel:

1. the eight bytes at `tf_rip - 12` must be the Sony stub shape
   `c7 c0 <nr32> ... 89` (i.e. `mov eax, nr` followed, four bytes later, by the
   `89` of `49 89 ca`), **and** the `nr32` encoded in that instruction must equal
   the syscall number being requested, and
2. `tf_rip` must fall inside the range registered for this process at
   `sce_param + 0xe8 .. sce_param + 0xf0`.

If either test fails, the kernel logs
`"Kernel: The application directly issues a syscall instruction (%...)"`
and either returns `-2` or takes the panic path
(`mov esi, 0xa002030a ; call 0xffffffffca79c940`).

> **CORRECTION (see `FINDING_1404_reachable_surface.md`).** The word "hard" is
> wrong. The reject is skipped entirely when `sce_param->[0x104] != 0`, and
> `sce_param` is `proc+0x340` (`p_sceParam`). So the stub set is a hard boundary
> **only for processes where that flag is zero**. `afterglow-g.js`'s
> `openRing0` (a hand-written `31 c0 49 89 ca 0f 05` stub = syscall 0) only
> works if the flag is non-zero. Which it is on the WebKit process is not yet
> known, and probing it on a retail unit panics (`0xa002030a`).

**Consequence, for the case `sce_param->[0x104] == 0`:** the libkernel stub set
is a kernel-enforced boundary. You cannot reach an arbitrary syscall by planting
a stub in RWX memory, and you cannot alias one syscall number through another's
stub. The only syscalls such a process can enter are the ones that physically
have a stub inside its own `libkernel_web` text range.

This upgrades the earlier *inferred* rule ("a syscall needs a libkernel_web
stub") to a *proven* one, and it explains why the p11 `probe ungat` results can
never be made to say anything else: numbers with no stub in `libkernel_web` are
unreachable no matter how the probe is written.

## The code

Entry `0xffffffffca6881c0` saves state (this is also the place where the
`rdmsr 0x1dd / 0x1de` TSC reads live), then calls the syscall body at
`0xffffffffca688390`.

```
ca6883c3  mov r15, [rdi+8]        ; r15 = td->td_proc   (rdi = struct thread)
ca6883d8  mov rax, [rdi+0x3e0]    ; td_frame
ca6883df  mov rdi, [rax+0xa8]     ; frame->tf_rip
ca6883e6  add rdi, -0xb
ca6883ea  call 0xffffffffca688950 ; r14 = qword at tf_rip-11   (helper below)
ca6883ef  mov r14, rax
```

Helper `0xffffffffca688950` is a plain user-memory read: it range-checks
`rdi <= 0x7ffffffffff8`, masks with `0x7fffffffffff`, and dereferences
(`mov rax, [rdi]`). No "is this mapped" test — so it is a raw 8-byte fetch of
the caller's own code, which is fine because the caller's code is mapped by
definition.

`tf_rip` at this point is the instruction *after* `syscall` (the CPU already
advanced it), so `tf_rip - 11` lands on the byte **after** the `48` of
`48 c7 c0 <nr32> 49 89 ca 0f 05` stub — i.e. on `c7`:

```
bytes at tf_rip-11 : c7 c0 n0 n1 n2 n3 49 89
mask 0xff0000000000ffff  and  compare 0x890000000000c0c7
=> requires b0=0xc7, b1=0xc0, b7=0x89     (the "89" of "49 89 ca")
```

```
ca68843f  mov r13, r14
ca688445  shr r13, 0x10           ; r13d = dword at bytes 2..5 = <nr32>
ca688468  movabs rax, 0xff0000000000ffff
ca688472  movabs rcx, 0x890000000000c0c7
ca68847c  and rax, r14
ca68847f  cmp rax, rcx
ca688482  jne 0xffffffffca68848f  ; shape wrong -> ecx = -1
ca688484  xor ecx, ecx
ca688486  cmp dword [rbp-0x88], r13d   ; requested nr == encoded nr ?
ca68848d  je  0xffffffffca688494
ca68848f  mov ecx, 0xffffffff          ; mismatch -> ecx = -1
```

Then the address-range test:

```
ca688494  mov rax, [r15+0x340]     ; proc->p_sceParam
ca68849b  test rax, rax
ca68849e  je  0xffffffffca6884c6   ; no param -> only shape check matters
ca6884a0  mov rdx, [rbx+0x3e0]
ca6884a7  mov rdx, [rdx+0xa8]      ; tf_rip
ca6884ae  cmp rdx, [rax+0xe8]      ; param->syscall_text_lo
ca6884b5  jb  0xffffffffca6884ca
ca6884b7  test ecx, ecx
ca6884b9  jne 0xffffffffca6884ca   ; bad shape always goes to the deny path
ca6884bb  cmp rdx, [rax+0xf0]      ; param->syscall_text_hi
ca6884c2  jb  0xffffffffca68852d   ; inside -> RUN THE HANDLER
```

`0xffffffffca68852d` is the normal path: it dispatches `sysent[nr]` at
`[rbp-0x80]` via `call qword ptr [rax+8]` after `call 0xffffffffca688b40`.

The deny path ends in `0xffffffffca688710`:

```
ca68874d..ca688768  lea rdx, "Kernel: The application directly issues a
                             syscall instruction (%"   ; -> 0xffffffffcae25e5a area
ca688772  lea r12, 0xffffffffcc834558 ; KLOG/console buffer
ca688779  call 0xffffffffca968d90     ; printf
ca68878d  call 0xffffffffca778070     ; log/emit
ca688792  call 0xffffffffcaa3bb10     ; "is this an allowed offender?" test
ca688799  je  0xffffffffca688801      ; -> PANIC
ca688801  mov esi, 0xa002030a
ca688809  call 0xffffffffca79c940     ; panic/report code 0xa002030a
ca688815  mov r12d, 0xfffffffe        ; else: return -2
```

There is also a special case just above it: if the requested number is `0x154`
(340) the call is steered back to the normal path (`je 0xffffffffca68853a`),
guarded by `call 0xffffffffcaa41eb0` returning `<= 0x14fffff`.

## Why this matters for the port

* **No "arbitrary syscall" primitive exists.** Even with ring-0 code execution
  from a ROP chain, entering `syscall` from a non-libkernel page is detected and
  punished. Any future probe must go through a genuine stub, exactly as
  `sc()`/`stubFor()` already do.
* **The p11 "`=nostub`" answers are final, not inconclusive.** If a number has
  no stub in `libkernel_web`, no amount of probe engineering will call it.
  Fixing `scanSonyStubs()` alignment can only ever *add* numbers that really are
  there; the numbers that come back missing stay missing.
* **`proc+0x340` is the SCE process parameter block.** It is the same pointer the
  dynlib handlers walk (`[rbx+0x10]` module list, `[rbx+0xc8]/[rbx+0xd0]` the
  copyin window, `[rbx+0x108]` relocate state). `+0xe8/+0xf0` is the registered
  syscall-stub text window. For a WebKit process that window is
  `libkernel_web`'s text.
* **The check is per-call, not per-process.** The handler still runs its own
  `priv_check` / cred-type gate afterwards; the two gates are independent. So a
  reachable-but-cred-gated handler (jitshm, mmap_dmem) stays dead, and only
  NONE-class handlers *with* a stub are live.
* **`is_in_sandbox` (585) is unrelated** — it compares `curthread->td_ucred`'s
  jail pointer against a global and stores a boolean at `proc+0x398`. No gate.

## What is still open

Exactly one userland-side question remains, and it is cheap to answer on
hardware: **which syscall numbers actually have a stub inside `libkernel_web`?**

* `mkv_gen\libkernel_web.sprx` is truncated (48,180 B of a 328,496 B text
  segment) so this cannot be read offline. It is a *different* module from
  `ps4_sprx\libkernel.sprx` (entry point `0x19368` vs `0x286c8`, only 39% of
  the shared prefix identical), so the 298-stub set of the latter is not
  automatically the web subset.
* Offline validation of the census algorithm against the full
  `ps4_sprx\libkernel.sprx`: **302 hits, 298 distinct numbers, 1..677**. All
  302 sit in text offsets **0x479..0x2ba0** (a compact table in the first 11 KB)
  and 297 are on a 16-byte boundary; the Sony subset (117 numbers) spans
  0x17f0..0x27b0. So the 0..0x40000 window is ample, and the 16-byte scan used
  by `seedStubs()` is not the problem (`STUBS seeded=0 scanned=24` proves it
  resolved all 24 numbers it needed).
* p12 adds `censusStubs()`/`probeCensus()`: every byte of the live
  `libkernel_web` text in 0..0x40000, `49 89 ca 0f 05` tail verified, printing
  count, min/max, alignment histogram, the hit-offset block, the full number
  list and the Sony-range subset. `probeUngated()` now runs off that set.

If the census shows only numbers `< 500`, then Sony's syscall range is closed to
WebKit for good and the 14.04 hunt must move to ordinary FreeBSD syscalls that
`libkernel_web` does export — the same class of bug as afterglow's own (a
cdev/kqueue lifetime bug), not a Sony ioctl.
