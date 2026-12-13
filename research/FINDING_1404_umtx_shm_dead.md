# FINDING — CVE-2024-43102 (UMTX_OP_SHM UAF) is NOT present in the PS4 14.04 kernel

**Date:** 2026-12-12
**Status:** CLOSED — the last active kernel-bug lead (FreeBSD-SA-24:14.umtx) does not apply.

## Why this lead was interesting
CVE-2024-43102 / FreeBSD-SA-24:14.umtx is a 2024 UMTX_OP_SHM use-after-free
(concurrent `UMTX_SHM_DESTROY` drops the registry refcount too many times).
It is not in the psdevwiki PS4 kernel-bug list, so it *could* have survived on
PS4. If present and reachable from libkernel_web, it would be a fresh 14.04 bug.

## The decisive facts (from the 14.04 kernel image)

Kernel image: `C:\Users\iDntUseModz\Desktop\mkv_gen\_scratch\kernel_1404.bin`
(text LOAD file `0x0`, VA `0xffffffffca688000`, so `file = VA - 0xffffffffca688000`).

### 1. `_umtx_op` (syscall 454) handler = `0xffffffffcaa1f100`
```
mov  eax, [rsi+8]          ; uap->op
cmp  rax, 0x17             ; op <= 23 ?
ja   .einvalid
lea  rcx, [rip+0xd766ec]   ; -> 0xffffffffcb795800  (op_table, file 0x110d800)
jmp  qword ptr [rcx + rax*8]
.einvalid:
mov  eax, 0x16             ; EINVAL
ret
```
**Only ops 0..23 are dispatchable. Any op > 23 returns EINVAL.**

### 2. The kernel's umtx is FreeBSD 9.x/10.x-era, not 11+
`_umtx_op` op numbering is the OLD layout, proven by handler bodies:
- op0 = `do_lock` (big)               -> UMTX_OP_LOCK
- op1 = `do_unlock` (`mov rdi,[rsi]; mov rsi,[rsi+0x10]; jmp`)  -> UMTX_OP_UNLOCK
- op2 = wait (loop)                   -> UMTX_OP_WAIT
- op3 = wake (tailcall `do_wake`)     -> UMTX_OP_WAKE
FreeBSD 11+ renumbers op0/op1 to RESERVED (unimpl); this kernel does not.

FreeBSD 9.3 `sys/sys/umtx.h`: `UMTX_OP_MAX = 23`, ops 0..22, **no `UMTX_OP_SHM`**
(SHM was introduced in FreeBSD 11.0 and only appears at op 25 in 11.4).

### 3. Op 23 (the only op Sony added beyond 9.3's 0..22) is `MUTEX_WAKE2`
`0xffffffffcaa22740` starts:
```
mov  r14, [rsi+0x10]      ; uap->val (mutex flags)
mov  rbx, [rsi]           ; uap->obj
mov  eax, r14d
and  eax, 0xc             ; flags & (UMUTEX_PRIO_INHERIT|UMUTEX_PRIO_PROTECT)
je   .type4
cmp  eax, 8  ; -> .type6
mov  r13d, 0x16           ; EINVAL default
cmp  eax, 4  ; jne -> EINVAL
...
.type4: esi=4 (TYPE_NORMAL_UMUTEX) ; .type6: esi=6 (TYPE_PP_UMUTEX) ; ==4: esi=5 (TYPE_PI_UMUTEX)
call umtx_key_get(obj, type, share=flags&1, &key)
```
This is **exactly** FreeBSD 9.3 `do_wake2_umutex` (kern_umtx.c L1381-1404):
```
switch (flags & (UMUTEX_PRIO_INHERIT | UMUTEX_PRIO_PROTECT)) {
case 0:                        type = TYPE_NORMAL_UMUTEX;  break;  // 4
case UMUTEX_PRIO_INHERIT:      type = TYPE_PI_UMUTEX;      break;  // 5
case UMUTEX_PRIO_PROTECT:      type = TYPE_PP_UMUTEX;      break;  // 6
default: return (EINVAL);
}
umtx_key_get(m, type, GET_SHARE(flags), &key);
```
9.3 `enum umtx_type`: 0=SIMPLE_WAIT,1=CV,2=SEM,3=SIMPLE_LOCK,**4=NORMAL_UMUTEX,
5=PI_UMUTEX,6=PP_UMUTEX**,7=RWLOCK,8=FUTEX. So the {4,5,6} are umutex types,
**not** SHM.

### 4. No SHM code anywhere in the image
`0xffffffffcaa1de40` is `umtx_key_get(addr,type,share,key)` (writes `key->type=type`,
computes hash `(obj+off)*0x9e370001>>23`). The chain-walk helpers
`0xffffffffcaa1f6b0` (list unlink, decrements `[container+0x40]` only inside the
`if (flags & LINKED)` branch) and `0xffffffffcaa1e0e0` are the classic **umtxq**
wait-queue machinery, not the shm registry.

Whole-image string scan:
```
umtx_shm     0 hits
ushm_reg     0 hits
OBJ_UMTXDEAD 0 hits
umtxshm      0 hits
```
(RO segment is encrypted so string absence alone is not proof — but combined with
the op-table bound and handler bodies it is conclusive: this umtx has no SHM.)

## Conclusion
- `UMTX_OP_SHM` does not exist in the 14.04 kernel's `_umtx_op`; there is no
  `umtx_shm_create_reg` / `umtx_shm_unref_reg` / `UMTX_SHM_DESTROY` path.
- Even if the code existed, ops > 23 are hard-rejected by the dispatcher.
- **CVE-2024-43102 / FreeBSD-SA-24:14.umtx is NOT reachable on PS4 14.04.**
  The last active kernel-bug lead is closed.

Because 14.02 and 14.04 kernels are identical except `apm_clone` removal, the
same is true on 14.02 — this was never a PS4 bug.
