# PS4 14.04 — the complete reachable kernel surface (offline, definitive)

Date: 2026-12-12
Kernel: `mkv_gen\_scratch\kernel_1404.bin` (identical to 14.02 except `apm_clone`)
Derived from: full `ps4_sprx\libkernel.sprx` stub table + `PRIVMAP_1404.txt`

## Why this supersedes the p12 census as a *discovery*

`libkernel_web.sprx` on disk is truncated (48,180 B of a 328,496 B text
segment) and contains **zero real `syscall` instructions** in the part we hold
— its two `0f 05` byte pairs are immediates inside `movabs` constants. So the
live stub set cannot be read offline from *that* file.

But `ps4_sprx\libkernel.sprx` is complete and its stub table is a compact block
in text offsets `0x479..0x2ba0`: **302 hits, 298 distinct numbers**. Every
syscall a WebKit process can issue is a subset of that set, because both modules
are built from the same source tree and `libkernel_web` only *removes* exports.

So the reachable surface is now a computed set, not a guess:

| class | count |
|---|---|
| distinct libkernel stubs | **298** |
| standard FreeBSD stubs (< 500) | **181** |
| Sony stubs (500..700) | **117** |
| > 700 | 0 |

Intersecting the 117 Sony stubs with the 127 UNGATED handlers in
`PRIVMAP_1404.txt` gives **109 NONE-class handlers that are reachable**, and
**18 that are unreachable and must be dropped**:

```
unreachable (UNGATED but no stub):
 561 suspend_process        562 resume_process        568 budget_create
 569 budget_delete           570 budget_get             571 budget_set
 573 mdbg_call               589 dynlib_dlopen          590 dynlib_dlclose
 597 dynlib_prepare_dlclose  609 budget_getid           614 prepare_to_suspend_process
 621 suspend_system           631 resume_internal_hdd    650 budget_get_ptype_of_budget
 651 prepare_to_resume_process 678 get_aio_debug_submit_info 679 get_aio_debug_request_info
```

Note `573 mdbg_call` has **no** stub — the earlier p11 interest in it was
misdirected. The reachable mdbg entry is **601 `mdbg_service`**.

## Correction to `FINDING_1404_syscall_reach_gate.md`

That file said the stub set is "a hard, ring-0-enforced boundary". That is
**too strong**. The real allow condition in `amd64_syscall` is:

```
ca6884ca  cmp dword [rbp-0x88], 0x1a1     ; nr == sigreturn ?
ca6884d4  jne  ca688505
   ... sigreturn: extra check that tf_rip is inside the signal-trampoline
       window  ([[proc+0x880]+0x50] signed size added to a base) ...
ca688505  test rax, rax                   ; rax = proc->p_sceParam (proc+0x340)
ca688508  jne  ca688520
ca68850a  jmp  ca68852d                   ; no sce_param -> ALLOW
ca688520  cmp dword [rax+0x104], 0
ca688527  je   ca688710                   ; == 0 -> REJECT
                                          ; != 0 -> fall through to ALLOW
```

So everything hinges on **`sce_param->[0x104]`**:

* **`!= 0`** → the provenance check is *disabled* for this process and any
  syscall number is reachable with a hand-written stub (this is what
  `afterglow-g.js` `openRing0` relies on).
* **`== 0`** → only real `libkernel_web` stubs are reachable, i.e. exactly the
  table above.

The reject path is not free to probe:

```
ca688710  call 0xffffffffcaa41eb0      ; returns proc->[0xb40]  (a user-writable dword!)
ca688718  cmp  eax, 0x14fffff
ca68871d  ja   0xffffffffca68872f
ca68871f  cmp  dword [rbp-0x88], 0x154 ; nr == sigprocmask ?
ca688729  je   0xffffffffca68853a     ; -> ALLOW
ca68872f  ...  printf("Kernel: The application directly issues a syscall instruction (%...")
ca688792  call 0xffffffffcaa3bb10      ; = (0xffffffffcaaa84e0() == 1)
ca688799  je   0xffffffffca688801     ; == 0 -> PANIC (code 0xa002030a)
ca688815  mov  r12d, 0xfffffffe        ; else return -2
```

`0xffffffffcaaa84e0` tests bit 2 of `byte [0xffffffffcc8545d0 + 0x36]` (a
global config word). On a retail unit that bit is normally clear, so a rejected
raw-stub syscall **panics**. Do not ship that as a default probe.

`0xffffffffcaa41eb0` is literally `return *(u32 *)(proc + 0xb40)`, and
`0xffffffffcaa41ec0` *writes* `proc+0xb40` from user memory at
`[sce_param+0xc8]+0x10` — so `proc+0xb40` is user-influenced. It only gates the
`sigprocmask` exemption, though, so it is not itself a bypass.

## Is the gate even the bottleneck? No.

`openRing0` requires `sysent[11]` to already be patched to `jmp [rsi]`. That
patch is written by the *kernel exploit's* stage-1. Without a kernel write
primitive there is no `sysent[11]` patch, hence no `openRing0`, hence the gate
question is downstream of the real problem. And once a kernel write primitive
exists, `[sce_param+0x104]` can simply be set to 1 — the gate stops mattering.

**Conclusion: the bottleneck is a kernel memory-corruption bug reachable from
the WebKit process. The gate and the census only bound which handlers that bug
may live in.**

## The reachable surface, ranked by attack surface

Instruction counts are from `PRIVMAP_1404.txt`.

| nr | name | insns | why it is interesting |
|---|---|---|---|
| **601** | **mdbg_service** | **5632** | 32-command jump table (`cmd = args[0]`, `cmd <= 0x20`), **no entry gate before the dispatch**, many `copyin`/`copyout`/`malloc`/`free`. Biggest surface in the kernel. |
| 663 | aio_multi_wait | 2546 | AIO completion array walk |
| 625 | opmc_set_hw | 2368 | performance-counter HW programming |
| 665 | aio_get_data | 2105 | copies AIO results out |
| 666 | aio_multi_cancel | 2073 | AIO cancellation |
| 667 | get_bio_usage_all | 1311 | variable-length copyout |
| 627 | get_cpu_usage_all | 1260 | per-thread array |
| **548** | **batch_map** | **1245** | maps an array of regions; count at `args+0x18` |
| 652 | process_terminate | 1184 | |
| 572 | virtual_query | 1010 | VM-map walker, possible infoleak |
| 629 | physhm_open | 1009 | physical shared memory |
| 641 | get_cpu_usage_proc | 983 | |
| 615 | get_resident_fmem_count | 939 | |
| 642 | get_map_statistics | 938 | VM-map walker |
| 618 | get_paging_stats_of_all_objects | 924 | |
| 611 | get_paging_stats_of_all_threads | 834 | |
| 639 | localtime_to_utc | 824 | time conversion, struct in/out |

## Handlers checked this session and found safe / dead

| nr | name | verdict |
|---|---|---|
| 619 | test_debug_rwmem | **dead** — `mov eax,0x4e; ret` (EOPNOTSUPP) |
| 643 | set_chicken_switches | only `or dword [proc+0xb44], <user dword>` — set-only, cannot clear (confirms the earlier "dead" finding) |
| 560 | debug_init | one-shot global set; returns EBUSY if already set |
| 669 | aio_submit_cmd | correct: `count ∈ 1..128`, buffer `count*0x28`, `copyin` exactly `count*0x28` |
| 634 | thr_get_ucontext | looks up lwpid **within own proc only**, copyout own registers |
| 635 | thr_set_ucontext | `mov eax,0x4e; ret` (EOPNOTSUPP) |
| 417 | sigreturn | hardened: `mc_len < 4`, flags masked with `0xFFDAB22A`, `mc_flags`/`fpformat` validated |
| 548 | batch_map | flags validated with mask `0xe0bffb6f`, count `>= 0`, `count<<5` cannot wrap 64-bit, `copyin` faults before any allocation |
| — | `/dev/rng` ioctl | two ioctls, fixed 0x14-byte copyout only |
| — | `/dev/dipsw` ioctl | scalar |

## What is actually left

1. **601 `mdbg_service`** — the one large, ungated, reachable RPC. Read all 32
   command handlers; look for a `copyin` whose length comes from user data
   without a matching allocation, or an array index taken from user data.
2. **663/665/666 `aio_multi_*`** — AIO in this kernel is a Sony reimplementation
   (`kern_aio.c`), not the FreeBSD one; the completion arrays are the risk.
3. **572/642/674 VM-map walkers** — even if they are only infoleaks, a kernel
   pointer leak plus any write would be enough.
4. **181 standard FreeBSD stubs** — this is the *same* bug class as afterglow's
   own (a cdev/kqueue lifetime bug), and it is now a bounded list rather than a
   guess. `kqueueex` (141), `mtypeprotect` (379), `netcontrol` (99), `socketex`
   (113), `procfil`-adjacent `sysarch` (165), `revoke` (56) and `sendfile`
   (393) are the Sony-specific ones in that list.
