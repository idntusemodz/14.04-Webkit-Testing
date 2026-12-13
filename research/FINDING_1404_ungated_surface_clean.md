# FINDING 1404 — the 81-handler ungated surface is CLEAN (complete audit)

Date: 2026-12-12
Kernel: `mkv_gen\_scratch\kernel_1404.bin`
Companion: `FINDING_1404_reachable_surface_corrected.md` (the authoritative 81 list)

## Result

Every one of the **81 truly-ungated, WebKit-reachable Sony handlers** has now
been read instruction-by-instruction. **None contains an exploitable memory-safety
or lifetime bug that a web process can drive.** The reachable syscall surface is
clean.

This closes the last plausible "easy" lane for a browser-delivered kernel bug on
14.04. What remains is either (a) a provenance-gate bypass (below), (b) a core
FreeBSD-9 bug in the standard <500 syscall range reachable from a web stub, or
(c) an out-of-browser lane (BD-J).

## Per-family closure summary

| family | handlers | verdict |
|---|---|---|
| evf 538–546 | create/delete/open/close/wait/trywait/set/clear/cancel | refcounted through id-table; no UAF |
| osem 549–556 | create/delete/open/close/wait/trywait/post/cancel | refcounted through id-table; no UAF |
| vm 547/548/572/674 | query_memory_protection, batch_map, virtual_query, virtual_query_all | all lengths clamped (0x18 / 0x48); overflow checks present |
| namedobj 557/558 | create, delete | kmalloc(0x20)+copyinstr bounded; delete write-locked |
| dynlib 533–536/589–601/608/649/656/659/660/672 | all | either dead stubs, cred-gated, bounded copies, or require a loaded dynlib ctx a web proc cannot have |
| jitshm 533/534 | create, alias | capability-gated + size-aligned + globally capped |
| blockpool 653/654/655/657/673 | open/map/unmap/batch/move | quota'd managed vm-object pool, NOT arbitrary physmap; all range-validated |
| aio 661/662/664/665/666/668/669/678/679 | all | 662 double-free already patched; 669 count∈[1,0x80]; all alloca bounded; id_rlock state-checked |
| opmc 563–567/625/626 | enable/disable/set_ctl/set_ctr/get_ctr/set_hw/get_hw | AMD perf-counter MSRs only, range-masked |
| misc 560/585/588/595/605/606/607/616/617/619/620/624/626/630/632–640/643/652/670/676/677 | | bounded copies / own-process-only / whitelist / dead stub |

Notable individually-closed items:
- `set_chicken_switches` (643) → COW/phys tuning only, no cred/W^X (see `FINDING_1404_chicken_switch_dead.md`).
- `set_phys_fmem_limit` (637) → affects caller's own process only.
- `workaround8849` (605) → CPU-errata whitelist, no user data.
- `blockpool_unmap` (655) → fully validated (addr ≥ pool[+0x20], 16-bit align, size ≤ pool[+0x28]-addr).
- `namedobj_delete` (558) → `id_wlock` held, no UAF.
- `kqueueex` (141) → 31-byte name into 0x108-B object, no overflow.
- `thr_*_ucontext` (632/633/634) → scoped to caller's own process.

## The provenance gate — SOLVED (see `FINDING_1404_provenance_gate_semantics.md`)

The syscall entry (`syscallenter`, `0xffffffffca688390`) validates that the raw
`syscall` instruction was issued from a genuine `libkernel_web` stub. If the
shape check fails, it still allows the call when `*(proc+0x340)+0x104 != 0`
(`0xffffffffca688520`). `proc+0x340` is the 0x110-byte dynlib context built by
`dynlib_proc_initialize` (`0xffffffffcaa3ea90`), called only from
`exec_self_imgact`.

The definitive result: `+0x104` is set **at exec time** from whether the SELF has
a `PT_DYNAMIC` program header (`0xffffffffcaafee89` sets `imgact+0x208=1`):

| SELF | `imgact+0x208` | `ctx+0x104` | provenance |
|---|---|---|---|
| dynamic (WebKit content process) | 1 | 0 | **ENFORCED** |
| static | 0 | 1 | **DISABLED** (all syscalls) |

No runtime writer exists. A dynamic process (the browser) therefore cannot flip
`+0x104`; only exec'ing a **static signed SELF** would open the gate. This is the
structural reason the browser lane is closed, and it explains why BD-J/Bonk (a
static host) can call arbitrary syscalls.

## execve / kern_exec (CVE-2026-49415 lead)

`sysent[59]` handler `0xffffffffca8c84d0` → `exec_copyin_args`
(`0xffffffffca8c8530`) → `kern_exec` (`0xffffffffca8c87d0`).
This is **stock FreeBSD-9 `kern_exec`**:

- `exec_copyin_args` allocates the `NCARGS` (0x40000) arg buffer, copies each
  string with `copyinstr` bounded by the *remaining budget* `[imgp+0x30]`
  (starts 0x40000, decremented per string). argc/argv counters incremented.
  No integer overflow, no unbounded copy.
- `kern_exec` builds the standard `image_params` (0x230 B) via `kmalloc` and
  runs the normal `namei`/`exec` sequence on the already-copied kernel path.

The specific 2026 execve-TOCTOU shape the scanner flags is **not present** in
this 14.04 build's copy path — the path and argv/envp are copied once into
kernel memory and never re-read from userland. **Closed** (for this shape).

## Bottom line

The browser lane has no derivable kernel primitive:
- 81 ungated Sony handlers: clean.
- provenance gate: not bypassable.
- execve TOCTOU shape: absent.

The remaining options are the full FreeBSD-9 standard syscall surface (very
large, low yield), or leaving the browser lane (BD-J via Bonk, which needs its
C2 session key).
