# p11 probe — what was ruled out, and what it asks the console

## Ruled out this round (static, 14.04 kernel image)

| target | verdict |
|---|---|
| `thr_set_ucontext` (635) @ `0xffffffffca6d5d90` | `return EOPNOTSUPP (0x4e)`. Not implemented. **DEAD** |
| `set_chicken_switches` (643) | `proc+0xb44 \|= arg0` — a memory-protection/COW knob for `mprotect` and dmem r/w. No credential effect. **DEAD** (see `FINDING_1404_chicken_switch_dead.md`) |
| `cpumode_yield` (676) | `cpumode_set(2)` then `cmovne eax, 0x16`. No user arguments, no memory effect. **DEAD** |
| `blockpool_map` inner `0xffffffffcaab1eb0` | block-index bitmap allocator: index in `r8d`, bitmap byte `[pool+0x168 + (idx>>5)]`, address built as `(idx<<16) + base`, type bitset at `[pool+0x174]`. Consistent, no missing range test visible. Not a quick win |
| `auditpipe` (only kqfilter device that frees in `d_close`) | close reads `si_drv1`, frees it, NULLs it — single-open semantics, not the afterglow "two opens share one object" shape |

Conclusion: nothing in the ungated-Sony set gives an obvious primitive; the
remaining question is reachability, not shape.

## What p11 asks the console

1. `probe openx` — ENOENT (devfs hides the node) vs EPERM/EACCES (driver
   refuses). Decides whether any device route survives at all.
   Candidates: auditpipe, audit, bpf, bpf0, tty, ptmx, console, null, zero,
   fd/0, stdin, apm, apm0, apmctl, dce, dmem0, rng, dipsw.
2. `probe ungat` — reachability of the four ungated handlers that return data:
   547 `query_memory_protection`, 572 `virtual_query`, 624
   `get_vm_map_timestamp`, 653 `blockpool_open`. Zeroed arguments; `=nostub`
   means libkernel_web has no stub for it, i.e. unreachable from WebKit.

## Artifact

`C:\Users\iDntUseModz\Desktop\afterglow-1404-probe-testers-p11.zip`
(94,550 B, 11 files; `?v=1404p11`, `sw.js` `akatsuki-v29`,
`cache.appcache` `p11 (v29)`).
