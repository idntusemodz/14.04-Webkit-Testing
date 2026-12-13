# The reachable Sony surface, measured

Status: **census complete on hardware, 2026-12-13** (`?afterglow=fuzz&case=stubs`,
p33). This is the first time the reachable set was *measured* instead of
assumed.

## 1. What the census found

A full `0x200000`-byte sweep of `libkernel_web` found **296** distinct syscall
stubs (`hits` 297, one duplicate number). Numbers run `1..677`.

| bucket | count |
|---|---|
| total stubs | 296 |
| Sony-range stubs (`>= 500`) | 117 |
| Sony stubs whose handler is `UNGATED` | **109** |
| Sony stubs whose handler is `GATED[...]` | 7 |
| Sony handlers that exist but have **no** stub | 34 |
| stub number `522` (`pselect`) | not in the sysent map at all |

So the honest reachable attack surface is **109 ungated syscalls**, not the
"680 syscalls" the table suggests. The other 34 ungated handlers in the table
are unreachable because no `libkernel_web` stub calls them.

### The 7 gated-but-reachable

`532 regmgr_call`, `559 set_vm_container`, `586 dmem_container`,
`587 get_authinfo`, `602 randomized_path`, `603 rdup`, `658 fdatasync`.

### The 34 ungated handlers with no stub (unreachable)

`530,531,537,561,562,568-571,573-584,589,590,597,609,614,621,631,644,645,650,651,678,679`

Many of these are the `obs_*`/`budget_*`/`dynlib_*` numbers that simply are not
exported to the web process.

## 2. Two immediate closures

Both were on the "juicy name" list and both are stubs:

```
test_debug_rwmem   @ ca9f1e30   mov eax, 0x4e ; ret        -> ENOSYS
thr_set_ucontext   @ ca6d5d90   mov eax, 0x4e ; ret        -> ENOSYS
```

`0x4e` is 78. `thr_get_ucontext` (634) is real and copies `0x4c0` bytes out;
its **set** counterpart is deleted. So ucontext is read-only from userland.

`debug_init` (560) is real but trivial: it stores `arg0` into a global once and
returns `0` (or `0x10` if a second caller passes a different value). No pointer
is dereferenced.

## 3. The capability model, pinned

Every handler that looked "credential gated" in the scoping pass calls one of a
family of tiny predicates at `0xffffffffcaa3b270 .. caa3b820`. They are one to
four instructions and they all read the same credential object:

| predicate | test |
|---|---|
| `caa3b270` | `(cred+0x60 >> 0x3e) & 1` |
| `caa3b290` | `(cred+0x60 >> 0x3d) & 1` |
| `caa3b2b0` | `(cred+0x60 >> 0x3c) & 1` |
| `caa3b430` | `cred+0x58 == 0x3800000000000007` (exact) |
| `caa3b450` | `cred+0x58 == 0x380000000000000f` |
| `caa3b470` | `cred+0x58 == 0x3800000000000010` |
| `caa3b5c0` | `cred+0x58 - 0x3800000000000004 in {0,13,14}` |
| `caa3b6d0/6f0/710/730` | `(cred+0x6f & 0x20/0x40)` **and** `(cred+0x82 & 0x80/0x40)` |
| `caa3b750/7b0` | bit `0x3e`/`0x3d` of `cred+0x68`, plus `cred+0x5f == 0x31` |

`cred+0x58` is a **capability word** compared against exact magic constants.
Those constants encode a *specific process type's* full capability set; a
browser process does not have them. That is why `mmap_dmem`, `physhm_open`,
`process_terminate`, `reserve_2mb_page`, `jitshm_create` and the `dynlib_load`
path all refuse.

**29 of the 109 ungated handlers call at least one of these predicates.**

## 4. Never touched by any case (52 of 109)

The fuzzer names 57 of the 109. These 52 have never had a single call:

| n | name | n | name |
|---|---|---|---|
| 533 | jitshm_create | 611 | get_paging_stats_of_all_threads |
| 534 | jitshm_alias | 612 | get_proc_type_info |
| 535 | dl_get_list | 613 | get_resident_count |
| 536 | dl_get_info | 615 | get_resident_fmem_count |
| 563-567 | opmc_* | 617 | set_gpo |
| 591 | dynlib_dlsym | 618 | get_paging_stats_of_all_objects |
| 592 | dynlib_get_list | 619 | test_debug_rwmem (stub) |
| 593 | dynlib_get_info | 623 | get_gpo |
| 594 | dynlib_load_prx | 625 | opmc_set_hw |
| 595 | dynlib_unload_prx | 626 | opmc_get_hw |
| 596 | dynlib_do_copy_relocations | 627 | get_cpu_usage_all |
| 598 | dynlib_get_proc_param | 628 | mmap_dmem |
| 599 | dynlib_process_needed_and_relocate | 629 | physhm_open |
| 600 | sandbox_path | 635 | thr_set_ucontext (stub) |
| 601 | mdbg_service | 636 | set_timezone_info |
| 604 | dl_get_metadata | 641 | get_cpu_usage_proc |
| 605 | workaround8849 | 642 | get_map_statistics |
| 606 | is_development_mode | 646 | get_kernel_mem_statistics |
| 607 | get_self_auth_info | 647 | get_sdk_compiled_version |
| 608 | dynlib_get_info_ex | 648 | app_state_change |
| 610 | budget_get_ptype | 649 | dynlib_get_obj_member |
| 652 | process_terminate | 656 | dynlib_get_info_for_libdbg |
| 659 | dynlib_get_list2 | 660 | dynlib_get_info2 |
| 671 | get_page_table_stats | 672 | dynlib_get_list_for_libdbg |
| 675 | reserve_2mb_page | | |

Of these, 31 call a capability predicate (so they are structurally refused) and
**21 do not call one directly**: the `dynlib_*` getters/unload/copy_relocations
group, `opmc_*`, `dl_*`, `is_development_mode`, `get_self_auth_info`,
`set_gpo`/`get_gpo`, `set_timezone_info`, `get_sdk_compiled_version`,
`get_*_statistics`.

That 21 is the only place left where a user-controlled pointer reaches kernel
code without an obvious credential check.

## 5. Caveat

The "calls a capability predicate" test is a **direct-call scan**. It will miss
an inlined check, a check behind an indirect call, or a check in a callee of a
callee. It is a ranking tool, not a proof. Several PRIVMAP entries in the
`ca9f1xxx` neighbourhood also decode mid-function, so the table's `size` field
is not reliable for every row; the census numbers themselves are reliable.

## 6. What this changes

- The reachable set is now known exactly: **109 ungated + 7 gated**.
- 2 of the most promising names are dead stubs.
- The credential gate is a concrete, named predicate family, not a vague
  "sandbox check". Every gated handler can be classified by which predicate it
  calls.
- The remaining honest hunting ground is the 21 never-touched handlers with no
  direct capability predicate — almost all of them **getters**, plus
  `dynlib_unload_prx` and `dynlib_do_copy_relocations`.

## 7. Next

Offline, in order:

1. Disassemble the 21 and record, per handler: argument shape, whether it
   writes to a user pointer, and whether the pointer is validated.
2. Rank by "writes kernel-controlled data through a user-supplied address" —
   the only shape that yields a leak or a write primitive.
3. Only then write a probe case, and only for the handlers that survive (2).

**Done — see `FINDING_1404_untouched_handlers.md`.** All 24 were disassembled:
none writes kernel data through an unvalidated user pointer. The only hardware
write is `opmc_set_hw` (masked AMD MSRs `0xC0010230..6`); the only actions need
a per-process `dynlib` context. The reachable ungated surface is closed.
