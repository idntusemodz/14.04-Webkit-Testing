# FINDING 1404 — corrected WebKit-reachable surface (inline capability gates)

Date: 2026-12-12
Kernel: `mkv_gen\_scratch\kernel_1404.bin`
Supersedes the count in `FINDING_1404_reachable_surface.md` (109 → **81**).

## The error that was corrected

`PRIVMAP_1404.txt` (built by `_gate3.py`) classified a handler as GATED only
when it called `priv_check` (`0xffffffffca7ec620`) or one of the
`0xffffffffcaa3b430`–`0xffffffffcaa3b7ff` helpers **as its first action**.
It missed handlers that perform the capability test *inline in the body*,
mid-function, and branch to `EPERM` on failure.

Concrete example: `get_paging_stats_of_all_objects` (618) was listed UNGATED,
but at `0xffffffffca886d2c` it calls `0xffffffffcaa3b270` and, if the result is
zero, jumps to `0xffffffffca88707b` → `r12d = 1` (EPERM). It is gated.

## The capability-helper family (fully decoded)

Every helper is a pure predicate over `struct ucred` (arg in `rdi`). Return 1 =
"has capability". `cred+0x58` = authid (64-bit), `cred+0x60`/`+0x68` = flag
words, `cred+0x5f`/`+0x6f`/`+0x82` = byte flags.

| helper | test | meaning |
|---|---|---|
| `caa3b270` | `(cred[0x60] >> 62) & 1` | bit 62 of flag word 0 |
| `caa3b290` | `(cred[0x60] >> 61) & 1` | bit 61 |
| `caa3b2b0` | `(cred[0x60] >> 60) & 1` | bit 60 |
| `caa3b2d0` | `(cred[0x58] & 0xff0f000000000000) ∈ {0x3801…,0x3802…}` | authid range |
| `caa3b310`/`b390` | `cred[0x58] == 0x3800000000010003` | authid exact |
| `caa3b330` | `== 0x3800000000000006` | |
| `caa3b350` | `== 0x3800000000000036` | |
| `caa3b370` | `== 0x3800000000010002` | |
| `caa3b3b0` | `== 0x3800000000000021` or `…002d` | |
| `caa3b3f0` | `== 0x3800000000000022` or `…002e` | |
| `caa3b430` | `== 0x3800000000000007` | the "standard app" authid |
| `caa3b450` | `== 0x380000000000000f` | |
| `caa3b470` | `== 0x3800000000000010` | |
| `caa3b490` | `== 0x380000000000001f` | |
| `caa3b4b0`/`b4d0` | `== 0x3800000000020001/2` | |
| `caa3b4f0` | `(cred[0x58] + 0xc7ffffffefffffff) < 2` | authid in {0x3800000010000001,2} |
| `caa3b510` | `== 0x3800000010000009` | |
| `caa3b530` | `== 0x3800000010000005` | |
| `caa3b550` | `== 0x3800000010000010` | |
| `caa3b570` | bit-test table `0x1d003` over `cred[0x58]+0xc7ffffffeffffffd`, idx ≤ 0x10 | |
| `caa3b5a0` | `== 0x3800000010000003` | |
| `caa3b5c0` | bit-test table `0x6001` over `…fc`, idx ≤ 0xe | |
| `caa3b5f0` | `== 0x380000001000000f/13` | |
| `caa3b630` | `== 0x380000000000001e` | |
| `caa3b650` | `== 0x3800800000000020` | |
| `caa3b670` | `== 0x3800000000000003` | |
| `caa3b690` | `== 0x3800000000000004` | |
| `caa3b6b0` | `== 0x380000000000003b` | |
| `caa3b6d0` | `cred[0x6f]&0x20 && cred[0x82]&0x80` | debug/jailbreak bits |
| `caa3b6f0` | `cred[0x6f]&0x40 && cred[0x82]&0x80` | |
| `caa3b710` | `cred[0x6f]&0x20 && cred[0x82]&0x40` | |
| `caa3b730` | `cred[0x6f]&0x40 && cred[0x82]&0x40` | |
| `caa3b750` | `(cred[0x68]>>62)&1` OR `(cred[0x68]>>56)&1`→`caaa8240` OR `cred[0x5f]==0x31`→`caaa9040` | jitshm gate |
| `caa3b7a0` | `cred[0x6f] & 1` | |
| `caa3b7b0` | `(cred[0x68]>>61)&1` OR same OR-paths | jitshm gate 2 |

So the "GATED" decision is: **does the handler call any address in
`[caa3b270, caa3b800)` (or `priv_check`) and branch to an error return when the
predicate is false?**

## Result: 28 more handlers are gated, leaving 81 ungated

Newly-gated (inline cap test → EPERM):

```
533 jitshm_create        (caa3b750/7b0/6d0/6f0)
534 jitshm_alias         (caa3b750/7b0)
535 dl_get_list          (caa3b430)
536 dl_get_info          (caa3b430)
594 dynlib_load_prx      (caa3b5c0)
600 sandbox_path         (caa3b270)
601 mdbg_service         (caa3b270 x2, caa3b470, caa3b430 x3)
604 dl_get_metadata      (caa3b430)
610 budget_get_ptype     (caa3b270)
611 get_paging_stats_of_all_threads (caa3b270)
612 get_proc_type_info   (caa3b750/7b0/4f0/510/570)
613 get_resident_count   (caa3b270)
615 get_resident_fmem_count (caa3b270)
618 get_paging_stats_of_all_objects (caa3b270)
623 get_gpo              (caa3b270)
627 get_cpu_usage_all    (caa3b270)
628 mmap_dmem            (caa3b6f0/730/5c0)
629 physhm_open          (caa3b5c0)
636 set_timezone_info    (caa3b270)
641 get_cpu_usage_proc   (caa3b270)
642 get_map_statistics   (caa3b270)
646 get_kernel_mem_statistics (caa3b270)
647 get_sdk_compiled_version  (caa3b270)
648 app_state_change     (caa3b430)
652 process_terminate    (caa3b270)
667 get_bio_usage_all    (caa3b270)
671 get_page_table_stats (caa3b270)
675 reserve_2mb_page     (caa3b430)
```

**`mdbg_service` (601) is therefore gated too** — the previously "primary
target" is not directly reachable. This closes the last big presumed-open
RPC.

## The 81 truly-ungated handlers

Handlers with **no** capability gate in body or at depth-1:

```
538 evf_create        539 evf_delete      540 evf_open        541 evf_close
542 evf_wait          543 evf_trywait     544 evf_set         545 evf_clear
546 evf_cancel        547 query_memory_protection  548 batch_map
549 osem_create       550 osem_delete     551 osem_open       552 osem_close
553 osem_wait         554 osem_trywait    555 osem_post       556 osem_cancel
557 namedobj_create   558 namedobj_delete 560 debug_init      563-567 opmc_*
572 virtual_query     585 is_in_sandbox   588 mname           591 dynlib_dlsym
592 dynlib_get_list   593 dynlib_get_info  595 dynlib_unload_prx 596 dynlib_do_copy_relocations
598 dynlib_get_proc_param  599 dynlib_process_needed_and_relocate
605 workaround8849    606 is_development_mode  607 get_self_auth_info
608 dynlib_get_info_ex 616 thr_get_name    617 set_gpo         619 test_debug_rwmem
620 free_stack        622 ipmimgr_call     624 get_vm_map_timestamp
625 opmc_set_hw       626 opmc_get_hw      630 physhm_unlink   632 thr_suspend_ucontext
633 thr_resume_ucontext 634 thr_get_ucontext 635 thr_set_ucontext
637 set_phys_fmem_limit 638 utc_to_localtime 639 localtime_to_utc 640 set_uevt
643 set_chicken_switches 649 dynlib_get_obj_member 653 blockpool_open
654 blockpool_map    655 blockpool_unmap  656 dynlib_get_info_for_libdbg
657 blockpool_batch  659 dynlib_get_list2  660 dynlib_get_info2 661 aio_submit
662 aio_multi_delete 663 aio_multi_wait   664 aio_multi_poll   665 aio_get_data
666 aio_multi_cancel 668 aio_create       669 aio_submit_cmd   670 aio_init
672 dynlib_get_list_for_libdbg 673 blockpool_move 674 virtual_query_all
676 cpumode_yield    677 get_phys_page_size
```

## Caveats

* "No gate at depth-1" is not proof of no gate at depth-2+; the dynlib/aio
  helpers must still be read.
* Several of these are still functionally unavailable because they operate on
  objects the web process cannot create (e.g. `physhm_unlink`, `blockpool_*`).
* `jitshm_create`/`alias` are gated, yet afterglow's own HEN stage uses jitshm —
  so either the gate is satisfiable from the browser via one of the OR-paths in
  `caa3b750`/`caa3b7b0`, or the HEN stage runs after uid=0. This must be
  settled on hardware (a p13 probe that calls `jitshm_create` and reports the
  errno).
