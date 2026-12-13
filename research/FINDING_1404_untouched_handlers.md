# The never-touched reachable handlers: pass 2

Status: **static audit complete, 2026-12-13.** Follows
`FINDING_1404_reachable_surface.md`. This closes the last open question in the
Sony-syscall surface: *do any of the reachable-but-never-fuzzed handlers give a
memory primitive?*

**Answer: no.** Every one of the 24 handlers either calls a capability
predicate, copies through the validated `copyout`, requires a per-process
`dynlib` context, or only touches bounded hardware registers.

## 1. Scope

`FINDING_1404_reachable_surface.md` narrowed 109 ungated reachable handlers to
**24** that had never been called by any fuzz case *and* did not directly call a
capability predicate. Those 24 were disassembled from
`kernel_1404.bin` (text VA `0xffffffffca688000`), resolving handler addresses
from `PRIVMAP_1404.txt` (UTF-16).

## 2. The `copyout` guard (the thing that makes the getters safe)

All the getters that write to a user pointer go through one helper:

```
ca945bc0  copyout(dst=user, src=kernel, n)
    mov rax, rsi ; add rax, rdx ; jb  fail     ; overflow check
    movabs rcx, 0x800000000000
    cmp rax, rcx ; ja fail                     ; dst+n must stay < 0x8000_0000_0000
    ...                                        ; (also honours a flag at proc+0x430 bit 30)
```

The `dst+n < 0x800000000000` test is the important one: it **rejects any
destination in kernel space**, so a caller cannot pass a kernel address and have
the kernel write through it. Every `get_*` / `dynlib_get_*` handler that writes
out uses this helper.

Its sibling `ca945cb0` is a plain `memcpy` used for **copyin** of a small fixed
header (usually 8 bytes). It does *not* range-check the source, but the value
read is only ever compared against a size constant (`0x160`, `0x1a8`, …) and
used as an allocation size — it is never echoed back, so it is not a leak.

## 3. Classification of all 24

| n | name | classification |
|---|---|---|
| 563 | opmc_enable | cap-gated in core (`caa3b310`, `caa3ba20`) |
| 564 | opmc_disable | cap-gated in core |
| 565 | opmc_set_ctl | cap-gated in core |
| 566 | opmc_set_ctr | cap-gated in core |
| 567 | opmc_get_ctr | cap-gated in core + validated copyout |
| 591 | dynlib_dlsym | `CAP+640` (`caa3b840`) |
| 592 | dynlib_get_list | validated `copyout` ×2 |
| 593 | dynlib_get_info | copyin header==`0x160` → worker → validated copyout |
| 594 | dynlib_load_prx | `CAP+3c0` |
| 595 | dynlib_unload_prx | requires dynlib ctx; refcounted idt lookup (tag `0x2000`) |
| 596 | dynlib_do_copy_relocations | requires dynlib ctx; no user pointer used |
| 598 | dynlib_get_proc_param | validated `copyout` ×2 |
| 599 | dynlib_process_needed_and_relocate | requires dynlib ctx; no user pointer used |
| 600 | sandbox_path | `CAP+70` |
| 601 | mdbg_service | `CAP+70/270/230` + validated copyout |
| 604 | dl_get_metadata | `CAP+110/130/230` |
| 605 | workaround8849 | writes computed value into `proc+0x398`; no pointer trust |
| 606 | is_development_mode | writes `cacde060(0)` into `proc+0x398`; no user pointer |
| 607 | get_self_auth_info | validated `copyout` of `0x88` bytes |
| 608 | dynlib_get_info_ex | copyin header==`0x1a8` → worker → validated copyout |
| 610 | budget_get_ptype | `CAP+70` |
| 611 | get_paging_stats_of_all_threads | `CAP+70` |
| 612 | get_proc_type_info | `CAP+550/5b0/2f0/310/370/640` + validated copyout |
| 613 | get_resident_count | `CAP+70` + validated copyout |
| 615 | get_resident_fmem_count | `CAP+70` + validated copyout |
| 617 | set_gpo | device-id gate `== 0x8101`, then indirect call to a global handler |
| 618 | get_paging_stats_of_all_objects | `CAP+70` |
| 619 | test_debug_rwmem | **stub** `mov eax,0x4e; ret` |
| 623 | get_gpo | `CAP+70` + validated copyout |
| 625 | opmc_set_hw | **writes masked AMD MSRs** (see §5) |
| 626 | opmc_get_hw | reads MSRs, validated copyout |
| 627 | get_cpu_usage_all | `CAP+70` |
| 628 | mmap_dmem | `CAP+4f0/530/3c0` |
| 629 | physhm_open | `CAP+3c0` |
| 635 | thr_set_ucontext | **stub** `mov eax,0x4e; ret` |
| 636 | set_timezone_info | `CAP+70` |
| 641 | get_cpu_usage_proc | `CAP+70` + validated copyout |
| 642 | get_map_statistics | `CAP+70` + validated copyout |
| 646 | get_kernel_mem_statistics | `CAP+70` + validated copyout |
| 647 | get_sdk_compiled_version | `CAP+70` |
| 648 | app_state_change | `CAP+230` |
| 649 | dynlib_get_obj_member | walks module list, returns member pointer (info leak) |
| 652 | process_terminate | `CAP+70` + `proc+0xb0` |
| 656 | dynlib_get_info_for_libdbg | copyin header==`0x160` → worker → validated copyout |
| 659 | dynlib_get_list2 | tail-call into `592`'s worker (validated copyout) |
| 660 | dynlib_get_info2 | validated copyout |
| 671 | get_page_table_stats | `CAP+70` |
| 672 | dynlib_get_list_for_libdbg | tail-call into `592`'s worker |
| 675 | reserve_2mb_page | `CAP+230` |

(The `CAP+xx` values are offsets into the predicate family `caa3b200..caa3b900`
documented in the previous finding.)

## 4. The `dynlib_*` cluster — the only "action" family

Ten handlers (591–596, 598, 599, 608, 649, 656, 659, 660, 672) touch the
dynlib subsystem. All of them begin with the same two gates:

```
rbx = [proc+0x340]                 ; dynlib context for this process
if (!rbx)                      -> error 1
if (![[rbx+0x10]+0x150])       -> error 1
```

So they are only reachable when the calling process actually owns a dynlib
context. Beyond that gate:

- **Getters** (593, 608, 656, 659, 660, 672, 592) copyin a fixed header, require
  it to equal the expected struct size (`0x160` / `0x1a8`), allocate that many
  bytes, fill from the module list, and `copyout` through the validated helper.
- **`dynlib_get_obj_member` (649)** reads a user byte `idx`, rejects `idx-1 > 7`,
  indexes a jump table of 8 member offsets, reads a pointer out of the module
  node, and returns it. That is a **module-address info leak**, not a write.
- **`dynlib_unload_prx` (595)** does `dec id`, looks the id up in the process's
  own id table with tag `0x2000`, and unloads the object it finds. It cannot
  touch an id the process did not create.
- **`dynlib_do_copy_relocations` (596)** and
  **`dynlib_process_needed_and_relocate` (599)** take no user data at all — they
  operate on the module already attached to the context.

No raw store to a user pointer, no user-controlled index into a kernel array.

## 5. `opmc_set_hw` (625) — the one handler that writes hardware

This is the only surviving handler that writes a user value into a machine
register. Shape:

```
sub = [rsi]          ; must be 1..12 (jump table)
idx = [rsi+0x10]     ; must be 0..3
val = [rsi+0x18]     ; 64-bit user value
if (val & 0xf0fffff0ff7f0000) -> EINVAL     ; bit mask
...
lea ecx, [idx*2 - 0x3ffefdd0]               ; MSR number
mov eax, val ; mov rdx, val>>32
wrmsr
```

`idx*2 - 0x3ffefdd0` over `idx ∈ {0,1,2,3}` gives the **even** MSRs
`0xC0010230, 0xC0010232, 0xC0010234, 0xC0010236` (AMD-family). `opmc_get_hw`
(626) reads the matching odd MSRs `0xC0010231/3/5/7` and `0xC0010241`.

The value is masked and the register number is bounded to four choices. This is
PMC / clock-config hardware, not a memory-mapping or permission register, and it
does not provide a code-execution primitive. It is worth a hardware probe later
only to confirm the mask and the `EINVAL` paths behave — not because it looks
exploitable.

## 6. `set_gpo` (617) — gated by platform identity

```
if (!ca862440())            -> return 0     ; ca862440 compares a device word == 0x8101
fn = *(global_0x1fae297)
if (!fn)                    -> return 0
fn(*(fn_obj+0x10), [rsi])   ; indirect tail call
```

`ca862440` copies a 16-byte platform descriptor and returns true only when the
word at `+0x24` equals `0x8101`. On a non-matching platform `set_gpo` is a
no-op. The indirect call target is a driver-installed function pointer, not
user-influenced.

## 7. The two `proc+0x398` writers

`workaround8849` (605) and `is_development_mode` (606) both write into
`proc+0x398`, which is the "last id/fd returned" scratch field used by
`getpid`-style calls. `605` only does so for five hard-coded compatibility
magic numbers; `606` writes the return of `cacde060(0)`. Neither trusts a user
pointer, so the effect is limited to clobbering the caller's own scratch field.

## 8. Verdict

The reachable, ungated Sony syscall surface is now fully accounted for:

- **57** handlers have been exercised by fuzz cases (clean).
- **2** of the "juicy" names are `ENOSYS` stubs.
- **29** ungated handlers call a capability predicate.
- The **remaining 24** are classified above: validated getters, dynlib-context
  actions, bounded hardware access, or scratch-field writes.

**There is no handler in the reachable set that writes kernel-controlled data
through an unvalidated user pointer.** The 14.04 kernel escalation is therefore
not sitting in an obvious Sony-syscall argument bug reachable from
`libkernel_web`. The next honest directions are (a) the WebKit-side post-RCE
primitives the exploit already has, or (b) a race in a validated handler rather
than a missing check.

## 9. Caveats

- Direct-call scanning misses inlined or indirect capability checks; every
  candidate here was also read by hand, which is why `opmc_*` and `set_gpo`
  show gates that the scan could not see.
- `PRIVMAP_1404.txt` sizes are unreliable for a few rows (tiny trampolines were
  merged), so handler boundaries were taken from the disassembly, not the size
  column.
- "Validated copyout" is proven for `ca945bc0`; a getter that used a *different*
  write path would not be covered. None of the 24 do.
