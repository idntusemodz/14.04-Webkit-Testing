# FINDING — `set_chicken_switches` (643) and the dmem physical-memory path are DEAD ends

## `set_chicken_switches` (syscall 643) @ `0xffffffffca9f1e40`
- Body: `mov esi,[rsi]` → `kprintf("[KERNEL] set_chicken_switches(%x)\n")` →
  `mov eax,[rbx]; mov rcx,[r14+8]; or [rcx+0xb44],eax; xor eax,eax; ret`
  where `r14=rdi=td`, `[r14+8]=td_proc`. So it ORs `arg0` into `proc+0xb44`.
- **No credential check, no sysent capability gate** (sysent has no cap field:
  last qword only takes 3 values across all 680 entries).
- **What `proc+0xb44` actually does:** read at
  `0xffffffffca902e3e`/`ca902e94` (fn `ca9028d0` = `kern_dmem.c` dmem r/w) and
  `0xffffffffca984ed4`/`ca985235` (fn `ca984c50` = **`vm_map_protect`**, called
  by `sys_mprotect`). Bits:
  - bit `0x1` → bail/skip
  - bit `0x2` → `ca985007` → `vm_object_shadow` (`0xffffffffca923cb0`,
    vm_object.c) — copy-on-write handling
  - bit `0x4` → alternate physical-memory path
- Conclusion: the chicken switches are a **userland memory-protection / COW
  tuning knob** for `mprotect` and dmem r/w. They do **not** bypass any
  credential gate and do **not** grant a kernel or physical-memory primitive.
  **DEAD.**

## dmem / vm-container physical memory path — capability-gated
- `mmap_dmem` (628, `0xffffffffca8871d0`) maps a dmem container's **physical**
  memory. Its ucred checks (`caa3b6f0`/`caa3b730`/`caa3b5c0`) only reject
  privileged debug processes; the real gate is `proc+0x8a4 == 1` (dmem
  container id), set by `set_vm_container` (559).
- `set_vm_container` (`0xffffffffca886130`) and `dmem_container` (586,
  `0xffffffffca906390`) both call `priv_check(td, 0x2ad)`.
- `priv_check` (`0xffffffffca7ec520`) → for priv `0x2ad` uses the default
  handler `0xffffffffca7ec5a2` → `call 0xffffffffcaa3b270`.
- `caa3b270` = `mov rax,[cred+0x60]; shr rax,0x3e; and eax,1; ret` — i.e.
  **privilege 0x2ad requires capability bit 62 of `ucred+0x60`.** A normal
  (game/browser) process does not hold it, and `set_chicken_switches` writes
  `proc+0xb44`, not the credential. **DEAD.**

## kqfilter device scan (real `d_kqfilter` devices only)
Only `auditpipe` shows open-alloc + `knlist_add` + free-in-close, and its close
reads/frees `si_drv1` then NULLs it (single-open semantics) — not the
afterglow "two opens share one object, one close frees it under a live knote"
shape. Most Sony devices (vision, API, dce, luke, mbus, bt, zlib, ctrlp,
hmd_cmd, …) attach a knote but never free in close. No clean clone-style
candidate surfaced statically; empirical enumeration on hardware is the next
step (safe: open + arm only, no frees).
