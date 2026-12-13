# 14.04 Kernel Escalation Research

This folder holds the kernel-side research for the PS4 **14.04** port. The
WebKit userland stage already works; everything here is about the missing
piece — a kernel escalation primitive that is reachable from the browser
sandbox.

All findings are derived from a decrypted 14.04 kernel image
(`kernel_1404.bin`, text `VA 0xffffffffca688000`, size `0xcfe988`) plus a
hardware corpus of 110 panic dumps / 121 panic rows / 591 AIO attempts
(`kernelpanic-1404-20261212-235833`).

---

## Start here

- **[SESSION_2026-12-12_SUMMARY.md](SESSION_2026-12-12_SUMMARY.md)** — the
  narrative of the last session: what was tested, what died, what is left.
- **[PROBE_p17_panic_fuzzer.md](PROBE_p17_panic_fuzzer.md)** — the live
  freeze-oracle fuzzer (16 cases over the ungated surface).
- **[SCOPING_1404_nondevice_bug.md](SCOPING_1404_nondevice_bug.md)** — the
  scoping document, §1–§11.
- **[../probe/](../probe/)** — the live p19 probe/fuzz page (open on the PS4
  browser).

---

## Executive summary

| Lane | Verdict | Evidence |
|---|---|---|
| `apm_clone` UAF (the 14.02 chain) | ❌ **Dead** — `apm` `d_close` repointed to a no-op stub | Kernel-wide cdevsw diff: one pointer changed, whole text recompiled |
| `/dev/dce` AIO race (glycerin) | ❌ **Structural dead end** | `d_read`/`d_write` = ENODEV stub → request completes on submit → delete only reaps completed requests |
| `/dev/dce` kqueue (`d_kqfilter`) | ❌ **EINVAL for every filter** | Disasm `0xffffffffcab95d70` |
| `/dev/dipsw` kqueue | ❌ **EINVAL for every filter** | Hardware census + full audit (`FINDING_1404_dipsw.md`) |
| kevent/knote UAF (Peabl) | ❌ **No reachable device with a working kqfilter** | Sandbox `/dev` census: only `dce` + `dipsw` open |
| AIO multi-wait mode-0 (663) | ❌ **Patched** | Disasm |
| AIO2 subsystem (`vfs_aio2.c`) | ❌ **Clean** | `FINDING_1404_aio2_clean.md` |
| `ffs_mount` overflow (Celsius) | ❌ Patched in 13.50 | — |
| CVE-2020-7457 | ❌ **Patched** (both SA-20:20 halves present) | `FINDING_1404_cve_2020_7457_patched.md` |
| CVE-2026-49415 execve TOCTOU | ❌ Shape absent | — |
| CVE-2024-43102 umtx | ❌ Not a PS4 bug | — |
| `/dev/dce` ioctl `0x80088209` (knote) | ❌ **Hardcoded return 0** | p14 hardware run: `xor r13d,r13d`; callee is a knlist drop, not a create |
| `/dev/dce` ioctl `0xc0588212` | ❌ **Clean handle table** | p15 hardware run: `dup=e16`, `d2=e22`, `r1=0x0` — no double free |
| `/dev/dce` ioctl `0xc0308203` (38 flip sub-commands) | ❌ **Dead by construction** | Magic+container gate: container slots `[+0]`/`[+8]` are never written, so every gated handler fails its `test rax,rax`. Reachable handlers `0x18/0x1a/0x1d/0x1e/0x24` are info-leak/control only |
| Ungated Sony handlers (81) | ❌ **Clean (lifetime audit pass 1)** | `FINDING_1404_ungated_lifetime_audit.md` |
| **Panic-oracle fuzzer** | ⏳ **p19 shipped — freeze search in progress** | `PROBE_p17_panic_fuzzer.md` |

---

## The structural problem

Sony's 14.04 kernel has a **provenance gate** at syscall entry: the syscall
instruction must come from a registered dynlib VA range, otherwise it is
refused (and the kernel prints
`Kernel: The application directly issues a syscall instruction`).
See [findings/FINDING_1404_provenance_gate_semantics.md](findings/FINDING_1404_provenance_gate_semantics.md).

Keyed on `PT_DYNAMIC` at exec:

- **Dynamic SELF** (the WebKit content process) → gate **ENFORCED**
- **Static SELF** → gate **DISABLED**

So the browser lane is structurally closed unless a bug is reachable from a
*dynamic* process. That is why every cdev-race lane matters, and why a
"static SELF → execve" escape is a **capability unlock**, not a memory
corruption primitive on its own.

---

## The `dce` ioctl surface

`dce` is not a stub device. Its `cdevsw` (`file 0x1ad2f30`) carries a real
`d_ioctl = 0xffffffffcab956a0` that dispatches to ~17 commands, several with
**no capability check**:

| ioctl | gated | handler |
|---|---|---|
| `0x80088209` | 🟢 no | `ca76f170` → `kern_event.c` knote code |
| **`0xc0308203`** | 🟢 no | `caba3eb0` -> **`caba57e0` 38-entry flip table** |
| `0xc0308206` / `0xc0308207` | 🟢 no | `caba3eb0` -> flip submit |
| `0xc0488204` | 🟢 no | `caba3eb0` -> flip submit (magic `0xa5a5`) |
| `0xc0308200` / `0xc03081ff` / `0xc004820a` / `0xc0048209` | 🟢 no | `caba3eb0` -> EINVAL |
| `0x80288208` | 🟢 no | `cab95ab9` |
| `0xc0a8820c` / `0xc0588212` | 🟢 no | `cab958fa` / `cab9591f` |
| `0xc004820d` | 🔒 cred | `cab9b6b0` |
| `0xc0188213` | 🔒 cred | `caba2b10` |
| `0xc020820e` / `0xf` | 🔒 cred | `cab9c120` / `cab9b960` |
| `0x40808214` | 🔒 cred | `caba37d0` |
| `0x8de88211` | 🔒 cred | `caba2f20` |

The whole hardware corpus contained **zero** ioctl calls before p14.

- `0x80088209` returned `0x0`, but that branch ends in a hardcoded
  `xor r13d, r13d` and its callee is a knlist *drop*, not a create. Closed.
- `0xc0588212` → `0xffffffffcab9591f` is a **correctly locked** per-thread table
  of `0x630`-byte objects keyed by an 8-bit, `0x10`-aligned user id. p15 drove
  the full lifecycle on hardware: `dup=e16`, `d2=e22`, `r1=0x0`. No double
  free. Closed.
- The `0x3fcf7dfd…` rows in p14/p15 were **inverted**. `d_ioctl` does
  `rax = 0xffffffff3fcf7dfd + cmd` then a bit-test, so the command that reaches
  the handler is the *positive* value. The real number is **`0xc0308203`**,
  which lands in `0xffffffffcaba57e0`: a **38-entry sub-command dispatcher**
  with no credential check, selected by `data[0]`.
- Exact-boundary disassembly then killed the dispatcher. The magic gate is an
  **array index**: `r13 = data[8] ^ 0xa5a5` must be `<= 1`, then
  `[priv+0x20]` → slot `r13*8` must be non-NULL. The container slots
  `[+0]`/`[+8]` are **never written** by any handler, so every
  magic+container-gated sub-command fails at `test rax,rax`. The reachable
  handlers (`0x18`, `0x1a`, `0x1d`, `0x1e`, `0x24`) are info-leak/control
  only. See §7 of `FINDING_1404_dce_flip.md`.

See [FINDING_1404_dce_flip.md](FINDING_1404_dce_flip.md),
[PROBE_p16_flip_census.md](PROBE_p16_flip_census.md),
[FINDING_1404_dce_ioctl.md](FINDING_1404_dce_ioctl.md), and
[FINDING_1404_bonk_dce_closed.md](FINDING_1404_bonk_dce_closed.md).

---

## The fuzzer: hunting what static analysis cannot see

Every device lane is closed *by construction*, so the remaining question is
whether a legal-looking call can still wedge the kernel. The p17–p19 lane
answers it with a **freeze oracle**: one case per page load, each ending in
`[kp] fuzz done`. If that line never arrives, the last `[kp] fuzz start`
names the culprit. See [PROBE_p17_panic_fuzzer.md](PROBE_p17_panic_fuzzer.md).

---

## Findings index

| Document | Subject |
|---|---|
| `FINDING_1404_apm_close_stubbed.md` | the apm patch is one `d_close` pointer → no-op stub |
| `FINDING_1404_apm_clone_removed.md` | earlier, superseded account of the same lane |
| `FINDING_1404_dce_flip.md` | flip dispatcher, §7 corrects the magic gate |
| `FINDING_1404_dce_ioctl.md` | dce ioctl command map |
| `FINDING_1404_dipsw.md` | `/dev/dipsw` full audit — clean |
| `FINDING_1404_aio2_clean.md` | Sony AIO2 subsystem — clean |
| `FINDING_1404_aio_lapse_patched.md` | Lapse-class double free — patched |
| `FINDING_1404_cve_2020_7457_patched.md` | CVE-2020-7457 — patched |
| `FINDING_1404_ungated_lifetime_audit.md` | 81 ungated handlers, pass 1 |
| `FINDING_1404_ungated_surface_clean.md` | ungated surface summary |
| `FINDING_1404_provenance_gate_semantics.md` | PT_DYNAMIC syscall gate |
| `FINDING_1404_syscall_reach_gate.md` | reachability gate details |
| `FINDING_1404_reachable_surface.md` / `_corrected.md` | device surface maps |
| `FINDING_1404_bonk_dce_closed.md` | Bonk primitive closed |
| `FINDING_1404_glycerin_structural.md` | Glycerin structurally dead |
| `FINDING_1404_peabl_sploitus.md` | Peabl fork does not work |
| `FINDING_1404_no_public_port_exists.md` | no public 14.04 port |
| `FINDING_1404_jitshm.md`, `_physhm.md`, `_uipc.md`, `_umtx_shm_dead.md`, `_wobkot_rab_dead.md`, `_chicken_switch_dead.md`, `_cumhen_all_lanes_dead.md`, `_dmem_and_cred_gates.md`, `_sony_handler_audit.md`, `_scene_update_2026-12-12.md`, `_p11_probe.md` | lane-by-lane audits |
| `SCOPING_1404_nondevice_bug.md` | §1–§11 scoping document |

---

## Method notes

- Kernel image mapping: `file offset = VA - 0xffffffffca688000` (text);
  RO at file `0xcff000` / VA `0xffffffffcb787000`; RW at file `0xd20000` /
  VA `0xffffffffcbba8000`.
- `cdevsw` layout (magic `0x8000000017122009` at `+0x00`):
  `+0x08 d_name`, `+0x10 d_open`, `+0x18 d_fdopen`, `+0x20 d_close`,
  `+0x28 d_read`, `+0x30 d_write`, `+0x38 d_ioctl`, `+0x40 d_poll`,
  `+0x48 d_mmap`, `+0x50 d_strategy`, `+0x58 d_dump`, `+0x60 d_kqfilter`,
  `+0x68 d_purge`, `+0x70 d_mmap_single`.
- `sysent` stride `0x30`, handler at `+8`, narg at `+0x10`; table at
  `0xffffffffcbf8ab70` (file `0x1102b70`), 680 entries.
- Disassembly is Capstone 5.0.7 with `skipdata=True`.
