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
- **[findings/](findings/)** — the individual write-ups.
- **[../probe/](../probe/)** — the live p14 probe page (open on the PS4 browser).

---

## Executive summary

| Lane | Verdict | Evidence |
|---|---|---|
| `apm_clone` UAF (the 14.02 chain) | ❌ **Handler deleted** in 14.04 | Kernel-wide diff: only code change in the whole kernel |
| `/dev/dce` AIO race (glycerin) | ❌ **Structural dead end** | `d_read`/`d_write` = ENODEV stub → request completes on submit → delete only reaps completed requests |
| `/dev/dce` kqueue (`d_kqfilter`) | ❌ **EINVAL for every filter** | Disasm `0xffffffffcab95d70` |
| `/dev/dipsw` kqueue | ❌ **EINVAL for every filter** | Hardware census |
| kevent/knote UAF (Peabl) | ❌ **No reachable device with a working kqfilter** | Sandbox `/dev` census: only `dce` + `dipsw` open |
| AIO multi-wait mode-0 (663) | ❌ **Patched** | Disasm |
| `ffs_mount` overflow (Celsius) | ❌ Patched in 13.50 | — |
| CVE-2026-49415 execve TOCTOU | ❌ Shape absent | — |
| CVE-2024-43102 umtx | ❌ Not a PS4 bug | — |
| **`/dev/dce` ioctl dispatcher** | ⏳ **Untested — p14 probe shipped** | Real dispatcher, ~17 commands, 0 ioctl calls in entire corpus |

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

## The one open surface: `dce` ioctl

`dce` is not a stub device. Its `cdevsw` (`file 0x1ad2f30`) carries a real
`d_ioctl = 0xffffffffcab956a0` that dispatches to ~17 commands, several with
**no capability check**:

| ioctl | gated | handler |
|---|---|---|
| `0x80088209` | 🟢 no | `ca76f170` → `kern_event.c` knote code |
| `0xc0488204` | 🟢 no | `caba3eb0` |
| `0xffffffff3fcf7dfd` + {0..4} | 🟢 no | `caba3eb0` |
| `0x80288208` | 🟢 no | `cab95ab9` |
| `0xc0a8820c` / `0xc0588212` | 🟢 no | `cab958fa` / `cab9591f` |
| `0xc004820d` | 🔒 cred | `cab9b6b0` |
| `0xc0188213` | 🔒 cred | `caba2b10` |
| `0xc020820e` / `0xf` | 🔒 cred | `cab9c120` / `cab9b960` |
| `0x40808214` | 🔒 cred | `caba37d0` |
| `0x8de88211` | 🔒 cred | `caba2f20` |

The whole hardware corpus contains **zero** ioctl calls — this surface has
never been probed. `0x80088209` drops into the same `kern_event` knlist code
that `d_kqfilter` fails to reach, so it is the most interesting branch.

See [findings/FINDING_1404_bonk_dce_closed.md](findings/FINDING_1404_bonk_dce_closed.md)
and the p14 probe write-up.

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
