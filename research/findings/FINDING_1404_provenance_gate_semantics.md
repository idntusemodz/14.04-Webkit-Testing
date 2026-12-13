# FINDING 1404 — syscall provenance gate semantics (WHY the browser lane is closed)

Date: 2026-12-12
Kernel: `mkv_gen\_scratch\kernel_1404.bin`

## TL;DR

The syscall "stub provenance" check is **keyed on whether the exec'd SELF is
dynamically linked**. It is only enforced for dynamic processes. A static SELF
gets the check switched off entirely. The WebKit/browser process is dynamic, so
it is enforced — this is the precise, structural reason the browser lane has no
reachable kernel primitive. BD-J (Bonk) is very likely a static process, which is
exactly why it can call arbitrary syscalls like `socket`/`setsockopt`.

## The gate (recap, with correct polarity)

`syscallenter` (`0xffffffffca688390`) checks that the `syscall` instruction came
from a genuine `libkernel_web` stub. If not, it reaches:

```
ffffffffca688520: cmp dword ptr [rax + 0x104], 0     ; rax = *(proc + 0x340)
ffffffffca688527: je  0xffffffffca688710             ; ==0  -> DENY path
```

- `+0x104 == 0` → deny path (`ca688710`): allow only `sigreturn`(0x1a1) and
  `sigprocmask`(0x154) special cases, else print
  `"Kernel: The application directly issues a syscall instruction (%…"`
  and panic `0xa002030a`. **Provenance ENFORCED.**
- `+0x104 != 0` → fall through to `ca68852d` → the syscall executes normally.
  **Provenance DISABLED — any syscall number reachable.**

`proc+0x340` = `sce_param` = the 0x110-byte dynlib context allocated in
`dynlib_proc_initialize` (`0xffffffffcaa3ea90`).

## Where `+0x104` is set — the PT_DYNAMIC switch

`dynlib_proc_initialize` is called from exactly one place: `exec_self_imgact`
(`0xffffffffcab008da`), passing the `image_params` (`imgact`) as the 2nd arg.
Inside:

```
ffffffffcaa3edec: cmp dword ptr [r15 + 0x208], 0     ; r15 = imgact
ffffffffcaa3edf4: je  0xffffffffcaa3eeba             ; imgact+0x208 == 0 -> +0x104 = 1
...
ffffffffcaa3ee00: mov dword ptr [r12 + 0x104], 0     ; else              -> +0x104 = 0
...
ffffffffcaa3eeba: mov dword ptr [r12 + 0x104], 1
ffffffffcaa3ef6f: mov qword ptr [r13 + 0x340], r12   ; proc->sce_param = ctx
```

`imgact+0x208` is set by the SELF header parser `0xffffffffcaafebe0`, which
`exec_self_imgact` calls at `0xffffffffcab00880`:

```
ffffffffcaafecb9: cmp ebx, 2                         ; ebx = phdr p_type
ffffffffcaafecbc: je  0xffffffffcaafee89
...
ffffffffcaafee89: mov dword ptr [rdi + 0x208], 1     ; rdi = imgact; p_type == 2 (PT_DYNAMIC)
```

So:

| SELF has PT_DYNAMIC? | `imgact+0x208` | `sce_param+0x104` | provenance |
|---|---|---|---|
| yes (dynamic app, e.g. WebKit content process) | 1 | 0 | **ENFORCED** |
| no (static binary) | 0 | 1 | **DISABLED** |

No other code writes `sce_param+0x104` at runtime (full-text scan: only the two
stores above touch that object's `+0x104`). The value is fixed at exec time.

## Consequence for the browser lane

The browser and its WebKit content process are ordinary dynamic apps, so
`sce_param+0x104 == 0` and only the real `libkernel_web` stubs are reachable.
This matches the hardware observation (raw non-stub syscalls panic `0xa002030a`).
Combined with `FINDING_1404_ungated_surface_clean.md` (all 81 reachable handlers
audited clean), the browser lane has **no derivable kernel primitive**.

## The only way to open it: run a static SELF

If a process could `execve` a *statically linked* signed SELF, that process
would get `+0x104 = 1` and thus the **entire 680-entry syscall table** becomes
callable (capability gates inside handlers still apply, but the stub-provenance
restriction disappears). This is not reachable from the browser without a valid
static signed binary to exec, and PS4 SELFs must be signed.

## Corroboration for BD-J / Bonk

Bonk's `Hx1400` freely calls `socket`(97), `setsockopt`(105), `kqueue`(362),
`kevent`(363) — all non-`libkernel_web` numbers. That is only possible if the
Blu-ray Java host process is **static** (`+0x104 = 1`). This strongly suggests
BD-J runs with provenance disabled, i.e. full syscall reach, which is the
architectural reason Bonk's approach works at all.

## Actionable next steps

1. **Identify a static signed SELF** on 14.04 (or a static process we can make
   `execve` with controllable argv). If one exists and has any bug, it is a
   privileged full-syscall context.
2. For BD-J: confirm the BD-J host process is static (would validate the whole
   Bonk lane and remove the "does BD-J really have socket?" doubt).
3. Browser lane: treat as closed pending (1).
