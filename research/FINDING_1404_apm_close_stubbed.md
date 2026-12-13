# FINDING 14.04 — the apm patch is a one-pointer cdevsw change (d_close -> nop)

**Status:** CLOSED (corrects `FINDING_1404_apm_clone_removed.md`)
**Date:** 2026-12-12
**Images:** `kernel_1402.bin` (text VA `0xffffffff96810000`) and
`kernel_1404.bin` (text VA `0xffffffffca688000`)

## TL;DR

The previous finding said Sony "removed the `apm_clone` device handler" and
that this was "the only code change" between 14.02 and 14.04. That is
incomplete. The 14.04 patch against the afterglow primitive is **two data
changes in the read-only data segment**, not code deletion:

1. `apm_clone` is no longer registered in the `dev_clone` handler list, and
2. the `apm` cdevsw entry's **`d_close` pointer is repointed to a no-op stub**
   (`xor eax, eax; ret`).

Everything else about the apm driver in 14.04 is unchanged and real: `d_open`
still allocates and links the softc, `d_ioctl` still works, and `d_kqfilter`
still installs knotes on the softc knlist.

Because the cdevsw is read-only kernel data, userland cannot undo either
change. The afterglow primitive is therefore dead in 14.04 for two independent
reasons (no clone node to open, and no teardown free even if one existed).

## Evidence

### The cdevsw entry sits at the same file offset in both images

The RW segment is laid out identically, so the `apm` cdevsw is at file offset
`0x1a3f450` in both kernels. Reading its handler pointers:

| field | 14.02 | 14.04 | verdict |
|-------|-------|-------|---------|
| `d_open`   | `96954b60` | `ca7cca70` | real in both |
| `d_close`  | `96954c60` | **`caa131c0`** | **real -> nop stub** |
| `d_read`   | `96b9d060` | `caa14fd0` | both generic stubs |
| `d_write`  | `96954d40` | `ca7ccb80` | real in both |
| `d_ioctl`  | `96954d50` | `ca7ccb90` | real in both |
| `d_poll`   | `96955240` | `ca7cd0a0` | real in both |
| `d_mmap`   | `96b9d060` | `caa14fd0` | both generic stubs |
| `d_kqfilter` | `969552c0` | `ca7cd150` | real in both |

`caa131c0` disassembles to `push rbp; mov rbp, rsp; xor eax, eax; pop rbp;
ret` — a pure `return 0`. So `close()` on an apm fd in 14.04 does nothing:
the softc is never unlinked and never freed.

### `apm_open` in 14.04 is still the real driver

`ca7cca70` is structurally the same routine as 14.02's `96954b60`: it takes the
global apm lock, `malloc(0x68, M_WAITOK)`s a softc, zeroes it, links it into the
global list at `[list+0x98]`, and stores it in `cdev->si_drv1` (`[cdev+0xa8]`).
Registers differ (`r12/r13` vs `r13/r15`) only because the kernel was rebuilt,
which is also why the 24-byte text-size delta exists at all.

### `apm_kqfilter` in 14.04 is still real

`ca7cd150` takes the lock, resolves the softc, and calls the knlist-add helper
(`ca76ea00`) on `softc+0x30`, exactly like 14.02's `969552c0`. So a knote can
still be attached to an apm softc — the missing piece is only the free.

### Whole-device-table diff: apm is the only semantic change

Diffing all 103 shared cdevsw entries by handler *class* (generic stub vs real
function) between the two images yields exactly one semantic difference:

```
1a3f450 apm    close: real -> stub
```

(The four "stub -> real" hits for `devstat`, `devctl`, `g_ctl`, `gsched_is` are
artifacts of the stub-detection threshold: those handlers are genuine functions
in both images, and only their address changed with the link base.)

## Why this matters for the port

* The apm lane is **definitively** closed. It is not "maybe the driver still
  exists somewhere" — the node cannot be cloned, and the teardown free was
  stubbed out at the cdevsw level.
* The patch is a **data-table edit**, not a logic fix. Sony disabled the buggy
  teardown instead of correcting the driver. This tells us the apm bug is a
  "close frees state that another open's knote still references" UAF, and that
  Sony's preferred mitigation for a device bug is to neuter the entry point.
* Because the text is otherwise the same build, every other 14.02 kernel bug is
  still present in 14.04. The port therefore needs a bug that does not go
  through apm at all.

## Correction

`FINDING_1404_apm_clone_removed.md` states the `apm_clone` removal is "the only
code change" and infers the port is blocked only by the missing clone node.
Both statements are too strong:

* the patch also stubs `apm`'s `d_close`, which is the actual UAF-enabling
  teardown, and
* it is a data change, so a text-only diff will not see it.

The conclusion (apm is unusable in 14.04) is unchanged; the reasoning is now
complete.
