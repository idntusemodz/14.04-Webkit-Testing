# p14 probe — `/dev/dce` ioctl surface

> **Superseded by [PROBE_p15_dce_ctx.md](PROBE_p15_dce_ctx.md).** p14 ran and
> its result is in [FINDING_1404_dce_ioctl.md](FINDING_1404_dce_ioctl.md): the
> knote branch is a hardcoded `return 0`, and the zeroed buffer never reached
> the `0xc0588212` create path. p15 fixes that.

**Public URL (no PC needed):**
`https://idntusemodz.github.io/14.04-Webkit-Testing/probe/`

Open that page on the PS4 browser and press **Start p14 probe**.

Non-destructive capability probe. Fires nothing destructive, patches nothing,
safe to re-run.

## Why

`/dev/dce` opens O_RDWR in the WebKit sandbox (confirmed on hardware, p13).
Its `d_read`/`d_write` are ENODEV stubs, which kills the glycerin AIO race.
But its `d_ioctl` (`0xffffffffcab956a0`) is a **real dispatcher** with ~17
commands, and the entire hardware corpus contains **zero** ioctl calls. This is
the largest reachable, untested surface.

## Command table

`d_ioctl` dispatch (`0xffffffffcab956a0`):

| Command | Gated | Handler | Notes |
|---|---|---|---|
| `0x80088209` | no | `ca76f170` | `kern_event` knlist — most interesting |
| `0xc0488204` | no | `caba3eb0` | |
| `0xffffffff3fcf7dfd` | no | `caba3eb0` | |
| `0xffffffff3fcf7dfe` | no | `caba3eb0` | |
| `0xffffffff3fcf7e00` | no | `caba3eb0` | |
| `0xffffffff3fcf7e01` | no | `caba3eb0` | |
| `0xffffffff3ffb7df6` | no | `caba3eb0` | |
| `0xffffffff3ffb7df7` | no | `caba3eb0` | |
| `0x80288208` | no | `cab95ab9` | |
| `0xc0a8820c` | no | `cab958fa` | |
| `0xc0588212` | no | `cab9591f` | |
| `0xc004820d` | cred | `cab9b6b0` | rejects before reading buffer |
| `0xc0188213` | cred | `caba2b10` | |
| `0xc020820e` | cred | `cab9c120` | |
| `0xc020820f` | cred | `cab9b960` | |
| `0x40808214` | cred | `caba37d0` | |
| `0x8de88211` | cred | `caba2f20` | |

The credential test is `0xffffffffcaa3b270` (bit 62 of `cred[0x60]`).

## Probe code

Added to `afterglow-g.js` as `probeDceIoctl()` and called from the main probe
sequence.

```js
const DCE_IOCTL = [
  [0,                    "ctrl0"],     /* baseline: invalid command */
  [0x80088209,           "knote"],     /* UNGATED -> ca76f170 kern_event */
  [0xc0488204,           "c3eb0a"],    /* UNGATED -> caba3eb0 */
  [v(0x3fcf7dfd, 0xffffffff), "c3eb0b"],
  [v(0x3fcf7e00, 0xffffffff), "c3eb0c"],
  [v(0x3fcf7e01, 0xffffffff), "c3eb0d"],
  [v(0x3ffb7df6, 0xffffffff), "c3eb0e"],
  [v(0x3ffb7df7, 0xffffffff), "c3eb0f"],
  [0x80288208,           "c5ab9"],
  [0xc004820d,           "g_b6b0"],    /* cred */
  [0xc0188213,           "g_2b10"],    /* cred */
  [0xc020820e,           "g_c120"],    /* cred */
  [0xc020820f,           "g_b960"],    /* cred */
  [0xc0a8820c,           "c58fa"],
  [0xc0588212,           "c591f"],
  [0x40808214,           "g_37d0"],    /* cred */
  [0x8de88211,           "g_2f20"],    /* cred */
];

function probeDceIoctl() {
  const fd = sc(S.open, cstr("/dev/dce").at, 2).i32;
  if (fd < 0) { say("probe dioctl dce O_RDWR failed e" + host().errno()); return; }
  say("probe dioctl dce O_RDWR fd=" + fd + " cmds=" + DCE_IOCTL.length);
  const parts = [];
  for (let i = 0; i < DCE_IOCTL.length; i++) {
    const cmd = DCE_IOCTL[i][0], name = DCE_IOCTL[i][1];
    const buf = alloc(64); buf.u8.fill(0);
    let rv;
    try { rv = sc(S.ioctl, fd, cmd, buf.at).i32; }
    catch (e) { parts.push(name + "=threw"); continue; }
    if (rv === -1) parts.push(name + "=e" + host().errno());
    else parts.push(name + "=0x" + (rv >>> 0).toString(16));
  }
  sc(S.close, fd);
  say("probe dioctl " + parts.join(" "));
  return parts.join(" ");
}
```

## How to read the result

```
probe dioctl dce O_RDWR fd=.. cmds=17
probe dioctl ctrl0=e22 knote=.. c3eb0a=.. ... g_2f20=..
```

- `ctrl0=e22` — baseline sane: the dispatcher returns EINVAL for a bad command.
- `knote=0x0` (or anything non-EINVAL) — **the ioctl side created a knote**.
  That reopens the kevent/knote UAF even though `d_kqfilter` says EINVAL.
- all `e1` / `e13` / `e16` / `e22` — the ioctl surface is dead too; close it
  definitively.
- console panic on one command — that command is the answer: the handler is
  unsafe, and the log names the last command fired.

## Build

- `?v=1404p14` (chain), `akatsuki-v32` (service worker), `p14 (v32)`
  (appcache).
- Tester zip: `afterglow-1404-probe-testers-p14.zip` (11 files).
- `node --check` passes on `afterglow-g.js` and `jb-g.js`.
