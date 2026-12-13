# p15 probe — `/dev/dce` ioctl context lifecycle

> **Ran on hardware. Verdict: clean.** `dup=e16`, `d1=0x0`, `d2=e22`,
> `r1=0x0` — correctly locked table, no double free. Superseded by
> [PROBE_p16_flip_census.md](PROBE_p16_flip_census.md). See
> [FINDING_1404_dce_flip.md](FINDING_1404_dce_flip.md).

**Public URL (no PC needed):**
`https://idntusemodz.github.io/14.04-Webkit-Testing/probe/`

Open that page on the PS4 browser and press **Start p15 probe**.

Non-destructive. Fires no exploit, patches nothing, writes only its own 64-byte
buffer, destroys every object it creates. Safe to re-run.

## Why p15

p14 fired every `d_ioctl` command with a **zeroed** buffer. The one branch that
reads the buffer — `0xc0588212` → `0xffffffffcab9591f` — rejects a zero id at
its `id & 0xf0` test, so the create/destroy/query surface was never actually
exercised.

That handler is **ungated** and manages a per-thread list of `0x630`-byte
objects keyed by an 8-bit user id. p15 drives it with a shaped buffer.

## Buffer

```
[0x00] u32 mode   0 = create, 1 = destroy, 2 = query
[0x04] u32 id     1..0xff, must be a multiple of 0x10   (probe uses 0x10)
[0x08] u64 out    create writes a handle here
[0x10] u64 out    create writes a second handle here
```

## Kernel behaviour

`d_ioctl 0xc0588212` → `0xffffffffcab9591f` (no cred call on this path):

- `id > 0xff` or `id & 0xf0 == 0` → `EINVAL`
- mode 0: `kmalloc(0x630)` + `kmalloc(0x18)`, `sub[0] = 0x40`, prepend to
  `td+0x70`, then `caba3510(td, &ctx[0x10], &ctx[0x18], &ctx[0xc])`.
  Success copies `ctx[0x10]` → `data[8]`, `ctx[0x18]` → `data[0x10]`.
  Duplicate id → free both, `EBUSY`.
- mode 1: unlink, `caba1f50(ctx[0xc], td[0x80])`, `kfree(ctx[0x620])`,
  `kfree(ctx)`. Not found → `EINVAL`.
- mode 2: ring read at `ctx + idx*0x18 + 0x20/0x28/0x30`, advance
  `idx = (idx+1) mod 0x40`, copy three qwords to `data[8..0x18]`.

`caba3510` sleeps on `dceffmmi` with a 100-tick timeout, so **create can block
for up to ~1 second**. Every step is logged before it is issued, so a hang
leaves the last field visible.

## Probe code

`probeDceCtx()` in `afterglow-g.js`, called right after `probeDceIoctl()`.

```js
const CMD = 0xc0588212;
function fire(tag, mode, id) {
  const buf = alloc(64); buf.u8.fill(0);
  buf.dv.setUint32(0, mode >>> 0, true);
  buf.dv.setUint32(4, id >>> 0, true);
  let rv;
  try { rv = sc(S.ioctl, fd, CMD, buf.at).i32; }
  catch (e) { parts.push(tag + "=threw"); return null; }
  if (rv === -1) { parts.push(tag + "=e" + host().errno()); return null; }
  parts.push(tag + "=0x" + (rv >>> 0).toString(16));
  return buf;
}
fire("q0", 2, 0x10); fire("d0", 1, 0x10);
fire("bi", 0, 0x00); fire("bm", 9, 0x10);
/* baseline must be e22/e22 or we stop here */
const c = fire("new", 0, 0x10);
if (c) {
  /* out = four u32 halves of the two written qwords */
  fire("dup", 0, 0x10); fire("q1", 2, 0x10);
  fire("d1", 1, 0x10);  fire("d2", 1, 0x10);
  fire("r1", 0, 0x10);  fire("d3", 1, 0x10);
}
```

## How to read the result

```
probe dcectx q0=e22 d0=e22 bi=e22 bm=e22 new=0x0 out=.. dup=e16
              q1=0x0 d1=0x0 d2=e22 r1=0x0 d3=0x0 created=y
```

- `q0=e22 d0=e22` — baseline sane, handler read the buffer, list empty.
- `new=0x0 created=y` — the ungated create ran. `out=` is what the kernel
  wrote back; a plausible kernel address there is an **infoleak**.
- `dup=e16` — second create on a live id returns EBUSY: ids are tracked.
- `d1=0x0 d2=e22` — one clean free, no double free.
- **`d2=0x0` — double free. That is the primitive. Report it immediately.**
- **hang/panic right after the create line** — the handler is unsafe at that
  step; the last logged field names it.

## Build

- `?v=1404p15` (chain), `akatsuki-v33` (service worker), `p15 (v33)` (appcache)
- Tester zip: `afterglow-1404-probe-testers-p15.zip` (11 files)
- `node --check` passes on `afterglow-g.js` and `jb-g.js`
