# p16 probe — `/dev/dce` flip dispatcher census

**Public URL (no PC needed):**
`https://idntusemodz.github.io/14.04-Webkit-Testing/probe/`

Open on the PS4 browser, press **Start p16 probe**. Takes up to ~40 seconds —
each of the 38 sub-commands can block up to 100 ticks waiting on the flip
engine. Let it finish.

Non-destructive. Fires no exploit, patches nothing, writes only its own buffer.

## Why p16

p15 closed `0xc0588212` (clean handle table, no double free). It also proved the
earlier `0x3fcf7dfd…` rows were **inverted** — the kernel adds its constant to
the command, so the real number is the positive value. The entire `caba3eb0`
surface had never been touched.

`0xc0308203` reaches `0xffffffffcaba57e0`, a 38-entry dispatcher selected by
`data[0]`, with **no credential check**.

## What it does

```js
const FLIP = 0xc0308203;

// control
fire("ctl", 0x26);                 // out of range -> EINVAL

// census
for (let s = 0; s <= 0x25; s++) {
  const b = alloc(64); b.u8.fill(0);
  b.dv.setUint32(0, s, true);
  say("probe flip -> 0x" + s.toString(16));   // logged BEFORE the call
  fire("s" + s.toString(16), FLIP, b);
}

// siblings, with their required magic
for (const [cmd, tag] of [[0xc0308206,"c206"],[0xc0308207,"c207"],[0xc0488204,"c204"]]) {
  const b = alloc(0x1200); b.u8.fill(0);
  b.dv.setUint16(0, 0xa5a5, true);
  say("probe flip -> " + tag + " magic=0xa5a5");
  fire(tag, cmd, b);
}
```

The index is logged **before** the ioctl, so a hang or panic names the exact
handler that caused it.

## Output

```
probe flip -> ctl 0x26
probe flip -> 0x00
...
probe flip -> 0x25
probe flip -> c206 magic=0xa5a5
probe flip -> c207 magic=0xa5a5
probe flip -> c204 magic=0xa5a5
probe flip ctl=e22 s00=.. s01=.. ... s25=.. c206=.. c207=.. c204=..
```

## Reading it

- `ctl=e22` — the out-of-range guard fired; the table was reached.
- `sNN=0x0` — that sub-command **ran**.
- `sNN=e22` — refused at validation.
- **`s06` / `s07` / `s08` / `s21` / `s25` = `0x0`** — the prize: ungated **and**
  copyin.
- **hang after `probe flip -> 0xNN`** — that handler is unsafe; the last line
  names it.

## Build

- `?v=1404p16` (chain), `akatsuki-v34` (service worker), `p16 (v34)` (appcache)
- Tester zip: `afterglow-1404-probe-testers-p16.zip` (11 files)
- `node --check` passes on `afterglow-g.js` and `jb-g.js`
