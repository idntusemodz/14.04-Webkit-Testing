# Scene update — 12 Dec 2026 (supersedes the 3 Dec assessment)

## What changed
- **SaudiDos (@ASaudidos) has a working 14.04 kernel exploit.** He demonstrated
  HEN running on 14.04 on 5 Dec 2026 (one day after the 14.04 patch). On
  10 Dec he stated he will **not** release it: "if sony patch the kex bug and
  stop psn i will share it". So it is **private and unavailable**.
- **Scene-Collective/ps4-hen commit 403ab04 (5 Dec 2026) "Add 14.04 support".**
  Adds `kpayload/source/offsets/1404.c` with a full 14.04 kernel symbol table
  and bumps `MAX_FW` to 1404. This is the *payload* stage (runs after kernel
  R/W), but it confirms a real 14.04 kernel exploit exists and that the kernel
  layout is being tracked publicly.
- **No public 14.04 kernel exploit yet.** scenegaming tracker still says
  "No exploit" for 14.04 (checked 3 Dec; not updated).
- Several "14.04 chain" repos appeared 9–10 Dec:
  `riko240/PhantomHEN-14.04-FIXE`, `iiiej8/m3o1404-test`,
  `hit2345/14.04-webkit`, `hit2345/Jb`, `hit2345/Peabl`.
  Inspection shows these are **repackages/forks of our own afterglow work**
  (`afterglow-g.js`, `jb-g.js`, `ps4_offsets.js`, `hen1402_184.bin`), marked
  "hardware run pending" / "static audit passed". They do **not** ship a new
  14.04 kernel bug.

## Why this matters for our port
- The bug we need is **real and unpatched in 14.04** (SaudiDos runs it), but it
  is **not** the afterglow `apm_clone` bug (that handler is gone in 14.04).
  So it is a *second*, still-present bug — consistent with "port a different
  existing bug / find the same bug class on a device that still exists".
- The kernel is otherwise byte-identical to 14.02, so SaudiDos's bug also
  exists in 14.02; the public scene simply never used it.

## Cross-checks that validate our image
- ps4-hen 1404 offsets `PRISON0_addr=0x0111FA18`, `ROOTVNODE_addr=0x02136E90`,
  `SYSENT_addr=0x01102B70` — **all match our independently-derived values**
  (sysent file 0x1102b70). mansoor0x writeup gives 14.04
  `swap_rbp=0x0a81418`, `padding=0x0b3a258`, `prison0=0x111fa18` — consistent.
- These give us a verified 14.04 symbol anchor for the payload stage once we
  have kernel R/W; the missing piece remains the escalation bug itself.

## Sources
- x.com/ASaudidos/status/2128989121783951871 (+ 10 Dec replies)
- github.com/Scene-Collective/ps4-hen/commit/403ab041c3966b8d980d446671888c62814a4d60
- github.com/mansoor0x/ps4-ps5-kernel-exploitation
- scenegaming.com/en/firmware/ps4/14-04
