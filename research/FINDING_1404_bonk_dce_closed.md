# 14.04 — Bonk decoded: it is a /dev/dce kqueue-UAF, and the WebKit lane is closed

Date: 2026-12-12
Author: RE analysis of `OptiTronOffical/PS4-14.00-BD-JB` (release tag `leak`, `hen.iso`)
Artifacts: `Desktop\bonk\hen.iso`, carved JAR `Desktop\bonk\carved.zip`,
`Desktop\bonk\extract\`, decompiled `_decomp2\Hx1400.java` (87 KB),
kernel `mkv_gen\_scratch\kernel_1404.bin`.

---

## TL;DR

Bonk is **not** an `apm_clone` bug and **not** a syscall bug. It is a
**use-after-free on the `/dev/dce` device's kqueue knote**, reclaimed by a
socket-option spray, used to hijack `kn_fop` into a ring-0 ROP chain, then
patch `sysent[11]` to `kexec`. It works on 14.00 from **BD-J**.

`dce` is the **Display Controller Engine** (`dce-scl`, `dce-dcp`,
`SceDceFlipThread`, `SceDceSysVblankThread`). Its `d_open` is
**credential-type gated** and returns **EPERM** to a WebKit web process — this
was confirmed on hardware by the p10/p11/p12 tester runs ("dce and dmem0 are
there but say EPERM, so it is the driver refusing, not devfs hiding them").

**Therefore Bonk cannot be ported to the browser chain.** The lane is closed
for WebKit. The only way to reuse it is a **BD-J delivery** (the same disc
vector Bonk itself uses), where `dce` *is* openable.

---

## 1. What Bonk actually is

* `hen.iso` (6,225,920 B, SHA256 `39DA48EA…D141C3`) has no UDF/BDMV headers at
  0; a JAR ZIP is carved at offset `0x12A000` (1,220,608), EOCD `0x1598CD`.
* The JAR holds a BD-J Xlet `org.bdj.InitXlet` driving a **reflection bytecode
  VM** (`org.bdj.Boot.exec`, opcodes 1–30). The `bonk/local/templates/cmd-*.bin`
  files are programs; `cmd-0002…cmd-0044` build and run the exploit.
* The four helper classes live **outside** the JAR, on the disc at `/x/offline`
  and were carved from the ISO at `CAFEBABE` offsets:
  `AXZXkk` (0xE0800), `EkIKZR` (0xE1000), **`Hx1400` (0xE1800, 56,859 B)**,
  `J196rR` (0xEF800).
* `Hx1400` is the real kernel exploit (decompiled to 1,957 lines). `hen.bin`
  (562,240 B, starts `E9 A6 4A 00…`) is only the HEN payload; it assumes an
  already-patched kernel.
* `Boot.exec` drives `Hx1400.probe()` and reports `*** ROOT ***`,
  `sysent[11] IS NOW kexec`.

## 2. The exploit primitive (`Hx1400.probe()`)

Syscall numbers are direct (BD-J has full native access):
`open=5 close=6 read=3 write=4 socket=97 setsockopt=105 getsockopt=118
mmap=477 kqueue=362 kevent=363 fstat=189 jitshm=533`.

1. **Open the victim** — `open("/dev/dce", O_RDWR)` → `l89`. `fstat` it to get
   `st_ino`. A census of fds 3..37 finds every other fd with the same inode
   ("the app's own dce fds"), and closes them. (Bonk is defensive about the app
   already holding dce open.)
2. **Spray** — open ~144 sockets; `setsockopt(fd, 41, 51, buf, 248)` writes a
   **248-byte** option body whose bytes 8..15 are `0x43434343 / 0x54545454`
   (the "marked" signature). `getsockopt(fd, 41, 51, …)` reads it back to find
   which socket's option buffer landed on freed kernel memory.
3. **Arm a knote** — `kqueue()`; `kevent(kq, {ident=dce_fd, filter=-18,
   flags=EV_ADD})`. `dce`'s `d_kqfilter` stores the per-open softc in
   `kn_hook`.
4. **Free + reclaim** — the dce fd is closed / the softc freed while the knote
   stays registered; the 248-byte socket-option spray reclaims the freed softc
   with attacker-controlled bytes. The exploit scans (`marked()`) for the
   socket that now holds the freed object, then checks that `kn_fop` (offset
   `+0x20` in the knote/softc) can be steered.
5. **Fake page** — from the leaked dce pointer it computes
   `fake = (ptr & 0xFFFF)<<16 | 0x985A`, page-aligns it, and
   `mmap(fake_page, 16384, PROT_RWX, MAP_FIXED|MAP_ANON)`. It lays a complete
   fake object graph in that page (rb-tree nodes, a fake `kn_fop`/`sysfilt_ops`
   table, a fake `ucred`, and a ROP stack at `+0x1000`).
6. **Ring-0 ROP** — re-arm the knote so `kn_fop->f_touch` = `R_TOUCH` (a pivot
   gadget) and `f_ops` points at the fake table; firing `EV_ADD -23` calls into
   ring 0. The ROP chain (`kb0`/`kb1`, gadgets `R_PRAX R_LDRAX R_STRDIRAX
   R_PRDX R_STRAXRDX R_ADDRAX R_RAXRCX R_UCRED R_UIDPAIR R_SAVE R_REST
   R_CONT R_RET0`) gives arbitrary **kread/kwrite**.
7. **Escalate** — overwrite the current `ucred` (uid/gid → 0), walk `allproc`
   to `proc`→`fd`→`rootvnode`, and finally patch **`sysent[11].sy_call` =
   `kexec`** and `sy_narg = 2`, plus six guard bytes (`GRVA/GNOW/GNEW`).
8. **Launch** — map a jitshm region at `0x950000000`, fetch `hen.bin`, verify
   its header (`head=0xE9`, entry `0x4AAB`, BSS zero), patch embedded config
   bytes, `pthread_create(hen.bin)`. `sysent[11]` is now `kexec`.

This is exactly afterglow's *shape* (open device → kqueue knote → free object
→ socket spray → re-arm to catch the UAF), but on **dce**, not `apm`.

## 3. The offset table (`cmd-0034..0042` → `Hx1400.P[]`)

`cmd-0042` sets the static fields `P` (31 longs), `PG/PGL/PGN/PGW` (24-entry
patch tables) and `PKB` (payload hex). Decoded `P[]`:

| idx | name | value | hex |
|---|---|---|---|
| 0 | SE11 (`sysent[11].sy_call`) | 17837448 | `0x1102D88` |
| 1 | KEXECG (kexec gadget) | 151742 | `0x250BE` |
| 2 | HEN_SIZE | 562240 | `0x89440` |
| 3 | HEN_ENTRY | 19115 | `0x4AAB` |
| 4 | OFF_FIXES | 47121 | `0xB811` |
| 5 | OFF_MMAP | 47338 | `0xB8EA` |
| 6 | OFF_BLOCKUPD | 47608 | `0xB9F8` |
| 7 | OFF_ASLR | 48544 | `0xBDA0` |
| 8 | OFF_NOBD | 48724 | `0xBE54` |
| 9 | OFF_SKIP | 52474 | `0xCCFA` |
| 10 | CFG_UPLOAD | 52845 | `0xCE6D` |
| 11 | CFG_PLUGINS | 53310 | `0xD03E` |
| 12 | ANCHOR | 7964500 | `0x798754` |
| 13 | R_SLOT | 27464368 | `0x1A312B0` |
| 14 | R_OPS | 22192392 | `0x152A108` |
| 15 | R_RET0 | 215534 | `0x349EE` |
| 16 | R_TOUCH | 7596166 | `0x73E886` |
| 17 | R_POPRSP | 117212 | `0x1C9DC` |
| 18 | R_SAVE | 2875456 | `0x2BE040` |
| 19 | R_REST | 2875504 | `0x2BE070` |
| 20 | R_CONT | 937792 | `0xE4F40` |
| 21 | R_PRAX | 117253 | `0x1CA05` |
| 22 | R_PRDX | 1591986 | `0x184AB2` |
| 23 | R_PRDI | 3869226 | `0x3B0A2A` |
| 24 | R_UCRED | 3257492 | `0x31B494` |
| 25 | R_RAXRCX | 360758 | `0x58136` |
| 26 | R_LDRAX | 436979 | `0x6AAF3` |
| 27 | R_ADDRAX | 4178727 | `0x3FC327` |
| 28 | R_STRAXRDX | 3030361 | `0x2E3D59` |
| 29 | R_STRDIRAX | 192971 | `0x2F1CB` |
| 30 | R_UIDPAIR | 4389363 | `0x42F9F3` |

`SE11` is the `sysent[11].sy_call` slot: 14.04 `sysent` base is file
`0x1102B70`, so `sysent[11]+8 = 0x1102D88` — **exact match**.

## 4. Would it port to 14.04 if reachable? Mostly, yes

`check_offsets.py` looks each RVA up in `kernel_1404.bin`. The core gadgets are
**byte-identical at the same offsets**:

| RVA | 14.04 bytes | gadget |
|---|---|---|
| R_RET0 `0x349EE` | `31 c0 c3` | `xor eax,eax; ret` |
| R_PRAX `0x1CA05` | `58 c3` | `pop rax; ret` |
| R_POPRSP `0x1C9DC` | `5c c3` | `pop rsp; ret` |
| R_RAXRCX `0x58136` | `48 89 c8 5d c3` | `mov rax,rcx; pop rbp; ret` |
| R_LDRAX `0x6AAF3` | `48 8b 00 5d c3` | `mov rax,[rax]; pop rbp; ret` |
| R_STRDIRAX `0x2F1CB` | `48 89 07 5d c3` | `mov [rdi],rax; pop rbp; ret` |
| R_SLOT `0x1A312B0` | qword `0xffffffffcbbb2108` | live RW pointer |

A handful do **not** line up and would need re-derivation in 14.04:
`R_PRDX`, `R_PRDI`, `R_STRAXRDX`, `R_ADDRAX`, `R_UIDPAIR`, `R_SAVE`,
`R_REST`, `R_CONT`, `R_TOUCH`, `KEXECG`. That is mechanical (pattern-scan the
14.04 image), **not** the blocker.

**The blocker is reachability.** `dce`'s `d_open` is credential-type gated:

* 14.04 `/dev` surface (hardware census) = `dipsw random urandom dmem0 dce rng`.
* p10/p11/p12 hardware runs: **`/dev/dce` open → EPERM (e1)**, `/dev/dmem0` →
  EPERM. "the driver itself refusing, not devfs hiding them."
* A WebKit content process is not the credential type `dce` accepts. Changing
  that requires a kernel write — circular.

So the same device gate that kills the dmem route also kills Bonk-from-WebKit.

## 5. Conclusion & the one viable reuse

* **Bonk lane: CLOSED for the WebKit/browser chain.** Confirmed by source +
  hardware errno. It is not apm, not a syscall bug; it is a BD-J-only device UAF.
* **Bonk lane: OPEN as a BD-J rebuild.** We have the complete exploit source,
  the offset table, and the kernel is 97.5 % identical to 14.04 with the core
  gadgets already matching. A clean, offline, 14.04-targeted BD-J image is
  buildable from the decompiled `Hx1400` logic — strip the `tester.f5rvoice.com`
  C2, re-derive the ~10 moved gadget RVAs against `kernel_1404.bin`, embed a
  14.04 HEN payload, repack the ISO. `dce` is openable from BD-J (Bonk proves
  it on 14.00; only `apm_clone` changed for 14.04).
* **WebKit path that remains:** core FreeBSD 9-era syscall surface (the 109
  reachable NONE-class handlers — aio/mdbg/blockpool/stats sweep). No public
  kernel bug is portable to 14.04; this is a 0day hunt.

## Appendix — artifacts produced this round
* `Desktop\bonk\decode.py` — bytecode VM disassembler for `cmd-*.bin`.
* `Desktop\bonk\carve_classes.py` — carves the four `/x/offline` classes.
* `Desktop\bonk\check_offsets.py` — decodes `P[]`, checks RVAs vs 14.04.
* `Desktop\bonk\extract\_decomp2\{Hx1400,AXZXkk,EkIKZR,J196rR}.java`.

---

## ADDENDUM (2026-12-12, second pass) — dce's real cdevsw, decoded

The cached `_cdevsw.json` had the `dce` entry **misaligned** (it listed the
d_name field but shifted the op table by one slot). The real, magic-verified
`struct cdevsw` for `dce` is at file `0x1ad2f30` (VA `0xffffffffcc55af30`),
magic `0x8000000017122009`. Verified layout via the known `dmem` entry
(`d_mmap_single = 0xffffffffca90d7a0` at `+0x78`):

```
+0x00 d_version/magic
+0x08 d_name        -> "dce"
+0x10 d_open        0xffffffffcab953b0   (dce.c:0x20e)
+0x18 d_fdopen      0
+0x20 d_close       0xffffffffcab95690
+0x28 d_read        0xffffffffcaa14fd0   (generic ENODEV)
+0x30 d_write       0xffffffffcaa14fd0
+0x38 d_ioctl       0xffffffffcab956a0
+0x40 d_poll        0xffffffffcaa15670
+0x48 d_mmap        0xffffffffcab95d50
+0x50 d_strategy    0xffffffffcaa158b0
+0x58 d_dump        0xffffffffcaa14fd0
+0x60 d_kqfilter    0xffffffffcab95d70
+0x68 d_purge       0
+0x70 (extra)       0xffffffffcab95da0
+0x78 d_mmap_single 0xffffffffcaa14fd0
```

### Fact 1 — `dce`'s `d_open` NEVER returns EPERM

`0xffffffffcab953b0` walks the global softc list (`head 0xffffffffccae2390`),
allocates a 0x90-byte softc if absent, and on every path returns `0` (success)
or a kmalloc/lock error (`0xc` ENOMEM etc.). The only "credential" call,
`0xffffffffcaa3b270` (`(cred[0x60] >> 62) & 1`), does **not** fail the open —
it only sets a softc flag `[softc+0x88] = 1`.

**Therefore the `dce=e1` (EPERM) seen on hardware does not come from the
driver.** It comes from the devfs layer (a devfs rule/permission check) that
wraps the open. This also explains why `dmem0=e1` (a different driver) shares
the same errno.

### Fact 2 — `dce`'s `d_kqfilter` rejects every filter with EINVAL

`0xffffffffcab95d70`:
```
cmp word [rsi+0x38], 0xfff3   ; kn->kn_filter == -13 (EVFILT_EMPTY)?
jne .ret
lea rdi, [log]; mov edx,1; call 0xffffffffca76ea00   ; log/notify only
.ret: mov eax, 0x16           ; EINVAL
ret
```
It never installs a knote. The same stub is present **identically in 14.02**
(pattern `66 83 7e 38 f3 75` at file `0x50de04`) and **14.04**
(`0x50dd74`). So this is not a 14.04 regression.

### Consequence for the Bonk port

Bonk arms `kevent(kq, {ident=dce_fd, filter=-18, EV_ADD})` and treats
`rc==0` as success. On 14.02/14.04 `dce`'s `d_kqfilter` cannot return 0 for
`-18`. Either (a) `-18` is a PS4 **system** filter dispatched before the
cdev `d_kqfilter` (so the cdev hook is irrelevant), or (b) Bonk relies on
14.00-only driver behaviour. Either way, **the exact kevent arm must be
re-validated on 14.04 before any port** — it cannot be assumed to work.

Combined with the hardware-confirmed `open("/dev/dce") = EPERM` from the
WebKit sandbox, **the Bonk/dce lane remains closed for the browser chain.**
The open EPERM is a devfs-layer decision, not the dce driver, so "the driver
is fine, just fix the cred bit" is *not* the situation.
