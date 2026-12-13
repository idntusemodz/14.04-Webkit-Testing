# Session summary — 2026-12-12

Focus: find a kernel escalation primitive for PS4 **14.04** that is reachable
from the WebKit content process.

Outcome: **no confirmed primitive**, but the search space is now mapped with
kernel disassembly + hardware evidence rather than guesswork. One surface
remains untested.

---

## 1. The whole kernel diff (why 14.02 chains do not port)

A full text-page diff of 14.02 vs 14.04 (3,326 text pages) found exactly **one**
code change in the entire kernel:

- The `apm_clone` device handler was **removed**.
- The literal string `apm_clone` occurs **0 times** in the 14.04 kernel.
- Everything else is byte-identical but relocated (97.5% identical-but-moved).

Consequence: any 14.02 bug that does **not** depend on `apm_clone` still exists
in 14.04. The live afterglow chain was itself an `apm` + `d_kqfilter` +
`d_close` UAF reclaimed by `setsockopt(fd,17,128,...)`, so it dies with the
handler.

See `findings/FINDING_1404_apm_clone_removed.md`.

---

## 2. Glycerin (CumHen `/dev/dce` + AIO race) — **structurally dead**

The glycerin chain ships with CumHen for 1404. Its shape:

1. `open("/dev/dce", O_RDWR)`
2. `aio_submit_cmd(4097, aioReq, 1, 3, stat)` — cmd `4097 = 0x1000|1` = a
   **multi-path 0-byte read** on the dce fd
3. `aio_multi_delete(stat, 1, delStat)` — intended to free the request
4. `close(dFd)`
5. spray 126 sockets with `setsockopt(IP_OPTIONS, 128, 104-byte body)`
6. poll 3×8, look for the landing pad (`N0VA` / `RAN0`)

### Why it cannot fire

- `dce`'s `d_read` and `d_write` are the **generic ENODEV stub**
  `0xffffffffcaa14fd0`. A 0-byte read therefore completes **instantly on
  submit**.
- `aio_multi_delete` (`0xffffffffca7a7700`) only frees a request whose state is
  **3 or 4** (completed). It returns `0x80020010` = **EBUSY** otherwise.
- Hardware confirms: all 24 glycerin attempts log
  `del=0x80020010 ... poll=0x10003 no-entry` — `poll` low byte `3` means the
  request was **already complete** when delete ran.
- `dce`'s `d_close` (`0xffffffffcab95690`) is a literal `xor eax,eax; ret` —
  it frees **nothing**, so the chain's `close()` cannot create a hole either.

No free ⇒ no reclaim ⇒ no UAF. This is structural: spray size, zone and core
pinning cannot open a window the kernel never opens.

### The 32 "OK/OK" rows were a false positive

Raw `aio_log` for `ps4-c3jar4` step 13:

```
PROLAPSE multi delete#1  EBUSY   (still pending)
PROLAPSE multi write 1/1
PROLAPSE multi poll 3/3          (complete)
PROLAPSE multi delete#2  0/0     (one free, success)
PROLAPSE multi delete#3  ESRCH   (already gone)
```

One normal free, then ESRCH — **not** a double free.

### Cancel was tried too

`aio_multi_cancel` (666) was already exercised on hardware:
`cancel status=2`, `AIO_NOTCANCELED`, and
`att0 poll-vor-delete=0x00000001 AIO_NOTCANCELED`. So there is no
"cancel a live request" door either.

See `findings/FINDING_1404_glycerin_structural.md` and
`findings/FINDING_1404_aio_lapse_patched.md`.

---

## 3. Sploitus / hit2345 "Peabl" listing — our own WIP fork

The listing
`sploitus.com/exploit?id=8296D9FD-3B8E-5902-AA96-B6E29F78B44E` resolves to
`github.com/hit2345/Peabl`, a fork of this lineage (README credits:
afterglow — well0nez, offsets — yxbxO, 14.04 port — iDntUseModz).

- Its own README status table says **"dipsw spray / UAF — in progress"** and
  **"uid 0 + RWX mmap — pending"**. It does not work.
- `sp_hx_krw.js` imports `./hx_kevent.js`, which **does not exist** (404) and
  is not loaded by anything. Dead code.
- `sp_hx_tables.js` is just the `HX1400_TABLES` gadget/patch data.

Its one new idea — kevent/knote UAF — is closed:

- Sandbox `/dev` census: only `dce` and `dipsw` open. All 11 devices that have
  real kqfilters (`apm bpf bt mbus mbus_av pltauth0/1 zlib ctrlp hmd_cmd`) are
  **ENOENT** in the sandbox.
- `dce`/`dipsw` `kqfilter` return errors for every filter
  (`-16,-17,-19,-20,-21,-22`).
- `dce d_kqfilter` disasm returns EINVAL unconditionally.

See `findings/FINDING_1404_peabl_sploitus.md`.

---

## 4. Other lanes checked and closed

| Lane | Why it is closed |
|---|---|
| AIO multi-wait mode-0 (Relapse/Bagagwa) | patched in 14.04 |
| Celsius `ffs_mount` overflow | patched in 13.50 |
| CVE-2026-49415 execve TOCTOU | shape absent in 14.04 |
| CVE-2024-43102 umtx | not a PS4 bug |
| 81 ungated Sony syscall handlers | audited, clean |
| jitshm / physhm / uipc / wobkot | see findings folder |

---

## 5. What is left — p14 `dce` ioctl probe

`dce`'s ioctl dispatcher is real and **has never been called** (0 ioctl
mentions in the whole 1.7 MB hardware log). p14 shipped a non-destructive probe
that:

1. opens `/dev/dce` O_RDWR,
2. fires all 17 ioctl branches with a zeroed 64-byte buffer,
3. logs `0x..` / `eNN` / `threw` per command,
4. closes the fd.

Credential-gated commands reject before reading the buffer. The ungated
`0x80088209` → `ca76f170` (`kern_event` knlist) is the real question: if it
registers a knote, the kevent/knote UAF may be reachable via ioctl even though
`d_kqfilter` answers EINVAL.

Probe lines to read:

```
probe dioctl dce O_RDWR fd=.. cmds=17
probe dioctl ctrl0=eNN knote=.. c3eb0a=.. ... g_2f20=..
```

---

## 6. Remaining strategic options

1. **`dce` ioctl** — the p14 probe (in flight).
2. **Static signed SELF → `execve`** — flips the provenance gate
   (`+0x104 = 1`) and exposes all 680 syscalls. Note this is a *capability
   unlock*, not a memory-corruption primitive; it only matters if a buggy
   handler sits behind it.
3. **BD-J / disc-based** — runs outside the WebKit dynamic-SELF gate.
