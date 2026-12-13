# FINDING 1404 — glycerin is structurally unable to fire on 14.04

Date: 2026-12-12 (verified against kernelpanic-1404-20261212-235833 corpus)

## What glycerin actually does

`aio_submit_cmd(4097, aioReq, 1, 3, stat)` — cmd 4097 = `0x1000 | 1`.
- `0x1000` = the "multi/batch" flag (`test r15d,0x1000` at `ca7a9cca` takes the
  array-of-0x58 path).
- low bits `1` = **AIO read** (`and edi,0xfff; lea esi,[rdi-1]; cmp esi,1` at
  `ca7a9a68`).

`aioReq` only sets `[+32] = dceFd`; `[+8]=0` (nbyte) and `[+16]=0` (buf) are zero.
So it submits a **0-byte read on `/dev/dce`**.

`dce` cdevsw (`0x1ad2f30`):
- `d_open  cab953b0`, `d_close cab95690` (literal `xor eax,eax; ret` — no-op, does
  NOT free the softc), `d_read caa14fd0` = generic **ENODEV**, `d_write` same,
  `d_ioctl cab956a0` (capability-gated), `d_kqfilter cab95d70` (EINVAL always).

A read on `dce` hits `d_read = caa14fd0` and returns **ENODEV immediately**. The
AIO request therefore *completes on submit*.

## Why the delete step always fails

`aio_multi_delete` (`ca7a7700`) free-path conditions (from disasm):
- `[req+0xc] != 0`  (started / mode set — submit writes mode=3 here, OK)
- `[req+0x50] == 0` (not queued on a completion list)
- `[req+4] == 0`

Otherwise it writes status `0x80020010` = **EBUSY** and skips.

Hardware proof (seed-voll.txt / db, 24/24 glycerin attempts):
```
attN id=... del=0x80020010 spray=126 poll=0x10003 no-entry
```
`poll=0x10003` → low byte `3` = **complete**. The request is already done when
delete is called, so delete returns EBUSY and never frees. No free ⇒ no UAF ⇒
the landing pad (`glycerin` / `RAN0`) is never reached.

## The 32 "OK/OK" rows are NOT a double free (verified)

Raw `aio_log` for `ps4-c3jar4` step 13 (the source of the "wins"):
```
PROLAPSE multi submits [[0,49259,0],[0,108,0]]
PROLAPSE multi delete#1 -2147352560/-2147352560   (EBUSY, still pending)
PROLAPSE multi write 1/1
PROLAPSE multi poll 3/3                            (complete)
PROLAPSE multi delete#2 0/0                        (free #1, success)
PROLAPSE multi delete#3 -2147352573/-2147352573    (ESRCH, already gone)
```
That is exactly one free followed by ESRCH. Not two frees of one object.

More importantly: `delete-while-busy rv=0 status=-2147352560` shows a *pending*
(started, not completed) request is ALSO EBUSY. So `aio_multi_delete` only ever
reaps **completed** requests. There is no "cancel a live request" window at all.

## Conclusion

`aio_multi_delete` on 14.04 = "reap a completed request". It cannot free an
in-flight request. The dce read completes instantly. Therefore the glycerin
race window (free request while in-flight, reclaim, completion writes into
freed object) **does not exist** on 14.04. This is structural, not a tuning bug:
changing BODY_SIZE / spray zone / core pinning cannot create the window.

Glycerin (as shipped in CumHen 1404) is a dead lane for the WebKit/browser
process.
