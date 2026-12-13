# PS4 14.04 — CumHen's three kernel lanes are all non-viable

Date: 2026-12-12
Status: **DECISIVE NEGATIVE** — closes the CumHen corpus as an Option-B source.

## TL;DR

The third-party `CumHen` package ships three 14.04 kernel lanes:

| lane | claimed bug | verdict on 14.04 |
|---|---|---|
| `web/chain/1404/lapse` + `web/cumhen/lapse` | Lapse AIO double-free | **PATCHED** (see `FINDING_1404_aio_lapse_patched.md`) |
| `web/chain/1404/aio` + `web/cumhen/dce` | `/dev/dce` AIO object UAF + 126-socket reclaim | **UNREACHABLE** — `/dev/dce` open returns EPERM; and the underlying "stale id" premise is false |
| `web/chain/1404/glycerin` | kqueue/IPV6 header reclaim, needs the same dce UAF as the free source | **UNREACHABLE** — same `/dev/dce` gate |

None can produce a kernel write on 14.04. This matches the access log: CumHen was
never run on a PS4 (`web/logs/access-20261211.txt` = only `curl` + desktop Chrome).

## 1. `/dev/dce` does not exist as a device node

- Full-image string scan: the only `dce` hits are the **kernel module** `dce.c`
  (interrupt/process locks: `"dce interrupt lock"`, `"dce process list lock"`),
  not a cdev. There is **no `/dev/dce`** and no `dce` cdevsw.
- Hardware probe p11 (retail 14.04): `open("/dev/dce", O_RDWR)` → **errno 1
  (EPERM)**, `open("/dev/dmem0")` → **errno 1**, `open("/dev/auditpipe")` →
  **errno 2 (ENOENT)**.
- CumHen's `dce/jb.js` therefore dies on its very first syscall. No AIO object is
  ever created, so the 126-socket reclaim never has a freed 0x80 object to take.

## 2. The claimed "stale id after delete" UAF is not real

CumHen's `dce` design (its own comment) is: *"The AIO is freed by closing
/dev/dce while it is still live, then the spray reclaims the freed 128-byte
object"* — i.e. `aio_multi_delete` frees the `aio_object` but leaves its id
resolvable, then a later `aio_multi_poll` walks the freed memory.

Reading `_aio_multi_delete` (`vfs_aio2.c`, body `0xffffffffca7a7700`) shows this
is **not** what happens. Every path that frees the whole `aio_object` converges
on `0xffffffffca7a7e73`, frees the object's sub-allocations and the object
itself (`0xffffffffca7a7e83`..`0xffffffffca7a7ebf`), then calls
**`id_remove` = `0xffffffffca8d6ae0`** at `0xffffffffca7a7ec4`.

`id_remove` (`orbis_idt.c` line 0x17a, `0xffffffffca8d6ae0`):

```
and   r15d, 0x1fff          ; handle
lock  [ctx+0x200]           ; idt bucket spinlock
mov   word [entry+0x26], 1  ; entry state -> FREE
movzx eax, [ctx+0x224]      ; save current id
mov   word [entry+0x24], ax
mov   [ctx+0x224], r15d
dec   dword [ctx+0x22c]     ; live-id count--
inc   word [entry+0x28]     ; generation++
unlock
mov   qword [entry+0x10], 0 ; <-- object pointer CLEARED
```

So after delete the handle is **invalidated**: state becomes `1` (free) and
`entry+0x10` (the object pointer) is zeroed. A subsequent `id_rlock`
(`0xffffffffca8d6bb0`) rejects it twice over — it requires `state == 3`
(`cmp word [entry+0x26], 3`) and returns `[entry+0x10]`, which is now NULL.
`aio_multi_poll` therefore returns `EINVAL`/`ESRCH`; there is no stale
dereference.

The `!= 1` (partial) delete path does **not** free the object — it frees one
`queue_ent`, NULLs that slot (`0xffffffffca7a7da2`) and leaves the id valid. It
cannot be used to manufacture a dangling id either.

Conclusion: even if `/dev/dce` were openable, the "free object, keep id
resolvable" premise on which both the `dce` and `glycerin` lanes are built is
false on 14.04.

## 3. Why this is consistent with everything else

- 14.04 == 14.02 except the deleted `apm_clone` handler, so any bug fixed
  *before* 14.02 (Lapse, the id-table destroy semantics) is present as fixed.
- CumHen was authored against a *guess* of the 14.04 kernel, not measured on
  one; its README/RUN.md claims are contradicted by the p11 hardware probe.

## Consequence

The CumHen corpus is exhausted. Option B cannot be satisfied from it. Remaining
options are: (a) audit the still-unread reachable NONE-class handlers for a
genuinely new bug, or (b) obtain a private 14.04 kernel bug (SaudiDos /
mansoor0x class). No port of an existing public exploit remains.

## Addendum (p13): the open-mode gap

The p10/p11 hardware probes that produced the `dce=e1` result opened the
device **`O_RDONLY` only**. Glycerin's first real step is

    open("/dev/dce", O_RDWR)          /* flags = 2, confirmed in jb.js @40288 */

so the read-only EPERM does not by itself prove the read-write open fails.
devfs can gate open modes independently, and the kernel-side `dce` `d_open`
(`0xffffffffcab953b0`) never itself returns EPERM (its only cred call sets a
softc flag), so the EPERM we saw is a devfs-layer rule whose mode mask has not
been measured.

p13 (`afterglow-1404-probe-testers-p13.zip`) closes this gap. It runs
`probeGlycerin()` inside the normal `?afterglow=probe` path and reports:

    probe glyc   dce rd=.. wr=.. rw=.. rw+nb=..
    probe glyc   dmem0 rd=.. wr=.. rw=.. rw+nb=..
    probe glyc   stubs <missing 669/662/664 | all resolved>
    probe glyc   socks=<n> setopt rv=.. errno=..
    probe glyc   verdict ...

It only opens/closes descriptors and makes one harmless `setsockopt(17,128)`
preflight identical to glycerin's; no race, no spray persisted.

Status of the glycerin lane is therefore **reopened pending the p13 hardware
result**: the `id_remove` argument above still says the "dangling id" premise is
false on 14.04, but that only bites *after* the device is open. If `rw=ok`
appears, that premise must be re-examined against glycerin's actual submit /
delete / close ordering rather than dismissed on the earlier O_RDONLY data.
