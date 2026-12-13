# 14.04 — /dev/dmem0, the credential-type gates, and what is left

Date: 2026-12-12
Kernel image: `mkv_gen\_scratch\kernel_1404.bin`
Text LOAD: file `0x0`, VA `0xffffffffca688000`, fsz `0xcfe988` (R E)
Rule: `VA = file + 0xffffffffca688000` for text.

---

## 1. The sandbox's whole /dev surface is six nodes

```
dipsw  random  urandom  dmem0  dce  rng
```

`dmem0` and `dce` have their own cdevsw methods; the rest share generic stubs.

### dmem cdevsw (file `0x1a50450`, d_name -> `0xffffffffcae4afcc` "dmem")

| field | value |
|---|---|
| d_open | `0xffffffffca90c280` |
| d_close | `0xffffffffca90c2d0` |
| d_ioctl | `0xffffffffca90c320` |
| d_mmap | `0xffffffffca90d510` |
| d_mmap_single | `0xffffffffca90d7a0` |

All of these live in `kern_dmem.c` (source path string
`W:\Build\J02702003\sys\freebsd\sys\kern\kern_dmem.c` at RO `0xffffffffcae4b243`,
line references up to `0x438` = 1080).

## 2. `dmem_mmap_single` — a user-chosen offset, no ownership check

`0xffffffffca90d7a0` is a textbook `d_mmap_single(cdev, vm_ooffset_t *offset,
vm_size_t size, vm_object **objp, int nprot)`:

```
rbx = curthread; r15 = rsi (offset ptr); r12 = rdx (size); r14 = rcx (objp)
[r15] -> *offset                                 ; user controlled
...
cmp [rbp-0x40], 0x1e0                            ; dmem accounting tweak
mov rbx, [r15]                                   ; *offset
test rbx, rbx ; js fail                          ; offset >= 0
mov rax, 0x5000000000 ; sub rax, rbx ; cmp rax, size ; jb fail
                                                 ; offset + size <= 0x5_0000_0000
call 0xffffffffca8fe030                          ; dmem object lookup
call 0xffffffffca8fef30                          ; dmem object sizing
```

So the *only* arithmetic checks on the offset are `>= 0` and
`offset + size <= 0x5000000000`. There is no "does this range belong to the
calling process" test anywhere in the handler.

The gate is entirely in credential predicates:

| helper | test |
|---|---|
| `0xffffffffcaa3b6f0` | `cred[0x6f] & 0x40 && cred[0x82] & 0x80` |
| `0xffffffffcaa3b730` | `cred[0x6f] & 0x20 && cred[0x82] & 0x40` |
| `0xffffffffcaa3b5c0` | `cred[0x58] + 0xc7ffffffeffffffc <= 0xe && bit in 0x6001` |
| `0xffffffffcaa3b270` | `(cred[0x60] >> 62) & 1` |

`d_open` uses only the first two: either one being true denies the open with
EPERM(1). `d_mmap_single` adds the last two.

## 3. Those helpers are credential-TYPE predicates, not priv_check

Neighbouring helpers in the same cluster (`0xffffffffcaa3b430` onward) are a
dense family of the form

```
movabs rcx, 0x3800000000000007    ; ...000f, ...0010, ...001f, ...020001,
cmp qword ptr [rdi + 0x58], rcx   ;      ...020002, 0x3800000010000009 ...
sete al
ret
```

That is `cred->cr_sceType == <constant>`, i.e. "is this process a
SceWebProcess / SceShell / SceGame / …". The `0x3800...` tag is the Sony
credential family.

**Consequence:** the dmem device is not guarded by `priv_check(td, priv)` at
all. It is guarded by "which kind of process are you". A WebKit content
process is one specific type, and whether it happens to match is not derivable
from the image — it needs one run on the console.

## 4. `dmem_container` (586) is the syscall face of the same subsystem

`sysent[586]` = `0xffffffffca906390`, and it references `kern_dmem.c` at 28
sites up to `+0x2fa4`. It is `priv_check`-gated (priv `0x2ad`), so a web
process cannot reach it.

`sysent[585]` is `is_in_sandbox`, not `dmem_container` as the p8 name table
assumed. `sysent[627]` is `get_cpu_usage_all`, not `mmap_dmem`. The p8
`SONY_NAMES` table is a best-effort label set and is wrong on those two; the
probe only uses it for display.

## 5. Also confirmed dead this round

| syscall | handler | shape |
|---|---|---|
| 619 `test_debug_rwmem` | `0xffffffffca9f1e30` | stub: `mov eax,0x4e; ret` |
| 640 `set_uevt` | `0xffffffffca798420` | stub: `xor eax,eax; ret` (0x2000 of padding after) |
| 658 `fdatasync` | `0xffffffffca9d0f60` | 16 bytes, jmp tail |

## 6. mdbg (573 / 601) — ungated by priv_check, gated by credential type

Both `mdbg_call` (`0xffffffffca79a420`) and `mdbg_service`
(`0xffffffffca79d260`) are **not** `priv_check`-gated, but both call
`0xffffffffcaa3b430` (`cr_sceType == 0x3800000000000007`) and other members of
the credential-type family. So the debug surface is "open to the debugger
credential type", not "open to everyone".

## 7. What this leaves

Every Sony-specific entry point reachable from a web process is guarded by
either `priv_check` or a credential-type match:

* gated by `priv_check`: 532, 559, 586, 587, 602, 603, 658
* core FreeBSD (ungated, no Sony gate): everything else below 530, plus 530-679
  minus the above — i.e. the ordinary socket / kqueue / vm / file-descriptor
  surface
* credential-type gated: mdbg 573/601, dmem device, jitshm (533/534)

Since the surviving private 14.04 exploit also works on 14.02 (identical
kernel), and Sony gates its own surface by credential type, the bug is most
likely in **core FreeBSD 9-era code** — the same category as afterglow's own
cdev/kqueue UAF — not in the Sony-specific handlers.

## 8. One run settles the dmem question

`p10` (`afterglow-1404-probe-testers-p10.zip`) adds, read-only and
non-destructive:

```
probe open   /dev/dipsw=.. /dev/random=.. /dev/urandom=.. /dev/dce=.. /dev/rng=..
probe dmem   /dev/dce    o0=.. o1000=.. o100000=..
probe dmem   /dev/dmem0  o0=.. o1000=.. o100000=..
```

Run:

```
http://<PC-IP>:8000/launch.html?log=1&afterglow=probe&jitshm=1
```

A `probe dmem /dev/dmem0 o0=ok[...]` line means a web page can map kernel-side
dmem with a self-chosen offset — that is the primitive, and the rest of the
port becomes mechanical. An `=e1` means the credential type does not match and
the device route is finally closed for good.
