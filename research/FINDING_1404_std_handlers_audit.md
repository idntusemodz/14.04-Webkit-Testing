# FINDING 1404 — standard-syscall handler audit (complete)

Date: 2026-12-13
Kernel: `mkv_gen\_scratch\kernel_1404.bin`
Method: link-base proved = `0xffffffff82200000`; sysent at file `0xc570b0`
stride `0x18`; handler link→file = `va - 0xffffffff82200000`.
Disassembly: `_sony_std.txt` (Sony-specific), `_sf_nc.txt` (sendfile/netcontrol),
`_std_rest.txt` (remaining standard). Dumpers `_dump_sony_std.py`, `_dump4.py`, `_dump5.py`.
Helpers labelled: copyin=`0x2bdcb0`, copyout=`0x2bdbc0`, bzero=`0x2bda00`,
copyin_wrap=`0x2be160`, sockargs=`0x36d810`.

## Scope

Every standard (<500) FreeBSD handler with a `libkernel.sprx` stub is the last
un-audited lane. This pass walks **all handlers that contain a `copyin`,
`copyout`, or other user-memory touch**, plus the Sony-modified ones. Handlers
with no user-memory access (read/write plumbing, id getters, etc.) are stock
FreeBSD primitives and out of scope.

## Verdict table

| nr | name | copy sites | verdict |
|----|------|-----------|---------|
| 56 | revoke | none | **clean** — stock `revoke` (namei → `VOP_REVOKE`); refs handled by VFS |
| 99 | netcontrol | 1 copyin + 1 copyout | **clean** — buffer fixed `0xa0`; `size>0xa0`→EINVAL; every dispatch arm checks `size<N` before touching buffer; copyout bounded by same `size` |
| 113 | socketex | 1 fixed `0x20` copyin | **clean** — fixed-size option struct; objects refcounted (`lock xadd [obj+0x28]`) |
| 141 | kqueueex | 1 fixed `0x1f` copyin | **closed elsewhere** — kqueue lane proven closed (`FINDING_1404_kqueue_core_closed.md`) |
| 165 | sysarch | LDT copies | **clean** — `start+count ≤ 0x20000`; bitmap idx `≤0x3fff` in `0x8000` buf; canonical check `shr rax,0x2f` |
| 379 | mtypeprotect | none | **clean** — `addr+len` carry check, round-up carry check, `prot ≤ 0xa`, flag mask `&0xc8==0` |
| 393 | sendfile | 1 fixed `0x20` copyin | **clean** — fixed header copy; stock FreeBSD body `0x167bd0`; foffset `js error`; Sony only added witness logging (`0x379010`/`0x3792c0`) |
| 54 | ioctl | copyin + copyout | **clean** — `IOCPARM_LEN` (`bextr`, ≤`0x3fff`) is BOTH the `kmalloc` size AND the copyin length; allocation matches copy |
| 202 | __sysctl | 3 copyin + 1 copyout | **clean** — `namelen-2 ≤ 0x16` ⇒ `namelen ≤ 24`; `namelen*4 ≤ 0x60` exactly fills the buffer to the canary; `SYSCTL_IN` helper checks `remaining ≥ len` before copyin |
| 444 | kldunloadf | none | **dead** — returns `0x4e` (ENOSYS) immediately |
| 454 | _umtx_op | 7 copyins | **clean** — every copyin is fixed `0x10` (timespec); each validates `tv_nsec ≤ 0x3b9ac9ff`; op jump table bounded `≤0x17`; CVE-2020-7457 SHM UAF already patched |
| 455 | thr_new | 2 copyin + 1 wrap | **clean** — `paramlen ≤ 0x68` gates copyin into `0x68` buf; TLS copies fixed 4/`0x20` into exact stack slots |
| 477 | mmap | none | **clean** — stock `kern_mmap`: addr alignment, `len` overflow (`not`/`cmp`), prot/flags/file-offset validation; no user copy |
| 74 | mprotect | none | **clean** — stock; `addr+len+0x3fff` round-up carry caught by `jb` |
| 97 | socket | none | **clean** — stock socket create; cred check `0x26e2e0`; no user copy |
| 105 | setsockopt | via sosetopt | **clean** — optlen `js error` (negative rejected); validated `sosetopt` `0x102bc0` does the copy |
| 118 | getsockopt | fixed 4 copyin + 4 copyout | **clean** — 4-byte optlen only |
| 27 | recvmsg | fixed `0x30` copyin + `0x30` copyout | **clean** — `msghdr` fixed; iovecs via stock `sockargs` `0x36d810` (validates iovlen) |
| 28 | sendmsg | fixed `0x30` copyin | **clean** — same `msghdr` + `sockargs` path |

## Conclusion

**Every user-memory-touching standard handler is stock FreeBSD 9.x and bounded.**
No missing length/offset bound, no allocation/copy mismatch, no lifetime bug.
This is the expected result: 14.04 is a recompile of an unchanged `.c` set, so
the standard handlers carry no *new* bug — and none carried a second latent bug
besides the (now-patched) `apm` one.

Combined with prior findings:
- `FINDING_1404_ungated_surface_clean.md` — 81 Sony-specific ungated handlers clean.
- `FINDING_1404_blockpool_closed.md` — blockpool clean.
- `FINDING_1404_kqueue_core_closed.md` — kqueue core stock/closed.
- this doc — standard FreeBSD surface clean.

⇒ **The reachable kernel surface, as statically bounded, has no remaining
memory-safety candidate.** A genuinely new 0-day on the browser lane is not
reachable by auditing these handlers; it would require either (a) a semantic
bug deeper than a bounds check (e.g. in the un-walked sendfile body or a
specific ioctl/sockopt sub-handler), or (b) a reachable syscall the static
census missed because `libkernel_web`'s real stub set is not readable on disk.

## The open measurement (decisive)

`libkernel_web.sprx` on disk is truncated (48180 B), so the *actual* set of
syscalls the browser process can invoke is unknown. Because 14.04 WebKit
userland RCE works, that set can be enumerated at runtime from inside the
browser with the existing userland read primitive (`ctx.p.read8(libkernelBase)`),
which `seedStubs()` already uses. That collapses the audit to the exact stubs
present, rather than the 298-stub `libkernel.sprx` superset.
