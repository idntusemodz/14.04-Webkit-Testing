# PS4 14.04 — uipc_usrreq.c audit finding

Date: 2026-12-12
Scope: `kern/uipc_usrreq.c` (SCM_RIGHTS / unix-domain sockets), ranked #2 in
`SCOPING_1404_nondevice_bug.md`. Disassembled from `1402k.elf` (14.02, link base
`0xffffffff82200000`). The whole cluster is unchanged in 14.04 (only rel32
displacement churn; the byte-diff is pure relocation, same as the kernel-wide
result).

## TL;DR

**uipc_usrreq.c is stock FreeBSD and the SCM_RIGHTS lifecycle is correct.**
Every place a file reference is taken, transferred, or dropped is balanced. The
only genuinely UAF-shaped structure is `unp_gc` (the unix-socket cycle garbage
collector), and even that is refcount-protected. **More importantly, uipc does
not provide the one primitive the afterglow chain actually needs** — see the
"why this doesn't help" section. The port cannot reuse the existing chain on a
uipc bug; it would need a whole new trigger.

## Function map (14.02 link VAs)

| VA | name | role |
|---|---|---|
| `0xffffffff824be430` | (memcpy helper) | — |
| `0xffffffff824be4c0` | `unp_...` owner check | looks up socket by fd, compares owner proc |
| `0xffffffff824be610` | `unp_init` / zone init | `uma_zcreate("unpcb", 0xf0, ...)` |
| `0xffffffff824be760` | **`unp_externalize`** | SCM_RIGHTS -> fds |
| `0xffffffff824bebb0` | **`unp_dispose`** | drop all rights in a control mbuf |
| `0xffffffff824becc0` | small wrapper | jumps to `0x82411db0` |
| `0xffffffff824bece0` | **`unp_gc`** | cycle collector / sweep |
| `0xffffffff824bf310` | (unp internal) | — |
| `0xffffffff824bf410` | **`unp_discard`** | drop one file ref (fdrop) |
| `0xffffffff824bf9d0` | `unp_mtx` init | — |
| `0xffffffff824c0640`..`0x824c1ed0` | connect/bind/attach/abort family | — |
| `0xffffffff824c1ed0` | `unp_disconnect`-like | tears down peer linkage |
| `0xffffffff824c2740` | `unp_connect2` | only code xref to a `unp_*` symbol string |

Helpers resolved:
- `0x822c3a10` = **`fdalloc`** (`kern_descrip.c`).
- `0x822c3e30` = **`fdavail`** (`kern_descrip.c`).
- `0x82305510` = **`soisdisconnected`** (`uipc_socket.c`).
- `0x82447300` = **`taskqueue_enqueue`** priority insert (`subr_taskqueue.c`).
- `0x82302a30` = **`unp_detach`** (called by `unp_gc` sweep).

## `unp_externalize` — correct, no partial-failure double free

Signature recovered: `unp_externalize(mbuf *control, mbuf **controlp, int *fdp)`.
It walks the control mbuf's cmsgs. For `SOL_SOCKET`/`SCM_RIGHTS`:

1. `r12 = (cmsg_len - 0x10) >> 3` = number of file pointers.
2. **`fdavail(td, n)` precheck** (`0x822c3e30`); if it fails, `goto flush`
   (error 0x28), discarding every right exactly once.
3. `malloc(n*4)` for the fd out-array.
4. For each right: `fdalloc(td, &fd, ...)`; if it returns non-zero, control goes
   to `0x824beb80` which prints **`"unp_externalize fdalloc failed"`** and
   **panics (`ud2`)** — it is a KASSERT, not a recoverable error. So there is
   **no partial-success path** that could install some fds and then double-free
   the rest.
5. On success it stores the file pointer into the fd table slot
   (`mov [fdtable + fd*8], fp`) — a **transfer** of the reference, not a copy.
   The mbuf's copy is consumed; `unp_dispose` is not run on a successfully
   externalized message.
6. For each transferred file that is itself a socket (`f_ops == &socketops`,
   `0xffffffff83c55410`), it decrements a per-socket counter at
   `[[fp->f_data]+0x18]+0xcc` — the standard "stop charging this socket against
   the sender" bookkeeping.

Verdict: **balanced. No double free, no missing fhold.**

## `unp_discard` — correct

`unp_discard(file *fp)`:
- Non-socket file (`f_type` not socket): decrements the global `unp_rights`
  counter (`0xffffffff84433260`), unlocks, and `jmp 0x822c32d0` = **`fdrop`**.
- Socket file: decrements the socket counter, then **defers** the `fdrop` by
  allocating a 0x10 node, linking it onto the deferred list at
  `0xffffffff84433328`, and enqueueing a taskqueue item (`0x82447300`). This is
  the standard FreeBSD "avoid a lock-order reversal with the socket lock"
  deferral.

Verdict: **balanced. Exactly one `fdrop` per held reference.**

## `unp_gc` — the only UAF-shaped surface, but refcount-protected

`unp_gc` walks the global `unp_list` (`0xffffffff84433270`), marks reachable
unpcbs (`flag & 0x4` = marked, `0x2` = garbage), then sweeps the garbage set:

- For each garbage unpcb with a live peer and matching refcount, it **takes a
  reference** (`lock add [unpcb+0x28], 1`) and records it in a temp array.
- After dropping the list lock, it calls **`unp_detach`** (`0x82302a30`) on each
  recorded socket, then **releases** the temp reference
  (`lock xadd [unpcb+0x28], -1`); only when the old count was 1 does it call the
  unpcb destructor `0xffffffff822c28d0`.

Verdict: the collector is **refcounted and lock-ordered**. A bug would require
either a missing increment on some marking path or a stale list node; the
disassembly shows the reference is taken before the lock is dropped and released
after detach, which is the correct order. This is stock FreeBSD `unp_gc`.

## Why this does not help the port (the important part)

The afterglow chain's trigger is a **knote (kevent) whose `kn_hook` is freed by
closing a *different* file descriptor that shares the same `f_data`**:

```
open("/dev/apm")        -> watched fd  (softc S)
open("/dev/apm<unit>")  -> doomed  fd  (same softc S)
kevent(q, watched)       attaches knote -> kn_hook = S
close(doomed)            -> d_close frees S; watched's knote is NOT detached
setsockopt(IPV6_RTHDR)   -> reclaims S with a fake body
kevent(q, ...)           -> knote dereferences the fake body -> ROP
```

That primitive is **"two `struct file`s, one `f_data`, close B frees it, a knote
on A survives."** It exists only because a **clone-capable cdev** hands two
opens the *same* softc without a shared refcount. uipc has nothing like it:

- `dup()`/`fork()`/`SCM_RIGHTS` all share the **same `struct file`** and bump
  `f_count`; closing one never frees `f_data`.
- `socketpair()`/`accept()` give each fd its **own** socket and unpcb.
- `unp_gc` frees an **unpcb**, but knotes hook a **socket**, not an unpcb, so a
  freed unpcb is not reachable through the knote path the chain uses.

So re-targeting the existing rthdr-reclaim + knote-ROP infrastructure to a uipc
bug is **not possible without writing a new trigger**. A uipc bug (if one
exists) would be a fresh exploitation problem, not a re-parameterisation.

## Conclusion

- **uipc_usrreq.c: clean for our purposes.** No free-while-referenced in the
  SCM_RIGHTS lifecycle; `unp_gc` is refcount-protected.
- **The "same-shape device UAF" strategy is dead** because every clone-capable
  cdev is unreachable in the 14.04 sandbox (probe: all `units=0`, `ENODEV`).
- **Moving forward requires either** (a) a brand-new UAF with a new trigger, or
  (b) finding a reachable clone-capable object by a path the probe did not try.

## Reproduce

- `kdiff_uipc_locate.py` — locates the cluster from the build-path strings.
- `kdiff_uipc_funcs.py` — prologue scan + first-string/first-call per function.
- `kdiff_uipc_dump.py <lo> <hi>` — annotated disassembly with string resolution.
- `kdiff_helpers.py` — identifies `fdalloc`/`fdavail`/`soisdisconnected`.
- `kdiff_uipc_verify.py` — deferred-fdrop helper + 14.02/14.04 identity check.
