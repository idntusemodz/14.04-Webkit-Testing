# PS4 14.04 — physhm_pager.c disassembly finding

Date: 2026-12-12
Scope: `vm/physhm_pager.c` — the DMEM / physical-shared-memory driver, ranked
#2 in `SCOPING_1404_nondevice_bug.md`. Disassembled from `1402k.elf`
(14.02 at link base `0xffffffff82200000`) and confirmed identical in
`kernel_1404.bin` at `-144` bytes.

## TL;DR

1. **physhm is reachable and it is built *for the browser*.** `physhm_open`
   (syscall 628) and `physhm_unlink` (syscall 629) both gate on the caller being
   a **WebCore process** — the exact context our WebKit exploit runs in. Unlike
   the `/dev` route, this is not a dead end.
2. **But the async-pager UAF theory is dead.** `physhm_pager_getpages` and
   `physhm_pager_putpage` are **unimplemented panic stubs**: they print
   `"physhm_pager_getpages called"` / `"...putpage called"` and execute `ud2`.
   There is no asynchronous pager daemon and therefore no wide pager UAF window.
3. **The live structure is a name-keyed red-black tree + refcount.** Region
   lifetime is governed by a refcount (`+0x14` acquire / `+0x28` release) and a
   destructor at `0xffffffff822c28d0` on zero. This is UAF-shaped *if* a
   reference can outlive the free, but the tree removal and the refcount
   decrement are done under the same mutex, so the obvious path is balanced.

## Function map (14.02 link VAs)

| VA | name | role |
|---|---|---|
| `0xffffffff823ff260` | `physhm_open` | syscall 628 — map a DMEM region |
| `0xffffffff8248f490` | `physhm_unlink` | syscall 629 — release / unmap by name |
| `0xffffffff8248f0e0` | `physhm_tmpmap` | allocates one 0x4000 temp map area at init |
| `0xffffffff8248f190` | `physhm_pager_init` | allocates a pager, links into TAILQ |
| `0xffffffff8248f250` | `physhm_pager_deinit` | unlinks pager from TAILQ |
| `0xffffffff8248f350` | `physhm_pager_getpages` | **PANIC STUB** |
| `0xffffffff8248f380` | `physhm_pager_putpage` | **PANIC STUB** |
| `0xffffffff8248f3b0` | (trivial) | zeroes two out-pointers, returns 1 |
| `0xffffffff8248f3e0` | (getter) | returns `[obj+0x130]` sign-extended |
| `0xffffffff8248f3f0` | `physhm_hold_range` | bounds-checks an offset/len, holds |

All of these sit in `0xffffffff8248f000`–`0xffffffff8248f490`, a single
compilation-unit cluster. In 14.04 they are shifted by `-144` bytes
(e.g. `getpages` stub at `0xffffffff8248f2c0`) and are **byte-identical**.

## `physhm_open` — the DMEM mapping syscall

Prototype recovered from the body: it reads `uap[0]` (address), `uap[1]`
(size), `uap[2]` (flags/type), and several more fields, then:

- **size must be a multiple of `0x4000`** (`test r12d, 0x3fff` → EINVAL 0x16).
- a second length field is also checked for `0x3fff` alignment.
- flags are masked against `0xffffffcc` / `0xe09fff6f` and must be a valid subset
  (→ EINVAL if not).
- `[proc+0x8a4]` (a per-process "webcore" tag) must equal `1`.
- three privilege/context calls: `0xffffffff825b3780`, `0xffffffff825b37c0`,
  `0xffffffff825b3650`. If the last fails it prints
  **`"[KERNEL] nonsecure WebCore process can't map DMEM."`** and returns EPERM.
- On success it calls `0xffffffff8247a960` (the real mapping helper) and stores
  the resulting handle at `file->f_data + 0x398`.

**Reachability:** the DMEM path is intentionally opened to the WebCore process.
Our exploit *is* the WebCore process. So this is the first non-device candidate
that is plausibly callable from the sandbox — exactly what the p9 `&jitshm=1`
run will tell us for jitshm (whether the kernel's privilege gate lets an
unprivileged-but-webcore caller through).

### The credential gate polarity (important caveat)

The three checks are small credential-flag predicates, not jail walks:

- `0xffffffff825b3780`: returns `1` iff `cred[+0x6f] & 0x40` **and**
  `cred[+0x82] & 0x80`. Caller treats `!= 0` as **EPERM**.
- `0xffffffff825b37c0`: same but `cred[+0x82] & 0x40`. Caller treats `!= 0`
  as **EPERM**.
- `0xffffffff825b3650`: derives an index from `cred[+0x58]` and returns `1` iff
  that index is in a small allowed set (bits 0/13/14 of `0x6001`). **The caller
  treats a return of `1` as the "nonsecure WebCore process" case and returns
  EPERM** (`je proceed` when the result is 0).

So the polarity is: a process whose credential lands in that special set is the
one *refused*, and the message printed is literally
`"[KERNEL] nonsecure WebCore process can't map DMEM."` In other words the static
evidence suggests `physhm_open` **refuses the webcore/browser process type** and
is meant for native (game/app) processes instead. That is the opposite of the
first-glance reading and it means physhm is **probably not reachable from our
browser exploit** — but this hinges on what `cred[+0x58]` actually is at runtime,
which only a probe can settle. Add a `physhm=1` opt-in probe (mirroring
`jitshm=1`) before committing to this route.


## `physhm_unlink` — release by name

- Validates a flags word against `0xffdff1fc` / low two bits.
- Walks a **red-black tree** rooted at `physhm_list` (`0xffffffff8442a610`):
  node layout `+0x00` left, `+0x08` right, `+0x20` name (strncmp of 0x400).
- On a name match it allocates a small dict entry (`0xffffffff824110a0`), fills
  `{node, id, [obj+0x118], flags, 1, 1}` and links it.
- Acquires a reference: `lock add dword ptr [region+0x14], 1`.
- Removes the region from the tree under `mutex` at `[file+0x48]`.
- Releases: `lock xadd dword ptr [obj+0x28], -1`; if the old value was 1 it calls
  the destructor `0xffffffff822c28d0(obj, ...)`.

So there are **two** refcounts in play: `+0x14` (region acquire in the found
path) and `+0x28` (release in the common exit path). A free only occurs when the
`+0x28` count reaches zero, and the tree unlink happens under the same mutex as
the decrement.

## Why this weakens physhm as the #2 candidate

The scoping doc ranked `physhm_pager.c` second *because* `putpage` runs
"asynchronously from the pager daemon, which widens the window." That premise is
false: `putpage` and `getpages` are panic stubs. The pager is a stub; the real
mapping is done synchronously inside `physhm_open` via `0xffffffff8247a960`.

What remains is a **synchronous, mutex-protected, refcounted** region table. That
is a *correct* design on the read path. The only way it becomes a UAF is a
refcount bug (increment missing on some path, or a stale tree node after free),
which the disassembly has not shown and which would need targeted fuzzing of the
open/unlink state machine to prove.

## What this changes in the ranking

- **jitshm** stays #1 for *reachability* until p9 answers `EPERM` vs success; its
  fd lifecycle is a leak, its only UAF surface is mapping/pager lifetime.
- **physhm** drops from #2 to a *reachability-favoured but bug-poor* candidate:
  it is callable by the browser (good) but the obvious UAF shape is gone (bad).
  If jitshm returns EPERM, physhm is worth a **state-machine fuzz** of
  open/unlink (double-unlink, name collision, hold_range off-by-one) before
  writing it off.
- **uipc_usrreq.c** becomes relatively more attractive as the "known-shape"
  fallback, because it is the one candidate whose bug class (free-while-knote)
  matches the proven 14.02 pivot exactly, and it is unchanged between kernels.

## Reproduce

- `kdiff_physhm2.py open|unlink` — full handler bodies, strings resolved.
- `kdiff_pager.py 02` — the whole pager cluster with string annotations.
- `kdiff_physhm3.py` — unlink free path + 14.04 stub parity.
- `kdiff_elfmap.py` — ELF phdr map + xref scan that located the cluster.
