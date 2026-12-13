# 14.04 non-device kernel bug — scoping

Status: scoping only. Nothing here is a working exploit; it is the candidate
set, the evidence for each, and what the port would actually have to build.

Sources: `mkv_gen/_scratch/kernel_1404.bin` (44,040,192 B, ELF64 x86-64,
stripped, 2 PT_LOAD: `0xffffffffca688000` r-x filesz `0xcfe988`,
`0xffffffffcbba8000` rw filesz `0x606690`). Extraction scripts:
`recon_1404.py`, `manifest2_1404.py`. Full inventory:
`KERNEL_1404_MANIFEST.txt`.

---

## 1. What the image confirms

The image is stripped of section headers but keeps its build paths and sysctl
tree as strings. That yields a **compile manifest**: 419 `.c` files under
`W:\Build\J02702003\sys\freebsd\sys\`.

Clone handlers still registered:

```
audit_pipe_clone   ctty_clone   dsp_clone   fuse_device_clone   mixer_clone
```

`apm_clone` is **absent** — the original finding reproduces from the image
alone, independent of the runtime probe. But note the distinction the probe
established: these five are *in the image*, and the p4 run showed **none of
them is reachable from the browser sandbox** (all ENOENT, `/dev` holds only
`dipsw random urandom dmem0 dce rng`). In-image ≠ reachable. The clone route
is closed for a second, independent reason.

## 1a. KERNEL-WIDE DIFF — the decisive result

The 14.02 and 14.04 kernels were compared page by page (3326 pages of text,
`kdiff_pagemap3.py`) and then **every** differing page was classified
(`kdiff_classify.py`) and, where it was code, diffed instruction by
instruction (`kdiff_siteA2.py`, `kdiff_others.py`).

**Only one real code change exists between the two kernels:**

> Sony deleted the `apm_clone` handler. That is the *entire* code delta.

Evidence:

- 3243 / 3326 pages (97.5%) are **relocated-but-identical** code. The only
  bytes that differ are `call`/`jmp rel32` displacements that moved because the
  code shifted (`0x3d146` bytes of pure displacement churn).
- Of the 83 differing pages (2.5%), the great majority are **string tables and
  build-path data** (string density 40–78%: e.g. `0x8298d000` 76%,
  `0x8299d000` 78%). These are the `.c` filename / sysctl / message strings that
  moved.
- The few code pages with elevated mismatch are all explained by the single
  `apm_clone` deletion at file `0x144000`–`0x146000`: the deleted block literally
  contains the strings `dev_clone`, `apm_clone`, `apmctl`, `apmctl%d`, `apm%d`
  (`kdiff_siteA2.py`). The 144-byte / 160-byte / 64-byte cumulative delta jumps
  all trace back to this one edit plus string-table growth.
- **None of the candidate replacement handlers is touched:**
  `jitshm_create` (`0xffffffff82306ed0`), `jitshm_alias` (`0xffffffff82307310`),
  `physhm_open` (`0xffffffff823ff260`), `physhm_unlink` (`0xffffffff8248f490`)
  all sit in **unchanged** pages.

**Consequence — this reframes the whole port.** Because the kernels are
byte-identical except for the `apm_clone` removal, *any kernel bug that exists
in 14.04 also exists, unchanged, in 14.02*. So the port is not "does the bug
survive the update" — it is "find a bug Sony did **not** fix." The `apm_clone`
UAF was the 14.02 vector precisely because it was the one thing Sony chose to
remove; everything else they left alone. That is good news for a re-target
(items 2–4 reuse directly) and the reason jitshm/physhm/uipc code transfers
with a **fixed address delta**, not a rewrite.

## 2. What a replacement bug must provide

The working 14.02 chain needs exactly four things, and only the first is
missing. The other three are already built and proven and are **reused as-is**:

| # | Requirement | 14.02 (apm) | 14.04 status |
|---|---|---|---|
| 1 | a kernel object that can be **freed while a reference survives** | `apm_clone` cdev instance, freed by `close(doomed)` | **MISSING** |
| 2 | the freed slot is **~104–128 B** so the rthdr spray lands in it | 128 B zone | reuse (`TUNE.object=104`) |
| 3 | **reclaim with attacker data** | `setsockopt(IPV6_RTHDR)` — `ip6_output.c` present in image | reuse |
| 4 | **stale reference triggers ring0 ROP** | `kevent` knote → fake vtable → pivot | reuse (`probe vector`, gadget table 15/15) |

So the job is narrowly: **find object type X such that `close()`/exit frees it
while a kqueue knote (or another live reference) still points at it.**

That reframing matters. This is not "write a new exploit". It is "find a new
`doomed`". Items 2–4 are a solved, tested problem in this codebase.

## 3. Why the obvious answers are wrong

- **Clone cdevs** — in image, not reachable. Closed.
- **`/dev/dmem0`, `/dev/dce`** — `EPERM`/`EACCES` on mmap and `ENODEV` on the
  read path. Devfs nodes with no handler behind them, not gated windows.
  p7 confirms or closes definitively.
- **Any `/dev/*` route** — the sandbox exposes six nodes and none of them
  serves a memory or clone operation. Treat the whole device surface as dead
  unless p7 says otherwise.

## 4. Candidate set, ranked

Ranking is by (a) reachable unprivileged, (b) Sony-authored rather than
FreeBSD mainline — less audited, (c) has a list/dictionary of allocatable
regions, which is where free-while-linked bugs live, (d) lands near 128 B.

### 4.1 `kern/kern_jitshm.c` — TOP CANDIDATE

Evidence in image:

```
0x793819  jitshmrgn
0x793823  W:\Build\J02702003\sys\freebsd\sys\kern\kern_jitshm.c
0x793859  jitshmfd
0x793862  jitshm_rglist
```

Why it fits:

- **Reachable by construction.** JS engines need executable shared memory; the
  WebKit stage already runs and is byte-identical, so a JIT path into this
  driver exists from inside the sandbox that is already executing our code.
- **`jitshm_rglist`** — a *list of regions*. Free a region, leave it linked,
  next traversal walks freed memory. Exactly the shape item 1 needs.
- **Sony-authored.** Not upstream FreeBSD 9, so no 20 years of public review.
- The read primitive we already have can walk the list head before committing.

Open question: the syscall number and whether it can be invoked from the
sandbox at all.

**RESOLVED — `jitshm_create = 533`, `jitshm_alias = 534`.** Confirmed three
independent ways:

1. The image's own syscall-name pointer array (base file `0x1a63250`, in the
   container's trailing region past the last `PT_LOAD`). Slots 532–536 read
   `regmgr_call`, `jitshm_create`, `jitshm_alias`, `dl_get_list`,
   `dl_get_info` — five exact in a row.
2. The `#531` numeric marker in the string table sits directly before that run,
   pinning the offset.
3. Public PS4 syscall tables agree on `regmgr_call=532`, `jitshm_create=533`,
   `jitshm_alias=534`.

The earlier extractor "drift" (`mmap=473`, `kqueue=340`) was a bug in the
string-walk heuristic, **not** in the real table: the working exploit's `S`
table already proves `mmap=477`, `kqueue=362`, `kevent=363` on hardware. The
pointer array is the authoritative source and it agrees.

Reachability from the sandbox is now the only open jitshm question, and p8
answers it with a zero-risk libkernel stub scan (`probe sys present/absent`)
plus an opt-in `&jitshm=1` live call. Note: a stub being present means the
number is wired into libkernel; whether the *kernel* permission check allows
an unprivileged call is a separate fact the opt-in probe reports as errno.

#### 4.1a Static answer from `kernel_1404.bin` (disassembly)

We stopped guessing and read the handlers out of the decrypted image. Full write-up
in `FINDING_1404_jitshm.md`; the load-bearing facts:

- **`sysent` found.** Base VA `0xffffffffcb78ab78`, stride **48 bytes**, 680
  records. Validated against FreeBSD syscall order (0=nosys, 1=exit, 3=read,
  4=write, 5=open, 6=close, 7=wait4) plus 234 `nosys` fillers.
  `sysent[533]=0xffffffffca78eed0` (jitshm_create),
  `sysent[534]=0xffffffffca78f310` (jitshm_alias),
  `sysent[537]=nosys` → confirms p8's "`evf_create` absent".
- **The RO segment is encrypted in the file** (entropy exactly 8.000), so
  `narg`/`flags` can't be read statically. Only the `sy_call` pointers are
  recoverable, via the RELA table (`R_X86_64_RELATIVE`). Do not attempt
  arity-based `sysent` scoring — it cannot work on this image.
- **Real prototype** — `int jitshm_create(void *addr, uint64_t size, int flags)`:
  arg0 (`addr`) is **never read**; `size` is at uap+8 and must be a multiple of
  `0x4000`; `flags` is at uap+0x10 and must be a subset of `0x37`.
- **p8 called it wrong.** p8 sent `create(size, 0)` — the size landed in the
  ignored slot and the real size was 0, so p8's jitshm result meant nothing.
  p9 sends `create(0, 0x4000, 0)`.
- **No free-while-linked path found (yet).** The `jitshm_rglist` holds a
  permanent reference on every node; closing every fd leaves the node and its VA
  range linked for the life of the process. Refcounts in create/alias/close are
  balanced. That is a **leak, not a UAF.** Two anomalies remain worth chasing:
  an over-65-MiB path that returns **without unlocking the mutex** (deadlock,
  not corruption), and the fact that a mapped region's lifetime is governed by
  the **mapping**, not the fd (`jitshm_hold_if_size` + `pager_hold_range` +
  `node_release`). If jitshm is the vector, it is the pager/mapping lifetime,
  not the fd table.

### 4.2 `vm/physhm_pager.c` — SECOND (downgraded; see `FINDING_1404_physhm.md`)

**Update 2026-12-12:** fully disassembled. Two facts change the ranking:

1. **Reachability is uncertain, and the static evidence leans *against* the
   browser.** `physhm_open` (syscall 628) and `physhm_unlink` (629) gate on
   credential flags. The `825b3650` check returns `1` exactly for the process
   type the caller then refuses with `"[KERNEL] nonsecure WebCore process can't
   map DMEM."` — so the webcore/browser type looks like the *refused* case, and
   DMEM appears meant for native (game/app) processes. Only a runtime probe can
   settle it; add a `physhm=1` opt-in alongside `jitshm=1`.
2. **But the async-pager UAF theory is dead.** `physhm_pager_getpages` and
   `physhm_pager_putpage` are **panic stubs** (`ud2` after
   `"physhm_pager_getpages called"`). There is no pager daemon and no wide
   window. The real map is synchronous in `physhm_open`.

What's left is a **name-keyed red-black tree + refcount** (`+0x14` acquire,
`+0x28` release, destructor `0xffffffff822c28d0` on zero), with tree unlink and
refcount decrement under the same mutex. Correct on the read path; only a
refcount bug (missing increment / stale node) would make it a UAF, which the
disassembly does not show. Treat as *reachable but bug-poor*: worth a targeted
open/unlink state-machine fuzz (double-unlink, name collision, `hold_range`
off-by-one) only if jitshm returns EPERM.

Original string evidence (still valid, just no longer the leading story):

```
0x7c5856  W:\Build\J02702003\sys\freebsd\sys\vm\physhm_pager.c
0x7c588b  physhm_open        0x7c5897  physhm_tmpmap
0x7c58e1  physhm_list        0x7c596a  physhmfd
0x7c5973  physhm_dict        0x7c597f  physhm_dict_entry
0x7c5931  physhm_pager_getpages called
0x7c594e  physhm_pager_putpage called
```


### 4.3 `kern/uipc_usrreq.c` — audited: CLEAN (see `FINDING_1404_uipc.md`)

**Update 2026-12-12:** fully disassembled. The SCM_RIGHTS lifecycle is stock and
correct:

- `unp_externalize` pre-checks `fdavail`, and `fdalloc` failure is a **KASSERT
  panic** (`"unp_externalize fdalloc failed"` + `ud2`) — there is **no
  partial-success path** that could install some fds and double-free the rest.
- `unp_discard` does exactly one `fdrop` per held reference (non-sockets direct,
  sockets deferred via taskqueue).
- `unp_internalize` takes one `fhold` per fd; the reference is transferred to
  the fd on receive or dropped on dispose — balanced.
- `unp_gc` (cycle collector) is refcount-protected: it takes a reference before
  dropping the list lock and releases after `unp_detach`; free only at zero.

**Decisive point:** uipc provides **no** "two `struct file`s, one `f_data`,
close B frees it" primitive. `dup`/`fork`/`SCM_RIGHTS` share the *same*
`struct file` (refcounted); `socketpair`/`accept` give each fd its own unpcb;
knotes hook a *socket*, not an unpcb. So the afterglow knote trigger cannot be
re-targeted to a uipc bug without writing a brand-new trigger. This is no longer
a viable "same-shape" fallback.


### 4.4 `kern/vfs_aio.c` / `vfs_aio2.c`

`aio_read`/`aio_write` with an `aiocb` freed while in flight. Distinct
`vfs_aio2.c` suggests Sony added a second AIO path — worth a look precisely
because a second implementation means a second, less-reviewed lifecycle.

### 4.5 Also compiled, lower priority

`kern_event.c` (the pivot itself — present, so item 4 keeps working on 14.04),
`uipc_shm.c`, `uipc_sem.c`, `orbis_sem.c`, `orbis_evf.c` (event flags),
`orbis_eventlog.c`, `kern_jitshm.c`'s sibling `orbis_gnt.c`/`orbis_notification.c`.

## 5. Recommended next step

Do not start writing the port. Two cheap, decisive questions first:

1. **Is `jitshm` reachable from the sandbox?** **DONE in p8/p9:** the syscall
   numbers are confirmed (`jitshm_create=533`), the handlers are disassembled,
   and the probe does a zero-risk libkernel stub scan that always runs plus an
   opt-in `&jitshm=1` call that reports create/alias/mmap errnos. p9 fixes the
   argument order the p8 call got wrong. **The p9 hardware run settles the last
   open question:** if `create` comes back `e1` (EPERM) the privilege gate closes
   this route regardless, and the port falls through to `physhm_pager.c`.
2. **What is `struct jitshmrgn` and how big is it?** **Partially answered
   statically:** node = `malloc(0x58)`, f_data = `malloc(0x18)`; see
   `FINDING_1404_jitshm.md`. The rglist is a VA-gap allocator over the JIT
   window `0x900000000..0xa00000000`. Still open: whether the **pager/mapping
   lifetime** yields a free-while-referenced window — that is the only remaining
   UAF-shaped surface in jitshm.

Both are answerable with the machinery already in the tree. That is the whole
point of scoping this way.

## 6. Honest confidence

- `apm_clone` gone: **certain** (image + runtime agree).
- **The `apm_clone` deletion is the ONLY code change in the whole kernel:**
  **certain** (page-by-page diff of all 3326 text pages; every other differing
  page is string/data or rel32 displacement churn; candidate handlers all in
  unchanged pages).
- Syscall numbering (`jitshm_create=533`): **certain** (pointer array + marker
  + public table all agree, and the exploit's own `S` table corroborates).
- `sysent` layout (base `0xffffffffcb78ab78`, stride 48): **certain** (validated
  against FreeBSD syscall order; `sys_call` pointers recovered from RELA).
- jitshm prototype `(addr, size, flags)`: **certain** (read from the handler).
- jitshm being the right bug: **weakened by the disassembly.** No free-while-
  linked path was found in the fd lifecycle — the rglist keeps a permanent
  reference, so closing every fd leaks the node rather than freeing it. The
  remaining hope is the **mapping/pager lifetime**, which is not yet shown to be
  buggy. If p9 shows `EPERM`, jitshm is closed on reachability alone.
- Device surface unusable: **high** (p7 `raw=`/`mmap` result + p8 all-ENOENT).
- Reuse of items 2–4: **high**, because nothing in them is firmware-specific
  except offsets, and the gadget table already verifies 15/15 on 14.04.

The one thing I would not claim is that this is a drop-in port. It is a
re-target of a proven shape onto a different object, and the object choice
above is where the remaining work is. After p9, if jitshm is closed the honest
ranking is `physhm_pager.c` (reachable-but-likely-refused, panic stubs) then
`uipc_usrreq.c`.

**Update 2026-12-12 — all three top candidates now audited:**

- jitshm: fd lifecycle is a **leak**, not a UAF; only mapping/pager lifetime
  remains, unproven.
- physhm: pager is **panic stubs**; the region table is refcounted; the
  credential gate looks like it **refuses** the browser process type.
- uipc: **clean** (`FINDING_1404_uipc.md`); and it does not even offer the
  "two files, one `f_data`" primitive the knote trigger needs.

**Strategic consequence:** the afterglow chain's trigger requires a
clone-capable cdev that hands two opens the *same* softc with no shared
refcount. Every such cdev is unreachable in the 14.04 sandbox (probe: all
`units=0`, `ENODEV`). No non-device object reproduces that shape. **So the
"reuse the chain on a same-shape object" strategy is exhausted.** A working
14.04 port now requires either a brand-new UAF plus a brand-new trigger, or a
reachable clone-capable object by a path the probe did not try. The honest
probability of a working jailbreak is therefore **lower than the earlier ~30%**;
the value delivered is the certainty that the two obvious routes are closed.

---

## 7. Update 2026-12-12 — device surface fully closed

/dev/dipsw (the second and last device that opens in the sandbox) has now
been fully audited: FINDING_1404_dipsw.md. Result: **clean, not merely
gated.** Its unprivileged ioctl surface is four boolean getters; its privileged
surface is fixed-size / bounded-index with no user-controlled length or trusted
pointer. No memory-safety bug exists at any privilege level.

With /dev/dce already reduced to info-leak/control only
(FINDING_1404_dce_flip.md), the entire sandbox device surface is accounted
for and **provides no escalation primitive**. The clone-capable cdev shape the
afterglow trigger needs does not exist on any reachable node.

The remaining question is therefore purely a non-device kernel bug — and per
section 1a, any such bug also exists unchanged in 14.02, so it must be one Sony
did not fix (unlike pm_clone). Section 4's candidate set (jitshm, physhm,
uipc, aio) is the current frontier; jitshm/physhm/uipc are audited, leaving
fs_aio2.c (Sony's second AIO) as the least-explored non-device surface.

---

## 8. Update 2026-12-12 — `vfs_aio2.c` audited: CLEAN (frontier exhausted)

Sony's AIO2 syscall family was disassembled end to end and audited for a
free-while-referenced / UAF primitive: `aio_submit_cmd`, `aio_multi_delete`,
`aio_multi_wait`, `aio_multi_poll`, `aio_multi_cancel`, plus the `orbis_idt.c`
lookup/delete helpers. Full write-up: `FINDING_1404_aio2_clean.md`.

Result: **clean.** Every free path is guarded by generation-tagged ids,
post-upgrade identity revalidation, per-request refcounts, a dead-marker +
generation bump applied *before* the free, and a refusal to delete while a
waiter is linked (`[req+0x50] != 0 -> EBUSY`). The earlier "double-acquire"
worry is resolved: delete's bucket wlock and `id_delete`'s `proc+0x200` mutex are
different locks, so there is no self-deadlock. The public **Lapse** double-free
is already patched in 14.04 (`FINDING_1404_aio_lapse_patched.md`).

**Strategic consequence:** every candidate in section 4 is now closed —
jitshm (leak, not UAF), physhm (panic stubs + cred gate), uipc (clean),
aio2 (clean) — and the entire sandbox device surface is closed. There is **no
reachable non-device kernel bug** in the 14.04 image that reproduces a
free-while-referenced shape. A 14.04 port therefore needs a genuinely *new*
kernel bug (plus a new trigger), not a re-target of any known 14.02 primitive.
This is the honest end state of the static search.

---

## 9. Update 2026-12-12 — ungated Sony handler lifetime audit (pass 1)

Deep static audit of the highest-signal ungated Sony handlers for
free-while-referenced / type-confusion. Full write-up:
`FINDING_1404_ungated_lifetime_audit.md`.

Result so far: **clean.** `evf_*` (event flags), `osem_*` (semaphores),
`namedobj_*`, `thr_*_ucontext`, `dynlib_*` and the small user-shaped
handlers (`free_stack`, `ipmimgr_call`, `set_phys_fmem_limit`,
`virtual_query_all`, `get_self_auth_info`, `mname`) all follow the same
hardened pattern seen in AIO2: delete-under-write-lock, generation-tagged ids,
refcount-before-free, fixed/bounded copy sizes. `blockpool_*` is reachable and
refcount-correct at the wrapper level; its VM-internal helpers still need a
dedicated pass.

**Consequence:** Sony's own syscall range (500-679) is the *hardened* part of
the image. The remaining probability is in **stock FreeBSD-9-era core code**
reached through ordinary libkernel_web stubs (open/ioctl/mmap/socket/kqueue/
setsockopt/...). The next concrete lane is a known-CVE replay against that
core, not more Sony handler disassembly.

---

## 10. Update 2026-12-12 - known-CVE replay: CVE-2020-7457 is PATCHED

First item on the FreeBSD-CVE replay checklist was CVE-2020-7457 (SA-20:20,
ip6 pktoptions UAF via setsockopt(IPV6_2292PKTOPTIONS)). It looked like the
best candidate because the 14.04 image is FreeBSD-9.0-era and the path exists.

Result: **patched.** The image already carries both halves of SA-20:20:

- ip6_ctloutput's IPV6_2292PKTOPTIONS SET path (ca68f264 -> ca68f92f) takes
  rw_wlock(&in6p->inp_lock) at ca68f2b8 and rw_wunlock at ca68f975, so
  ip6_pcbopts runs under the inpcb lock. The helpers are ca6b5310 (_rw_wlock)
  and ca6b5670 (_rw_wunlock); the lock object is in6p+0x168, the same offset
  locked by the SO_REUSEADDR/SO_REUSEPORT cases.
- the options malloc uses flag 1 (M_NOWAIT), not M_WAITOK.

All three call sites of the ip6_pcbopts helper are under the write lock. Full
write-up: FINDING_1404_cve_2020_7457_patched.md. (This corrects an earlier
note that misread the block as unlocked by looking only at the call site.)

**Consequence:** cross CVE-2020-7457 off. The replay lane is now expected to
return "patched" for documented FreeBSD SAs because Sony back-ported them. The
remaining candidates are unfixed 9.x bugs that never got an SA, or Sony
regressions.

---

## 11. Update 2026-12-12 - apm patch is a data-only cdevsw edit (d_close -> nop)

Correction to FINDING_1404_apm_clone_removed.md. The 14.04 patch against
afterglow is not "remove apm_clone, nothing else". It is two data changes in
the read-only segment:

1. apm_clone dropped from the dev_clone handler list, and
2. the apm cdevsw d_close pointer repointed to caa131c0 (xor eax,eax; ret).

apm's d_open (ca7cca70), d_ioctl (ca7ccb90) and d_kqfilter (ca7cd150) are all
still real in 14.04. A whole-device-table diff (103 shared cdevsw entries,
handler-class comparison) shows apm/close as the only semantic change; the
other four apparent diffs are stub-detection threshold artifacts.

Consequence: apm is dead for two independent reasons - no clone node to open,
and no teardown free even if one existed - and the cdevsw is read-only data, so
userland cannot undo either. The apm lane is definitively closed.

Strategic read: Sony fixed the bug by neutering the entry point (data edit), not
by correcting the driver logic. Since the text is otherwise the same build,
every non-apm 14.02 kernel bug is still present in 14.04. The port still needs a
bug that does not go through apm.

Full write-up: FINDING_1404_apm_close_stubbed.md.
