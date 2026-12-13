# FINDING 14.04 — CVE-2020-7457 (ip6 pktoptions UAF) is PATCHED

**Status:** CLOSED (negative). The kernel already contains the SA-20:20 fix.
**Date:** 2026-12-12
**Image:** `kernel_1404.bin` (text VA `0xffffffffca688000`)

## What the bug is

CVE-2020-7457 (FreeBSD SA-20:20, `ipv6`) is a use-after-free / double-free in
the handling of the `IPV6_2292PKTOPTIONS` socket option. In the vulnerable
code `ip6_ctloutput()`'s `SOPT_SET` case copied the user blob into an mbuf and
called `ip6_pcbopts()` **without holding the inpcb lock**, so a second thread
could free or replace `in6p_outputopts` while the first was still parsing or
installing it. The fix (SA-20:20) does two things:

1. takes `INP_WLOCK(in6p)` around the `ip6_pcbopts()` call, and
2. changes the options allocation from `M_WAITOK` to `M_NOWAIT`.

FreeBSD 9.0/9.1/9.2/9.3-era amd64 is the affected lineage, which is exactly the
code base the PS4 14.04 kernel carries (`Copyright (c) 1992-2012 The FreeBSD
Project`). This was therefore a strong candidate for an unprivileged local
kernel UAF reachable from the web sandbox via `setsockopt(IPPROTO_IPV6,
IPV6_2292PKTOPTIONS, …)`.

## Why it does not apply to 14.04

Both halves of the fix are present in the shipping image.

### 1. `INP_WLOCK` / `INP_WUNLOCK` around the options work

`ip6_ctloutput` is at `0xffffffffca68eac0`. Its `SOPT_SET` dispatch is keyed on
level `0x29` (`IPPROTO_IPV6`) and jumps through the table at
`0xffffffffcadf9160` indexed by `optname - 4`. `IPV6_2292PKTOPTIONS` = 25 is
the **only** optname that reaches `0xffffffffca68f264`, and only through this
one path.

That path is:

```
ca68f271  call soopt_getm          ; build mbuf
ca68f28b  call soopt_mcopyin       ; copy user blob into mbuf
ca68f2b8  call 0xffffffffca6b5310  ; rw_wlock(&in6p->inp_lock)   <-- LOCK
   ...    clear old opts, malloc new 0xc0 ip6_pktopts, parse blob ...
ca68f92f  call 0xffffffffca690180  ; ip6_pcbopts-equivalent       <-- under lock
ca68f975  call 0xffffffffca6b5670  ; rw_wunlock(&in6p->inp_lock) <-- UNLOCK
ca68f981  call m_freem
```

Helper identities, proven from their bodies:

* `0xffffffffca6b5310` = `_rw_wlock`: `lock cmpxchg [rdi+0x18], curthread`
  (expects the `1` unlocked sentinel, stores the current thread), then bumps
  `td_locks`. It is a **write** acquire, not a read lock.
* `0xffffffffca6b5670` = `_rw_wunlock`: decrements `td_locks` and
  `lock cmpxchg [lock+0x18], 1` to release the writer.
* The lock object is `&in6p+0x168`. The same offset is locked in the
  `SO_REUSEADDR`/`SO_REUSEPORT` cases at `ca68eb5a`/`ca68ec40`, which in stock
  FreeBSD are `INP_WLOCK(in6p)` — confirming `+0x168` is `inp_lock`.

So the lock is held across `ip6_pcbopts` and released immediately after. This is
precisely the SA-20:20 shape.

### 2. `M_NOWAIT` allocation

At `ca68f81e`–`ca68f828` the new `struct ip6_pktopts` is allocated with
`mov edi, 0xc0; mov edx, 1; call 0xffffffffca691520` (`malloc`). `edx = 1` is
`M_NOWAIT` (FreeBSD `M_WAITOK` is `2`). The fix's `M_WAITOK`→`M_NOWAIT` change
is therefore also applied.

### Other callers of the helper are locked too

`0xffffffffca690180` has exactly three call sites:

| caller | function entry | lock taken before helper |
|--------|----------------|--------------------------|
| `0xffffffffca68f92f` | `ca68eac0` ip6_ctloutput 2292PKTOPTIONS | `ca68f2b8` rw_wlock |
| `0xffffffffca694dc3` | `ca694be0` | `ca694c45`, `ca694ccb` rw_wlock |
| `0xffffffffca7f9526` | `ca7f93a0` | `ca7f94e7` rw_wlock |

None is an unlocked entry point.

## Correction to the earlier note

An earlier pass concluded "the fix is absent: there is no `INP_WLOCK` around
`call ca690180` at `ca68f92f`." That was wrong: it looked only at the
instruction immediately around the call and did not recognise the
`rw_wlock`/`rw_wunlock` helpers (`ca6b5310`/`ca6b5670`) that bracket the whole
block. The lock is present.

## Consequence for the port

CVE-2020-7457 is **not** the 14.04 kernel primitive. Cross it off the
known-CVE replay list and move to the next candidate. This also reinforces the
strategic read: Sony back-ported the publicly documented FreeBSD security fixes
for the shared 9.x core, so the replay lane is expected to keep returning
"patched". The realistic remaining source of a 14.04 bug is either a Sony
regression or an unfixed 9.x bug that never got an SA.
