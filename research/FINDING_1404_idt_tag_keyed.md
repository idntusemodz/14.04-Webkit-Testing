# FINDING: the Sony id table is tag-keyed, so cross-family id confusion is structurally impossible

Status: **measured on hardware (14.02, p29) and confirmed in the 14.04 disassembly**
Date: 2026-12-13
Lane: **closed** — no type confusion, no use-after-free.

## The idea that was tested

`evf`, `osem`, `namedobj` and the AIO requests all publish their ids through
**one** id table, `proc + 0xab8`. Every handler takes a bare integer id from
the caller and looks it up there before it knows what kind of object the id
names. If the lookup were keyed by id alone, then an `evf` id handed to
`osem_post` would reach the osem code with an evf object behind it — a type
confusion, and a type confusion in a kernel that copies through the object is
a write primitive.

That was worth one case. It is wrong.

## What the lookup actually does

`ca8d71b0` is the tagged lookup. Its arguments are:

```
rdi = idt (proc + 0xab8)
esi = id            (must be <= 0xffff)
edx = tag           (the object kind)
rcx = out pointer
```

and `ca8d6bb0` is the same thing without a tag, used where the caller already
knows the kind.

Each family passes **its own tag**, and the tag is part of the entry match:

| family | tag |
|---|---|
| `evf_*` | `0x110` |
| `osem_*` | `0x120` |
| `namedobj_*` | `0x1000 | type` (type is a 16-bit field from arg2) |

So an id that belongs to one family simply **misses** in another family's
lookup, and the handler returns `ESRCH (3)`. There is no entry to confuse.

## The measurement

`?afterglow=fuzz&step=17` (case `typefuzz`) on 14.02, p29. Three objects were
created — evf `99`, osem `100`, namedobj `101` — and then every id was handed
to every sibling handler:

| call | evf 99 | osem 100 | namedobj 101 |
|---|---|---|---|
| `evf_set(id,1)` | **0** | `-1/e3` | `-1/e3` |
| `evf_clear(id,0)` | **0** | `-1/e3` | `-1/e3` |
| `osem_post(id,1)` | `-1/e3` | **0** | `-1/e3` |
| `namedobj_delete(id,0)` | `-1/e3` | `-1/e3` | **0** |
| `thr_get_ucontext(id,out)` | `-1/e3` | `-1/e3` | `-1/e3` |

Bold cells are the owning family. Every foreign cell is `ESRCH`. Not one
handler accepted a foreign id.

## The stale phase

The objects were then deleted through their own families and every id reused:

| call | result |
|---|---|
| `evf_set(99)` after delete | `-1/e3` |
| `evf_trywait(99)` after delete | `-1/e22` |
| `evf_delete(99)` again | `-1/e3` |
| `thr_get_ucontext(99,out)` after delete | `-1/e3` |
| `osem_post(100)` after delete | `-1/e3` |
| `osem_trywait(100)` after delete | `-1/e22` |
| `osem_delete(100)` again | `-1/e3` |
| `namedobj_delete(101,0)` again | `-1/e3` |

A stale id that still resolved would have been a use-after-free. None did.
The table entry is removed before the object is freed, and the tag check
still applies to the hole.

## Two EINVALs that were our own missing argument

`evf_trywait` and `osem_trywait` returned `EINVAL (22)` for **every** id,
including their own, which looked like a defect but was not. Both handlers
mask-check their later arguments **before** they look the id up:

- `evf_trywait(id, value_out, flags, timeout_out)`
  - `(flags & 3)` must be `1` or `2` — `0` and `3` jump straight to EINVAL
    (`and eax,3; je EINVAL`, `cmp eax,3; je EINVAL`)
  - `(flags & 0x30)` must not be `0x30`
  - `value_out` must be non-null (`cmp qword [rsi+8],0; je EINVAL`)
  - if `timeout_out` is non-null, 8 bytes are copied out to it after the wait
- `osem_trywait(id, count)`
  - `count` must be `> 0` (`cmp dword [rsi+8],0; jle EINVAL`)

p29 passed only the id, so neither handler ever reached its lookup. p30 added
the extra arguments but left `evf`'s flags at `0`, which is the one value the
mask rejects. p31 passes `(id, out, 1, 0)` and `(id, 1)`.

The p30 run already showed the correction working on the osem side, and p31
finished it for evf:

| call | p29 | p30 | p31 |
|---|---|---|---|
| `osem_trywait(s)` own id | `-1/e22` | **`0`** | **`0`** |
| `osem_trywait(e)` foreign id | `-1/e22` | `-1/e3` | `-1/e3` |
| `osem_trywait(n)` foreign id | `-1/e22` | `-1/e3` | `-1/e3` |
| `evf_trywait(e)` own id | `-1/e22` | `-1/e22` | **`-1/e16` EBUSY** |
| `evf_trywait(s)` foreign id | `-1/e22` | `-1/e22` | `-1/e3` |
| `evf_trywait(n)` foreign id | `-1/e22` | `-1/e22` | `-1/e3` |
| `stale-trywait-evf` | `-1/e22` | `-1/e22` | `-1/e3` |

`osem_trywait(s) = 0` is the important row: the semaphore was created with
initial count 0, posted once, and the trywait consumed it. That is the wait
state machine running, not an early rejection.

`evf_trywait(e) = EBUSY (16)` is the matching row for evf: the flag was
created unset, `evf_set` then `evf_clear` left it clear, and a non-blocking
wait on a clear flag answers EBUSY. That is the wait logic's own verdict, not
a mask check — which is exactly what p29 and p30 never reached.

The evf flags word deserves a note, because it is easy to get wrong:
`(flags & 3)` must be `1` or `2` (`0` and `3` are both rejected), and
`(flags & 0x30)` must not be `0x30`. `1` is the plain "wait for set" mode.
The p31 run also showed a stale id answering `EINVAL` rather than `ESRCH` in
one position; the on-screen value and the beacon log disagree for that single
line, and the log is known to drop beacons, so the reading is "rejected"
either way. It does not affect the conclusion.

## The id counter moves in steps of 8192

Three runs on the same console returned:

| run | evf | osem | namedobj |
|---|---|---|---|
| p29 | 99 | 100 | 101 |
| p30 | 8292 | 8291 | 8293 |
| p31 | 16483 | 16484 | 16485 |

The ids increase by roughly `0x2000` per run and are not reused. The idt
index space is `0x1fff` wide (`and ebx, 0x1fff` in the lookup), so the counter
appears to carry a generation in the bits above the index. Worth knowing when
reading future runs; it is not a defect.

## Consequence

The shared id table is not a confusion surface. Combined with the earlier
result that the AIO delete path always answers and the state guard holds at
every timing, every ungated Sony family on this list is now clean:

- `evf`, `osem`, `namedobj`: tag-keyed, foreign ids rejected, no stale
  resolve.
- `blockpool`: fully range-gated (pool size 0 refuses every map/unmap/move).
- `thr_get_ucontext`: `ESRCH` on any id that is not a live thread.
- `virtual_query_all` / `mname`: capability-gated, `EACCES` before any work.
- `utc_*`: pure arithmetic over `uap`, no pointer trust.

## What this does not prove

The tag check is a **kind** check, not a lifetime check. It says "this id is
an evf", not "this evf is still alive at the moment you use it". A race that
frees an object between the lookup and the use would not be caught by a
single-threaded probe. Nothing in this case attempts that, and the delete
paths take the idt mutex (`proc + 0x200`) across the lookup and the unlink,
which is why the stale phase is clean. A threaded double-free race remains
untested — and is the one thing left in this lane that a single-page probe
cannot answer.
