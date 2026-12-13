# PROBE p17–p19 — panic-oracle fuzzer

The probe lane so far was a *census*: p14–p16 walked the `dce` ioctl surface
and reported what each handler answered. p17 turns that into a **search**.

## The idea

Static analysis has now closed every device lane by construction:

- `apm` `d_close` is a no-op stub (one pointer, data edit),
- the `dce` flip magic+container gate can never pass (container slots are
  never written),
- `dipsw`, the AIO2 subsystem, evf/osem/namedobj/dynlib, the ucontext pair,
  CVE-2020-7457 — all audited clean or patched.

What static analysis *cannot* see is a handler that accepts a legal-looking
call and then wedges on it: a lock taken twice, a list walked while it is
freed, a wakeup with no waiter. Those are exactly the shapes that lead to a
kernel primitive, and they are cheap to detect from the outside.

**The oracle is a freeze.** Every case prints one final line:

```
[kp] fuzz  done step=N case=NAME
```

That line is proof the call returned. If the console freezes, the line never
arrives — and the last `[kp] fuzz start ...` line names the case that did it.
A case that merely errors still answers, so *"no result"* is a real signal.

## Safety contract

- No case writes a kernel byte, patches code, or touches the exploit chain.
- Every descriptor, event flag, semaphore, named object, block pool and
  mapping a case creates is destroyed again at the end of that case.
- A case is safe to run twice.
- The destructive `&poke=1` path stays off by default; no case uses it.

## The 18 cases

| # | case | shape |
|---|------|-------|
| 1 | `aio-late` | submit → write → poll → delete ×2 |
| 2 | `aio-early` | delete before the request can complete |
| 3 | `aio-busy` | delete while the request is in flight |
| 4 | `aio-gap50` | late, with a 50 ms gap before the write |
| 5 | `aio-gap200` | late, 200 ms gap |
| 6 | `aio-early100` | early delete, 100 ms gap |
| 7 | `aio-cmd4097` | the alternate submit command |
| 8 | `evf-lifecycle` | create → set/clear/trywait/cancel/close → delete ×2 |
| 9 | `osem-lifecycle` | create → post/trywait/cancel/close → delete ×2 |
| 10 | `namedobj-lifecycle` | create → delete ×2 |
| 11 | `blockpool-lifecycle` | open → map → unmap ×2 → move |
| 12 | `ucontext` | get / suspend / resume this thread's ucontext |
| 13 | `vqall` | `virtual_query_all` / `virtual_query` / `mname` |
| 14 | `uevt` | `set_uevt` / `utc_to_localtime` / `localtime_to_utc` |
| 15 | `thrname` | `thr_get_name` / chicken switches / `cpumode_yield` |
| 16 | `mutate` | seeded random call into any ungated Sony syscall |
| 17 | `typefuzz` | cross-family id confusion + stale-id use-after-free |
| 18 | `stubs` | census: every libkernel_web stub in the image |

Case 18 is not a fuzz case at all — it calls nothing. Every Sony syscall is
reached through a 16-byte `libkernel_web` stub:

```
48 c7 c0 <nr32>     mov rax, <number>
49 89 ca            mov r10, rcx
0f 05               syscall
```

`fuzzResolve` only searches for the handful of numbers a case needs. `stubs`
instead sweeps the whole mapping and reports every stub it finds, compressed
into ranges. The point is that the reachable surface gets **measured rather
than assumed**: if 14.04's `libkernel_web` exposes a number 14.02's did not,
that number is new attack surface nobody has audited; if it exposes fewer, the
census names which lanes were never actually reachable. The case is a read of
the library image, so it cannot destabilise anything.

The sweep is sliced, because the browser has a memory ceiling — see
`OPERATING_1404_browser_memory.md`. `&from=` and `&limit=` are byte offsets,
and progress prints every `0x40000` bytes:

```
?afterglow=fuzz&case=stubs                          full 0x200000 sweep
?afterglow=fuzz&case=stubs&limit=0x80000            first 512 KB
?afterglow=fuzz&case=stubs&from=0x80000&limit=0x80000   second slice
```

### Result (p33, hardware)

```
hits=297  count=296  min=1  max=677  sonyCount=117
ranges=1-7,10,12,15,20,23-25,27-37,39,41-44,47,49-50,53-56,59,65,
       73-75,78-80,83,86,89-90,92-93,95-102,104-106,113-114,116-118,
       120-122,124-128,131,133-138,140-141,147,165,182-183,188-192,
       194-196,202-204,206,209,232-240,253,272,289-290,310,315,
       324-325,327-334,340-341,343,345-346,362-363,379,392-393,397,
       400-408,416-417,422-423,429-435,441-444,454-456,464,466,
       475-483,486-488,499,522,532-536,538-560,563-567,572,585-588,
       591-596,598-608,610-613,615-620,622-630,632-643,646-649,652-677
```

Interpretation in `FINDING_1404_reachable_surface.md`: 109 of the 117 Sony
stubs land on `UNGATED` handlers, 7 on `GATED`, and 34 ungated handlers have
no stub at all.

The lifecycle cases are the point. Sony's id-table objects (evf, osem,
namedobj, blockpool) are the only ungated surface with create/delete pairs,
and a double delete or use-after-close there is precisely the bug class the
port needs.

Case 17 sharpens that. evf, osem and the AIO requests all publish their ids
through **one** idt at `proc + 0xab8`, and every handler looks an id up in
that shared table before it knows what kind of object the id names. So an
evf id handed to `osem_post` reaches the osem code with an evf object behind
it. If a handler trusts the table entry without re-checking the object type,
that is a type confusion — and a type confusion in a kernel that copies
through the object is a write primitive. The case creates one of each, hands
every id to every sibling handler, tears the objects down through their own
families, then reuses every id (a stale id that still resolves is a
use-after-free). Each call prints its own line before it runs, so a freeze is
named by the last line. No blocking variant is used — `trywait`, never
`wait` — so a wrong id cannot simply sleep forever.

## URL surface

```
?afterglow=fuzz&case=list                 print the table and stop
?afterglow=fuzz&step=8                    run case 8 by index
?afterglow=fuzz&case=evf-lifecycle        run by name
?afterglow=fuzz&step=1&gap=50&early=1&busy=1&cmd=4097    AIO knobs
?afterglow=fuzz&case=mutate&nr=538&narg=3&seed=7         raw mutator
```

The AIO knobs override each case's built-in defaults, so any AIO case can be
re-timed without a rebuild. The start line echoes the effective values.

## Reading the output

```
[kp] fuzz  stubs missing=[135,669,662,664,5,6,4,432,54,538-558,560,...]
[kp] fuzz  start step=8 case=evf-lifecycle gap=auto early=auto busy=auto ...
[kp] fuzz  result {"create":0,"id":...,"set":0,"clear":0,...}
[kp] fuzz  done step=8 case=evf-lifecycle
```

- `stubs missing=[...]` — numbers this libkernel build does not expose. A
  case that needs a missing number throws instead of running; that is a
  tooling result, not a kernel result.
- `result {...}` — the rv of every call in the case, in order.
- `done` — the case returned. Anything missing `done` is a freeze.

## Deployment

- Live chain: `?v=1404p19`, service-worker cache `akatsuki-v37`.
- Tester package `probe/` keeps its service-worker-free `launch.html`, so a
  stale cache can never serve an old fuzzer.
- Both `probe` and `fuzz` are exempt from the restored-tab guard: neither
  patches anything, so a restored tab re-running one costs nothing.

## Offline verification

The module was loaded under Node with a stub host context (no console, no
kernel) to prove the dispatch table, URL parsing, knob override, result
serialisation and long-line wrapping all behave before shipping. All 16
cases execute their control flow; syscalls fail as expected without a
kernel, and every case still reaches `done`.
