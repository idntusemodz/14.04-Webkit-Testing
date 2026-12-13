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

## The 16 cases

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

The lifecycle cases are the point. Sony's id-table objects (evf, osem,
namedobj, blockpool) are the only ungated surface with create/delete pairs,
and a double delete or use-after-close there is precisely the bug class the
port needs.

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
