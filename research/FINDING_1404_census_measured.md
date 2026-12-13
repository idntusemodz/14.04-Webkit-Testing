# FINDING 1404 — measured browser stub census: the surface is the WHOLE table

Date: 2026-12-13
Measurement: console 14.04 browser, root chain `case=stubs` (p33 build,
16-byte step, window 0..0x200000). Log line:

```
{"from":0,"limit":2097152,"hits":297,"count":296,"min":1,"max":677,
 "ranges":"1-7,10,12,15,20,23-25,27-37,39,41,44,47,49,50,53-56,59,65,73-75,78,
 80-83,86,89-90,92-93,95-102,104-106,113-114,116-118,120-122,124-128,131,
 133-138,140-141,147,165,182-183,188-192,194-196,202-204,206,209,232-240,251,
 253,272,289-290,310,315,324-325,327-334,340-341,343,345-346,362-363,379,
 392-393,397,400-408,416-417,422-423,429-435,441-444,454-456,464,466,475-483,
 486-488,499,522,532-536,538-560,563-567,572,585-588,591-596,598-608,610-613,
 615-620,622-630,632-643,646-649,652-677"}
```

## Result

**296 distinct syscall stubs are present in the browser's `libkernel_web`.**
The offline full `libkernel.sprx` reference has 298. The browser therefore
exposes **99.3% of the entire syscall table** — there is no meaningful subset.

Diff against the offline superset:

| set | numbers |
|-----|---------|
| missing (offline has, browser lacks) | **42, 43, 79, 421** |
| extra (browser has, offline lacks) | **81, 82** |

Both differences are build drift, not signal:
- `81` and `82` exist in 14.04 but not in the older reference module. They are
  ordinary numbers in the 14.04 `sysent` table and were already inside the
  audit's scope (698-entry sysent walk).
- `42`, `43`, `79`, `421`: **cannot be called absent from this scan.** The
  runtime stub layout is not the reference module's layout — proof: `251` is
  non-16-aligned in the reference module (vaddr `0x479`, single occurrence) yet
  the runtime 16-step scan found it. So the runtime table is packed
  differently, and any of these four could simply sit on a non-16-aligned
  offset at runtime. Only the p34 one-byte scan can settle it.

Either way the headline does not move: **at least 296 of 298 stubs are present,
i.e. the browser exposes essentially the entire table.**

## What this settles

The open worry was: *"`libkernel_web.sprx` is truncated on disk, so maybe the
browser reaches a syscall the static audit never saw."*

**That worry is dead.** The browser exposes essentially the whole table. The
audit scope — every `sysent` entry with a user-memory touch — was correct and
complete. There is no hidden extra surface.

Corollary: the browser can reach the ordinary FreeBSD handlers *and* the Sony
500+ handlers. The only thing standing between a web process and a handler is
the per-handler privilege check, which `PRIVMAP_1404.txt` already maps.

## Consequence for the hunt

Static bounds auditing of the top-level handlers is exhausted (see
`FINDING_1404_std_handlers_audit.md`). The surface is full, so the remaining
un-audited code is not "more syscalls" — it is the **sub-dispatchers the
top-level handlers call into**:

1. **Socket protocol `ctloutput` handlers** — the browser can create AF_INET
   and AF_INET6 sockets (`socket(2,2,0)` succeeds in the probe), so
   `setsockopt`/`getsockopt` reach `ip_ctloutput`, `ip6_ctloutput`,
   `tcp_ctloutput`, `udp_ctloutput`, `unix_ctloutput`. The generic `sosetopt`
   layer was audited; the protocol-specific option parsers were **not**.
2. **The five device nodes the sandbox actually opens** (`/dev/rng`,
   `/dev/urandom`, `/dev/random`, `/dev/zero`, `/dev/null`) and their `ioctl`
   handlers.

Both are real, reachable, and were never walked.
