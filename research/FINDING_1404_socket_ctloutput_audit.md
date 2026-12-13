# FINDING 1404 — socket protocol `ctloutput` audit (complete)

Date: 2026-12-13
Kernel: `mkv_gen\_scratch\kernel_1404.bin` (stock 14.04, base `0xffffffffca688000`)
Scope: every `pr_ctloutput` handler reachable through `setsockopt` / `getsockopt`
from `libkernel_web` stubs. This is the last un-audited memory-safety lane of the
browser-reachable socket surface.

## Verdict

**CLEAN.** No user-controlled length reaches an unchecked copy destination, no
NULL/lifetime dereference is reachable, and every variable-length copy is bounded
by an allocation of the same size or by a fixed kernel structure. The socket
`ctloutput` lane is **closed**.

## How the surface is reached

`sys_setsockopt` / `sys_getsockopt` build a `struct sockopt` on the kernel stack
and call `sosetopt` / `sogetopt` (file `0x102bc0`). Both do:

```
so = ...;                       // fd -> socket
proto = so->so_proto;           // so+0x28
rc = proto->pr_ctloutput(so, &sopt);   // protosw+0x30, stride 0x68
```

`sosetopt`/`sogetopt` and the copy helpers were already proved safe
(`sooptcopyin`/`sooptcopyout` clamp to the destination size). This audit walks the
seven real `pr_ctloutput` implementations.

## Protosw map (from `_domains.py`)

| domain | type | pr_ctloutput |
|--------|------|--------------|
| `internet` @`0x1a7a240` | DGRAM | `0x3cf7e0` udp |
| `internet` | STREAM | `0xca900` tcp |
| `internet` | RAW | `0x489260` rip |
| `internet` | other (IPPROTO_*) | `0x3a8770` ip |
| `internet6` @... | DGRAM | `0x6ac0` ip6 |
| `internet6` | STREAM | `0xca900` tcp |
| `internet6` | RAW | `0x171ae0` rip6 |
| `local` @`0x1a55410` | STREAM | `0x2bf4c0` uipc |

Handlers dispatched indirectly:

- udp level≠17 → `ip6_ctloutput` (`0x6ac0`) if `so_proto->?==0x1c`, else
  `ip_ctloutput` (`0x3a8770`).
- rip6 level `0x3a` → `0x189800` (icmp6 ctloutput); everything else → `ip6_ctloutput`.
- rip6 level `0x29` name `0x1a` → `0x7b30` (IPV6 2292 pktoptions shim).

## Copy-helper semantics (verified by disassembly)

| addr | semantics |
|------|-----------|
| `0x102b40` | `sooptcopyin(sopt, dst, size, minlen)` — clamps `sopt_valsize` to `size` |
| `0x103d00` | `sooptcopyout(sopt, src, size)` — copies `min(valsize,size)` |
| `0x2bdac0` | `memcpy(dst, src, n)`  (raw rep movs, dst=rdi) |
| `0xac0` | **`bcopy(src, dst, n)`** — args are `(from, to, n)` (xchg rdi,rsi before movs) |
| `0x2bda00` | `bzero` |
| `0x9520` | mbuf/data getter, hard cap `0x4000`, returns NULL over cap |
| `0x96e0` | `m_freem` |

The `0xac0`/`0x2bdac0` distinction matters: ip6 uses `bcopy(from,to,n)`, udp uses
`memcpy(to,from,n)`. Both were re-read from bytes to avoid a direction mix-up.

## Per-handler results

### `ip_ctloutput` `0x3a8770` — CLEAN (already recorded)
SET table @`0x7ec090` (85 entries), GET @`0x7ebe60` (74). Only user-length path is
`IP_OPTIONS` SET: rejects `valsize > 0xd8`, then `malloc` of the same size. All
`sooptcopyout` sites are fixed 4-byte. Generic passthrough (`0x3a886b`/`0x3a88a1`)
and 4-byte int get (`0x3a8bd2`) use fixed sizes.

### `tcp_ctloutput` `0xca900` — CLEAN (already recorded)
SET table @`0x78e3e0` (64), GET @`0x78e2d0` (64), GET-extras @`0x78e3d0`
(names 128..131). Every SET is `sooptcopyin(4,4)` into `[rbp-0x120]`; name 64 SET
is `bzero(0x10)`+`sooptcopyin(0x10)` into a 16-byte stack slot. GET name 32 is
`bzero(0xec)`+`sooptcopyout(0xec)` in a `0xf8` frame; name 64 GET copies a fixed
`0x10` blob from `inp+0x1e8`. No user length anywhere.

### `rip_ctloutput` `0x489260` — CLEAN
Only fixed-size sockopt field access / delegation; no user-length copy.

### `ip6_ctloutput` `0x6ac0` — CLEAN (new)
Frame `sub rsp,0x858`; canary at `rbp-0x30`; the 0x800 user blob buffer is
`[rbp-0x830..rbp-0x31]` (exactly 0x800, stops before the canary).

Dispatch:
- level `0x29` (IPPROTO_IPV6): SET → table T1 @`0x771160` (names 4..85),
  GET → T2 @`0x770edc` (names 4..74), with sub-tables T3 @`0x77106c`,
  T4 @`0x770ff8` (GET names 35..63), T5 @`0x7712a8` (names 19..24),
  T6 @`0x7712c0` (names 0..60).
- level `0xffff`: Sony-private path; SET name 0x200 or 4 only.

Copy sites:
- **SET names 35,46,48..51** → `0x6d4a`: `sooptcopyin(sopt, [rbp-0x830], 0x800, 0)`
  then `ip6_setpktopt` (`0x7a30`→`0x82a0`) parses the **clamped** buffer.
  `sooptcopyin` clamps `sopt_valsize` to 0x800, and that clamped value is the
  `valsize` passed to the parser, so all parser reads stay inside the 0x800 stack
  buffer.
- **SET 4-byte options** (`0x6dd7`,`0x6e7f`,`0x6f22`,`0x721c`): fixed
  `sooptcopyin(4,4)` into `[rbp-0x854]`.
- **GET fixed outputs** (`0x70bc` 4 bytes, `0x74f0` 0x20 bytes) and
  **GET variable outputs** (`0x7401`): `bcopy(kernel_field, mbuf, len)` with
  `mbuf = 0x9520(len)`, then `sooptcopyout(sopt, mbuf, len)`.

### `ip6_setpktopt` `0x82a0` — CLEAN (new)
The only bcopy is `0x89d2`: `bcopy(buf, mbuf, n)` where every caller sets
`n == mbuf allocation size`:

| site | allocation | copy length | bound |
|------|-----------|-------------|-------|
| `0x8822` | `0x9520(valsize)` | `valsize` | `valsize == (hdrlen+1)*8`, `valsize ≤ 0x800` |
| `0x88e4` | `0x9520(valsize)` | `valsize` | same |
| `0x89b7` | `0x9520(valsize)` | `valsize` | same |
| `0x8448` | `0x9520(0x14)` | `0x14` | fixed |

For the hop-by-hop/dest-options paths (`0x8541`, `0x8689`) the code requires
`valsize == (buf[1]+1)*8`, `buf[1]` even and non-zero, `buf[2]==0`,
`buf[3]==buf[1]/2`, so the header length is consistent with `valsize` before any
copy. Routing-header path validates `buf[0]==buf[1]==0x1c`, `buf[0] ≤ valsize`
(hence valsize ≥ 28), then calls `0x19f650` on the same buffer before storing.
No user length escapes the 0x800 clamp.

GET variable reads (`0x713b` `len=buf[0]`, `0x716b` `len=(buf[1]+1)*8`) read a
kernel buffer that was allocated with exactly that same length at SET time, so the
read stays inside the allocation; the result is staged in an equally-sized mbuf
and copied out with `sooptcopyout` (which clamps to the user buffer).

### `udp_ctloutput` `0x3cf7e0` — CLEAN (new, includes Sony name `0x80`)
- level 17, name 1 (`UDP_ENCAP`) SET: `sooptcopyin(4,4)`.
- level 17, **name `0x80`** (Sony-specific 40-byte UDP tunnel/relay option):
  - SET: requires `valsize == 0x28`, copies 40 bytes into `[rbp-0x58]`, allocates
    a `0x80` and a `0x200` mbuf, then:
    - if `af` (struct+0) non-zero, parses a user sockaddr via `0x165220` and
      **forces `sin_len==0x10`, `sin_family==AF_INET`, port≠0**, then
      `memcpy(mbuf80, sockaddr, 0x10)` — fixed, fits the 0x80 mbuf;
    - if a source pointer (struct+0x18) is present, requires
      `1 ≤ lenB ≤ 0x200`, allocates `mbuf200 = 0x9520(lenB)`, then
      `copyin(mbuf200, userptr, lenB)` — exactly the allocation size.
  - GET: the same 40-byte struct carries user destination pointers/lengths.
    `memcpy(mbuf80, sockaddr, sockaddr[0]==0x10)` and
    `memcpy(mbuf200, kernel_mbuf, lenB≤0x200)`, then `copyout` with those same
    lengths. The early-out `if (inp->field == 0) skip` prevents any dereference
    of an unconfigured tunnel, so no NULL read.
  - This is the "open question" from the previous session: the 40-byte
    `udpsdat`-typed option is a **Sony UDP tunnel** feature, not stock FreeBSD 9,
    and it is **bounded**. Not a bug.
- level ≠ 17: delegate to `ip6_ctloutput` (proto 0x1c) or `ip_ctloutput`.

### `rip6_ctloutput` `0x171ae0` — CLEAN (new)
- level `0x29`, names `0x65..0x6c` **except `0x6a`**: GET and SET both tail-jump to
  a global hook pointer; NULL → `EOPNOTSUPP` (`0x2d`); no copy. (`0x6a` falls
  through to `ip6_ctloutput`.)
- level `0xffff`, name `0x1014`: writes `word [so+0x2b8]` into `inp+0xc2`
  (fixed 2 bytes).
- name `0x1a`: tail-jumps to `0x7b30` (IPV6 2292 shim): fixed
  `sooptcopyin(4,4)`, `sooptcopyout(4)`.
- everything else: `ip6_ctloutput`.

### icmp6 ctloutput `0x189800` — CLEAN (new)
Level must be `0x3a` (IPPROTO_ICMPV6), name `0x12`, else `ENOPROTOOPT`.
SET requires `valsize==0x20`, `sooptcopyin(0x20,0x20)` into `[rbp-0x50]` (frame
`0x28`, buffer `0x20` exactly up to the canary at `rbp-0x30`), then stores 4
qwords into the object at `inp+0x128` (`+0,+8,+0x10,+0x18`). GET reads the same
4 qwords and `sooptcopyout(0x20)`. Fixed sizes only; `inp+0x128` is the
PCB-owned ICMPv6 filter block, allocated at PCB creation, never user-replaced.

### `uipc_ctloutput` `0x2bf4c0` — CLEAN (new)
Level must be 0 (SOL_SOCKET).
- SET name 4/2: `sooptcopyin(4,4)`, flips a flag word at `unp+0x68`.
- GET name 4/2: `bextr` a field out of `unp+0x68`, `sooptcopyout(4)`.
- GET name 1: `rep movsq` 11 qwords (`0x58` = `struct xucred`) from `unp+0x70`
  into `[rbp-0x88]` (frame `0x68`, buffer has `0x58` bytes before the canary),
  then `sooptcopyout(0x58)`. Fixed size, exact fit.

## Why this lane is now closed

Every `pr_ctloutput` entry point in the 14.04 kernel was disassembled end-to-end
and every user-memory touch accounted for. The only lengths that come from user
input are:

1. `sopt_valsize`, which `sooptcopyin`/`sooptcopyout` clamp to the caller-supplied
   kernel buffer size; and
2. in-body length fields (`IP_OPTIONS`, ip6 option headers, Sony UDP tunnel),
   each of which is checked against the destination allocation before use.

No copy destination is smaller than the length written to it. No pointer is used
before its lifetime/NULL check. No reference count or lock is dropped on an error
path in a way that leaves a dangling object.

Reachability is real — `socket(AF_INET, SOCK_DGRAM)` and `setsockopt` already
succeed from the browser (proved by the p34 probe) — so this is a genuine negative
result, not an unreachable lane.

## Files

- `_ctlout.txt` — full disassembly of all seven handlers.
- `_copysites.txt` / `_copysites.py` — every user-data copy site + 14-insn context.
- `_ip6_full.txt`, `_ip6_setpktopt.txt` — ip6 handler + parser disassembly.
- `_jt.py` — jump-table decoder (T1..T6 bases re-derived; see below).
- `_domains.py` — protosw tables.

## Jump-table bases (corrected)

The earlier attempt failed because it added the displacement to the wrong base.
The real tables (file offsets) are:

| table | base | count | names |
|-------|------|-------|-------|
| T1 ip6 SET | `0x771160` | 0x52 | 4..85 |
| T2 ip6 GET | `0x770edc` | 0x47 | 4..74 |
| T3 | `0x77106c` | 0x3d | name-4 |
| T4 ip6 GET pktopts | `0x770ff8` | 0x1d | 35..63 |
| T5 | `0x7712a8` | 6 | 19..24 |
| T6 | `0x7712c0` | 0x3d | 0..60 |

(`lea rsi,[rip+X]` target = next-insn + X; the previous run used the `lea`
address instead of the next-instruction address, landing in witness strings.)
