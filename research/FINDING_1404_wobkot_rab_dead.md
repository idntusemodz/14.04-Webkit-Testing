# PS4 14.04 — wobkot resizable-ArrayBuffer OOB probe: result is informational-free

Date: 2026-12-12
Page: `mkv_gen\wobkot_local\wobkot-main\oob_final.html` (build final-1)
Console: PS4 14.04, page reports "JSC 605.1.15"
Log photo: `C:\Users\iDntUseModz\Downloads\image.png`

## What the log says

```
STAGE 0: environment + STAGE 2b: far OOB store
resizable ArrayBuffer: available
writer: 1024 elements (8192 B allocation)
SPEC: Far OOB stores never corrupted any of 48 surrounding victims.
  => stores are bounds-checked / dropped.  NO OOB write.
readback writer[1500]: undefined (undefined = reads checked)
done — verdict: NO OOB (spec)
```

## Why this is not evidence of anything

1. **The store is checked by the language, not by an exploit-relevant path.**
   `writer` is a `Float64Array` over an 8192 B buffer whose `maxByteLength` is
   also 8192. Its `length` is 1024 at all times. `writer[1100] = x` is an
   ordinary out-of-range *index* on a *view*. Every JSC tier — LLInt, Baseline,
   DFG, FTL — emits an explicit bounds test for that. "No corruption" is the
   required behaviour of a correct engine, so the result cannot distinguish
   "engine is safe" from "trigger is wrong". A `HIT` would have been decisive;
   a `NO OOB` is silence.

2. **The `addrof()` this suite is built on is fake.** In
   `jsc_resize_oob.html:42` it is a `Proxy` receiver trick that ends in
   `sym.toString().slice(7)` — i.e. it reads the ASCII of `"[object Object]"`,
   not a pointer. So `S0 addrof: 0x…`, `TARGET_ADDR` and every "bits MATCH
   addrof" comparison in S1..S7 are comparing strings to strings. Those
   scenarios (S2 `resize(8)`, S3/S3b stale bounds, S4 auto-length view, S7
   bracket OOB) were therefore neither able to hit nor able to *prove* a miss.

3. **Real bug class is untouched.** The genuine resizable-ArrayBuffer bugs are
   JIT bugs: a DFG/FTL compiled loop hoists `CheckInBounds` / caches the view's
   `length` from a non-resizable array, then is handed a resizable one, or has
   a `resize()` performed inside a call it cannot attribute. None of S1..S7 run
   inside a warmed optimized loop, so none of them address that shape.

## One useful observation that fell out

`typeof ab.resize === 'function'` and `byteLength === 64` both passed, so this
WebKit really does implement resizable ArrayBuffers. RAB shipped in Safari 16.4
(JSC 616+), which means the engine behind the "605.1.15" version string is much
newer than that string suggests — modern (2023+) WebKit bug classes are
plausible on it.

## Why this does not matter for the port

The 14.04 WebKit stage already works byte-identically; RCE in the WebKit
process is not the open problem. Even a perfect RAB OOB would only re-deliver
the primitive afterglow already has. The open problem is the **kernel**
escalation, and the p12 stub census (see `FINDING_1404_syscall_reach_gate.md`)
is what decides whether Path A has any reachable Sony handler left.
