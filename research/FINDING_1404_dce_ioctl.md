# FINDING — `/dev/dce` ioctl: p14 verdict + the p15 create/destroy table

Two things came out of the p14 hardware run: one dead lane confirmed, and one
real bug found in the *probe* that had been hiding a live surface.

---

## 1. p14 result — the "knote" win was a mirage

p14 fired all 17 `d_ioctl` commands with a zeroed 64-byte buffer. Baseline was
sane (`ctrl0=e22`, `EINVAL` from the default branch). But `knote` returned
`0x0`, which looked like the ioctl side had registered a knote.

It did not. The `0x80088209` branch in `d_ioctl` is:

```asm
ffffffffcab9572a: mov    rdi, [r15 + 8]
ffffffffcab95732: mov    esi, 0xfffffff3        ; filter 0xfff3
ffffffffcab95737: movsxd rdx, [rdi + 0xb0]      ; ident
ffffffffcab9573e: mov    rcx, [rax]             ; udata
ffffffffcab95741: call   0xffffffffca76f170     ; knlist walk-and-drop
ffffffffcab95746: xor    r13d, r13d             ; <-- hardcoded return 0
ffffffffcab95749: jmp    0xffffffffcab95840
```

`xor r13d, r13d` is a hardcoded `return 0` — it never looks at the callee's
result. It is the only branch in the whole dispatcher that does this; every
other branch does `mov r13d, eax`.

And `ca76f170` is not a knote *creator*. It is the `kern_event.c`
**knlist walk-and-drop**: it iterates `[knl+0x68]`, matches `filter` / `ident`
/ `udata` at `+0x38` / `+0x70` / `+0x30`, and drops the knote. It returns
`void`.

**Verdict:** `knote=0x0` means "did nothing, said OK". The kevent/knote lane
stays closed. 🔒

---

## 2. The p14 probe bug — zeroed buffer skipped the only branch that reads it

`0xc0588212` → `0xffffffffcab9591f` is **ungated** (no `caa3b270` cred call).
It validates the buffer *before* doing anything:

```asm
ffffffffcab9591f: mov    rbx, [rbp - 0x40]     ; data = user buffer
ffffffffcab95923: mov    r14d, [rbx + 4]       ; id
ffffffffcab95927: cmp    r14d, 0xff
ffffffffcab9592e: ja     ...                   ; > 0xff  -> EINVAL
ffffffffcab95934: mov    eax, r14d
ffffffffcab95937: and    eax, 0xf0
ffffffffcab9593c: je     ...                   ; id & 0xf0 == 0 -> EINVAL
```

p14 sent `[data+4] = 0`, so `and eax, 0xf0` was zero and **every call returned
EINVAL before allocating**. The create/destroy/query surface was never
exercised.

---

## 3. What the handler actually is

A per-thread (`td + 0x70`) linked list of `0x630`-byte contexts keyed by an
8-bit, 0x10-aligned user id. Three modes, selected by `data[0]`:

| mode | behaviour |
|---|---|
| `0` create | `kmalloc(0x630)` + `kmalloc(0x18)` (sub, `ctx+0x620`), zeroed; `sub[0] = 0x40` ring size; prepend to `td+0x70`; then `caba3510(td, &ctx[0x10], &ctx[0x18], &ctx[0xc])`. On success writes `ctx[0x10]` → `data[8]` and `ctx[0x18]` → `data[0x10]`. On failure unlinks and frees both. Duplicate id → unlock, free both, **EBUSY**. |
| `1` destroy | find by id, unlink, `caba1f50(ctx[0xc], td[0x80])`, `kfree(ctx[0x620])`, `kfree(ctx)`. Not found → **EINVAL**. |
| `2` query | find by id; if `sub[4] == sub[8]` zero `data[8..0x18]`; else read `ctx + idx*0x18 + 0x20/0x28/0x30`, advance `idx = (idx+1) mod sub[0]`, copy the three qwords to `data[8..0x18]`. Ring is bounded by `sub[0]=0x40` (max offset `0x618 < 0x630`). |

`0x80288208` → `cab94110` is **not** a destroy. It is a knote *signal*: it
requires `data[0x18] == 0` and `data[0x20] == 0`, reads `data[8]` as a count
and `data[0]` as a handle, then walks the global list at `0xffffffffccae2390`
and calls `ca76e830(node+0x40, key, 1)`. With a zeroed buffer `count = 0`, so
it returns 0 immediately — which is exactly what p14 saw.

### Notable properties

- **Ungated.** No credential test anywhere on this path.
- **`caba3510` sleeps** (`ca7c8110`, wmesg `dceffmmi`, timo `0x64` = 100
  ticks). Create can block for up to ~1 s. That is why p15 logs each step
  before it is issued.
- Create returns two kernel-side qwords into `data[8]` / `data[0x10]` — a
  potential **kernel pointer leak** if the create succeeds.
- Destroy frees twice (`ctx+0x620` then `ctx`). A second destroy on the same
  id returns EINVAL, so the *intended* path has no double free. p15 checks
  whether the real kernel agrees.

---

## 4. p15 — what it probes

Shaped buffer, one id (`0x10`), full lifecycle:

```
q0  query   missing id        expect e22
d0  destroy missing id        expect e22
bi  create  id 0              expect e22  (fails & 0xf0)
bm  mode 9                    expect e22  (default branch)
new create  id 0x10           expect 0x0 or e1
out the two qwords written back
dup create  id 0x10 again     expect e16 (EBUSY)
q1  query   live id           expect 0x0
d1  destroy live id           expect 0x0
d2  destroy again             expect e22   <-- 0x0 would be a double free
r1  create  same id again     expect 0x0
d3  destroy                   expect 0x0
```

p15 aborts before the create if the two baseline calls are not EINVAL, so a
broken dispatcher cannot drag it into an unknown state.

See [PROBE_p15_dce_ctx.md](PROBE_p15_dce_ctx.md) for the run instructions.
