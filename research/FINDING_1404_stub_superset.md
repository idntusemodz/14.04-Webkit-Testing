# FINDING 1404 — the offline stub superset, and the four stubs a 16-step scan loses

Date: 2026-12-13
Source: `mkv_gen\ps4_sprx\libkernel.sprx` (complete decrypted module, 449264 B)
Tooling: `_super.py`, `_super2.py`

## Result

Scanning the decrypted `libkernel.sprx` for the canonical stub shape

```
48 c7 c0 <nr32>   49 89 ca   0f 05
```

yields **302 hits, 298 distinct syscall numbers, range 1..677**.

- File offsets of the stub bytes: `0x4479 .. 0x6ba0`.
- The module's text is mapped at file offset `0x4000` for vaddr 0 (PT_LOAD
  `p_offset=0x4000`, `p_vaddr=0`), so the **in-memory** window is
  `base+0x479 .. base+0x2ba0` — the first ~11 KB of text, as expected.
- The list is committed as `SUPERSET` in `probe/afterglow-g.js`.

## The four non-16-aligned stubs

297 of the 298 sit on a 16-byte boundary. **Four do not:**

| nr | vaddr |
|----|-------|
| 1   | 0x49a |
| 59  | 0x59d |
| 251 | 0x479 |
| 421 | 0x5c4 |

Consequence: any census that advances in 16-byte steps (`seedStubs`,
`scanSonyStubs`, and the old p32/p33 `case=stubs`) **silently cannot see these
four numbers**. `scanSonyStubs` only keeps 500..700 so it was unaffected, but
the full-table census was under-reporting by four.

p34 fixes this: `case=stubs` now steps one byte over the whole table window
(default `0..0x4000`, 16K reads) and reports `unaligned` as a check.

## Why this matters for the hunt

The runtime census compares the loaded `libkernel_web` against this 298-number
superset and prints the difference:

- `missing` = offline numbers the browser does **not** expose → drop from audit.
- `extra` = numbers the browser exposes that the offline table lacks → **new
  surface never audited** (should be empty).

Until this measurement is taken, the audit is scoped against the 298-stub
superset, not the true browser set. `libkernel_web.sprx` is truncated on disk
(48180 B), so this cannot be answered statically — it must be read from inside
the browser with the WebKit RCE's own userland read primitive.
