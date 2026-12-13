# PS4 14.04 — Sony AIO2 (`vfs_aio2.c`) audited: CLEAN

Date: 2026-12-12
Status: **DECISIVE NEGATIVE** — closes the AIO lead for 14.04.

## TL;DR

The entire Sony AIO2 syscall family (`aio_submit_cmd`, `aio_multi_delete`,
`aio_multi_wait`, `aio_multi_poll`, `aio_multi_cancel`) was disassembled end to
end and audited for a **free-while-referenced / use-after-free** primitive.

Result: **none.** Every free path is guarded by
1. a generation-tagged id (`gen<<13 | index`),
2. identity revalidation (`[slot] == request`) after a read→write lock upgrade,
3. a per-request refcount (`[obj+0x40]+0x28`, `lock xadd`),
4. a "dead" marker + generation bump (`ca8d6ae0`) applied **before** the object
   is freed, and
5. a refusal to delete while a waiter is linked (`[req+0x50] != 0 → EBUSY`).

The public **Lapse** double-free (`aio_multi_delete`, fixed in `< 12.50`) is
already present and fixed in 14.04 (`FINDING_1404_aio_lapse_patched.md`). No new
lifetime bug was found in the surrounding code.

## Function map (14.04, text VA base `0xffffffffca688000`)

| syscall | wrapper | body | notes |
|---|---|---|---|
| 669 `aio_submit_cmd` | `0xffffffffca7a99f0` | `0xffffffffca7a9a10` | allocates object + requests, publishes id via copyout |
| 662 `aio_multi_delete` | `0xffffffffca7a76e0` | `0xffffffffca7a7700` | frees queue entry or whole object |
| 663 `aio_multi_wait` | — | `0xffffffffca7a7f60` | links waiter, sleeps |
| 664 `aio_multi_poll` | `0xffffffffca7a8c80` | `0xffffffffca7a8ca0` | never frees |
| 666 `aio_multi_cancel` | `0xffffffffca7a9180` | `0xffffffffca7a91a0` | marks cancellation, never frees |
| 665 `aio_multi_*` | — | `0xffffffffca7a9160` | — |
| 668 | — | `0xffffffffca7a76a0` | — |
| 670 | — | `0xffffffffca7aa4e0` | — |

`orbis_idt.c` helpers:

| helper | VA | role |
|---|---|---|
| `id_rlock` | `0xffffffffca8d6bb0` | locks `proc+0x200`, finds id, checks state==3, optional type filter, records owner `[entry+0x18]`, unlocks `proc+0x200`, returns entry |
| `id_wlock` | `0xffffffffca8d71b0` | exclusive variant (mandatory type filter), retry loop |
| `id_unlock` | `0xffffffffca8d6b70` | owner assert then rw-unlock the entry |
| `id_delete` | `0xffffffffca8d6ae0` | locks `proc+0x200`, sets `word[entry+0x26]=1` (dead), saves old index, `dec [proc+0x22c]`, `inc word[entry+0x28]` (generation), `[entry+0x10]=0` |
| `id_alive` | `0xffffffffca8d63e0` | `(word[entry+0x22] & 1)` |

## The double-acquire question — resolved

Earlier audit left open whether the delete path self-deadlocks by taking the same
lock twice. It does not:

- `_aio_multi_delete` upgrades `id_rlock` → `id_wlock` on the **idt bucket**.
- After freeing the object it calls `id_delete` (`ca8d6ae0`), which takes the
  **`proc+0x200` mutex** (`caa01010`), a *different* lock.
- The bucket wlock is released afterwards by `id_unlock`.

So it is two distinct locks, acquired in a consistent order. **Not** a
self-deadlock, and not an escalation vector.

## Per-function result

### `_aio_multi_delete` (`0xca7a7700`) — clean
- Per id: `id_rlock`; bounds-check `idx < word[obj+8]`; NULL-check queue slot;
  state must be 3..5; refuse if `[req+0xc]==0` or `[req+0x50]!=0`.
- On the destructive branch: unlock read, `id_wlock`, **revalidate
  `[slot] == request`**, re-read `ao_rem_ids`.
- `!=1` path: NULL-check queue slot, decrement `ao_rem_ids`, drop the file
  refcount, `kfree(queue_ent, zone cc0c56d0)`, set slot = 0.
- `==1` path: free `obj+0x18`, `obj+0x28`, `obj+0x30`, then `obj`; slot zeroed.
- Then `id_delete` bumps the entry generation **before** `id_unlock`, so a stale
  id can never resolve to the freed object.
- The `r14` pointer at the free block is the `aio_object`, **not** the idt slot;
  the slot is still valid when `id_delete` writes its dead flag/generation.

### `_aio_multi_wait` (`0xca7a7f60`) — clean
- Holds the id lock from `0xca7a8288` (`id_rlock`) until `0xca7a8b91`
  (`id_unlock`) — across the sleep.
- Links the waiter into `[batch+0x50]` at `0xca7a8442` **inside** that span,
  while also holding the batch sx-lock (`ca6f0fb0(&batch+0x20, …)`).
- Delete's `[req+0x50]!=0 → EBUSY` check therefore cannot race the link: by the
  time delete's wlock upgrade succeeds, the waiter is either already linked
  (delete refuses) or was never going to be (wait failed earlier).

### `_aio_multi_poll` (`0xca7a8ca0`) — clean
- Takes `id_rlock` (`0xca7a8f0e`), batch sx-lock (`0xca7a9042`), reads state,
  writes `[req+0xc]=1` at `0xca7a908c` **under both locks**, releases sx-lock,
  then `id_unlock` at `0xca7a90d3`.
- Never frees anything. Because the flag is set under the id read-lock, delete's
  wlock upgrade is serialized after it — delete sees `[req+0xc]!=0` and refuses.

### `_aio_multi_cancel` (`0xca7a91a0`) — clean
- `id_rlock` held across the whole per-id loop; takes the batch sx-lock; calls
  `aio_cancel` helper `ca7abc70`; on completion copies the status out, decrements
  `[batch+4]`, walks the waiter list `[batch+0x50]` and wakes waiters.
- **No `kfree` anywhere** in the function.

### `_aio_submit_cmd` (`0xca7a9a10`) — clean
- Allocates the `aio_object` and request array, inserts the id, copies the id out
  to userland.
- **Every** error/cleanup path (copyout failure `0xca7aa042`, post-copyout
  failure `0xca7aa4a6`) first calls `id_wlock` → `id_delete` (mark dead + gen
  bump) → `id_unlock`, then nulls `obj+0x30[i]` slots, then frees the requests
  and the object. So a request is never freed while still reachable through a
  live id.
- Normal path links requests into the queue and marks `[req+0x38]=1`; nothing is
  freed.

## Consequence

The Sony AIO2 subsystem is **hardened** and offers no free-while-referenced
primitive on 14.04. Combined with the earlier device-surface closure
(`FINDING_1404_dipsw.md`, `FINDING_1404_dce_flip.md`) and the Lapse patch, the
AIO lead is closed.

Per the kernel-wide diff, 14.04 == 14.02 for this code, so no port of a 14.02
AIO bug can help either: the bug would have to be one Sony did not fix, and no
such bug exists in this file.
