# PS4 14.04 — AIO `aio_multi_delete()` double-free (Lapse) is PATCHED

Date: 2026-12-12
Status: **DECISIVE NEGATIVE** — closes the Lapse / AIO lead for 14.04.

## TL;DR

The public `Lapse` kernel exploit (PSFree, `kmeps4/PSFree/lapse.mjs`) works on
PS4 `[5.00, 12.50)` via a **missing write-lock on the `ao_rem_ids != 1` path of
`_aio_multi_delete()`**, causing a double free of `struct aio_entry` (M_AIO_REQS2,
0x80 malloc zone) and then of `struct ip6_pktopts` (0x100 zone).

The 14.04 kernel **has the fix**:
1. It **upgrades the read lock to the write lock** before touching `ao_rem_ids`
   or `queue_ent[]` on the delete path.
2. It **revalidates the object pointer** after the lock upgrade.
3. It **NULL-checks the queue slot** before freeing (Lapse's comment explicitly
   says the vulnerable path does *not* check for NULL).

Therefore the race is serialized and the double free cannot occur on 14.04.
Consistent with Lapse's own upper bound (`< 12.50`): the fix predates 14.02, and
14.04 == 14.02 for this code.

## Evidence (14.04 image, text VA base 0xffffffffca688000)

### Lock primitives (`orbis_idt.c`)
| symbol | VA | mechanism |
|---|---|---|
| `id_rlock`  | `0xffffffffca8d6bb0` | bucket lock via `0xffffffffca72b660` (shared / `rw_rlock`) |
| `id_wlock`  | `0xffffffffca8d71b0` | bucket lock via `0xffffffffca72b840` (exclusive / `rw_wlock`); retry via `0xffffffffca72b950` |
| unlock      | `0xffffffffca8d6b70` | `jmp 0xffffffffca72ba00` (rw unlock) |
| state check | `0xffffffffca8d63e0` | `movzx eax,[rdi+0x22]; and eax,1; ret` |

### `_aio_multi_delete` (`vfs_aio2.c`, VA `0xffffffffca7a76e0` → real body `0xffffffffca7a7700`)
Per-id loop:
- `0xffffffffca7a7929` `call 0xffffffffca8d6bb0`  ← **id_rlock (shared)**
- `0xffffffffca7a7947` `movsx eax, word [obj+8]`  ; slot count
- `0xffffffffca7a794b` `sar r14d, 0x10`            ; slot = id >> 16
- `0xffffffffca7a794f` `cmp r14d, eax; jge err`    ; bounds check
- `0xffffffffca7a7a23` `test rcx,rcx; je ESRCH`    ; queue_ent[slot] NULL check
- `0xffffffffca7a7b0f` `cmp dword [aux+4], 0`      ; batch reqs_left
- `0xffffffffca7a7b1b` `je 0xffffffffca7a7b79`     ; -> delete path
- `0xffffffffca7a7b79` `cmp byte [aux+0xc],0`      ; done flag
- `0xffffffffca7a7b86` `call 0xffffffffca8d6b70`   ; **UNLOCK read**
- `0xffffffffca7a7b9b` `call 0xffffffffca8d71b0`   ; **id_wlock (EXCLUSIVE)**
- `0xffffffffca7a7ba9` `cmp [rax], rbx; jne retry` ; **revalidate object after upgrade**
- `0xffffffffca7a7bbe` `movzx edx, word [obj+0xa]` ; ao_rem_ids
- `0xffffffffca7a7bc2` `mov rbx, [queue_ent + slot*8]`
- `0xffffffffca7a7bc6` `cmp dx, 1; jne 0xffffffffca7a7d16`

`!= 1` free path (now under **wlock**):
- `0xffffffffca7a7d16` `test rbx,rbx; je skip`     ; **NULL check (absent in vulnerable ver.)**
- `0xffffffffca7a7d1f` `dec edx`
- `0xffffffffca7a7d21` `mov word [obj+0xa], dx`    ; ao_rem_ids--
- ... `fdrop` file (`lock xadd [file+0x28], -1`) ...
- `0xffffffffca7a7d8b` `mov rdi,rbx; call 0xffffffffca6916e0` ; free(reqs2, zone 0xffffffffcc0c56d0)
- `0xffffffffca7a7da2` `mov qword [queue_ent+slot*8], 0`       ; slot = NULL

`== 1` path (also under wlock) frees the whole aio_object at `0xffffffffca7a7e83`..`0xffffffffca7a7ebf`.

## Comparison to Lapse's documented bug
Lapse pseudo-code:
```
struct aio_object *obj = id_rlock(id_tbl, id, 0x160, id_entry);
u_int rem_ids = obj->ao_rem_ids;
if (rem_ids != 1) {
    // BUG: wlock not acquired on this path
    obj->ao_rem_ids = --rem_ids;
    free_queue_entry(obj->ao_entries[req_idx]);
    obj->ao_entries[req_idx] = NULL;   // vulnerable ver. does NOT NULL-check first
}
```
14.04 adds: wlock upgrade + revalidation + NULL check. => FIXED.

## Consequence for the 14.04 port
- Lapse cannot be ported to 14.04 by address delta; the primitive is gone.
- This is consistent with the kernel-wide diff: 14.04 == 14.02 except `apm_clone`
  removal, and Lapse's fix is already in 14.02 (Lapse caps at 12.50).
- The AIO subsystem (`vfs_aio.c` stock + `vfs_aio2.c` Sony) is now considered
  audited-and-clean for the Lapse class of bug. Residual unexplored: stock
  `aio_return/aio_error/aio_cancel` lifetime issues (low value; strings for
  CVE-2022-23090 `aio_aqueue` cred leak are absent from the image).
