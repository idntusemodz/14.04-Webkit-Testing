# FINDING — `jitshm` in kernel_1404.bin (sysent[533], sysent[534])

Status: **static, from the decrypted 14.04 kernel image.** No hardware run needed
to trust any of this. Every address below is a *load* VA, i.e. link VA +
slide `0x48488000`.

---

## 1. How `sysent` was finally found

The RO segment is **encrypted in the file** (entropy exactly 8.000 bits/byte),
so the `narg`/`flags` fields of `struct sysent` cannot be read there. The
`sy_call` pointers, however, are `R_X86_64_RELATIVE` relocations, and the RELA
table (`file 0xbe3600`, 45037 entries, 24 B each) sits in the plaintext text
segment.

* `sysent` stride is **48 bytes** (FreeBSD 9 `struct sysent`:
  `+0 int sy_narg; +4 int sy_flags; +8 sy_call;` plus audit/systrace fields).
* Base: **`0xffffffffcb78ab78`**, 680 records, 234 of them `nosys`
  (`0xffffffffca848710`).
* Sanity: slot 0 is `nosys`, slot 1 `exit` `0xffffffffca88d330`,
  slot 3 `read` `0xffffffffca892900`, slot 4 `write` `0xffffffffca892e10`.
* `sysent[533]` = `0xffffffffca78eed0` **jitshm_create**
* `sysent[534]` = `0xffffffffca78f310` **jitshm_alias**
* `sysent[537]` = `nosys` → `evf_create` really is absent, matching p8.

Everything jitshm lives in one block: `0xffffffffca78edd0 .. 0xffffffffca78f9a0`.

---

## 2. `jitshm_create` — the real signature

`int jitshm_create(void *addr, uint64_t size, int flags)`

The handler (`0xffffffffca78eed0`) reads the uap at **only** these offsets:

| uap offset | type | use |
|---|---|---|
| `+0x00` | — | **never read** (argument 0 is ignored) |
| `+0x08` | `uint64_t` | size — `test r13d, 0x3fff` → must be a multiple of `0x4000` |
| `+0x10` | `int` | flags — `test ecx, 0xffffffc8` → must be a subset of `0x37` |

Errors seen in the handler: `1` EPERM (privilege check), `22` EINVAL
(size/flags), `12` ENOMEM (allocation or the 65 MiB cap).

Flow:

1. privilege gate on `td->td_ucred` (`td+0x130`), two helper calls
   `0xffffffffcaa3b750` / `0xffffffffcaa3b7b0`; failure → EPERM.
2. validate size and flags (above).
3. `0xffffffffca8f7bc0(mode=1, addr=0, size, prot=flags&0xff, 0, …)` creates the
   backing handle (`[rbp-0x60]`); `0xffffffffca97f3c0(proc, 2, size)` wires when
   flags bit 2 is set.
4. `malloc(0x58, M_JITSHM, 0x102)` → **rglist node**; `malloc(size>>14, M_JITSHM,
   0x102)` → per-page byte array; `[node+0x50] = flags`.
5. accounting: `total += (flags&4) ? size : 0`, cap **`0x4100000`** (65 MiB),
   global at `0xffffffffcc827fb8`.
6. insert node into `jitshm_rglist`, sorted, refcount `[node+0x20] = 1`.
7. `malloc(0x18, M_JITSHM_FD, 0x102)` → **f_data**, then `lock add [node+0x20],1`
   → refcount 2.
8. `falloc` → fd; `finit(file, 3, 0xe, f_data, &jitshm_fileops)`; set
   `vmspace->jit_files[fd] = file` and `vmspace->jit_flags[fd] |= 1`.

### Object layouts (from the disassembly, not from symbols)

```
rglist node (0x58, M_JITSHM 0xffffffffcc0bae80)
  +0x00 next          +0x08 prev
  +0x10 start VA      +0x18 end VA
  +0x20 int refcount  (list ref + one per fd)
  +0x44 int proc id   +0x48 u8 *page_array (one byte per 16 KiB page)
  +0x50 int flags

f_data (0x18, M_JITSHM_FD 0xffffffffcc0baed0)
  +0x00 backing handle (refcounted via 0xffffffffca924ed0 / …4f50)
  +0x08 rglist node    (refcount via +0x20)
  +0x10 int flags      +0x14 u8 flags>>2
```

Globals: head `0xffffffffcc827f08`, tail `0xffffffffcc827f60`, mutex
`0xffffffffcc827ee8`, total `0xffffffffcc827fb8`.

---

## 3. The rglist is a **VA-gap allocator**, not a plain list

The insert loop (`0xffffffffca78f100`) walks while
`next->start - prev->end < size` and then sets

```
node->start = prev->end
node->end   = prev->end + size
```

The list is initialised (`jitshm_init`, `0xffffffffca78f940`) with a single gap
covering the **JIT window `0x900000000 .. 0xa00000000`** (4 GiB). So the list is
the allocator for jitshm virtual address space, and each node records one
allocated range.

---

## 4. `jitshm_alias` — `int jitshm_alias(int fd, int flags)`

* `[uap+0x00]` = fd, `[uap+0x08]` = flags.
* lookup `0xffffffffca74b790(td, fd, 0, &file)`; requires `file->f_type == 0xe`,
  else `EBADF` (9).
* `andn ecx, [f_data+0x10], flags` — the requested flags must be a **subset** of
  the existing region's flags, else `EACCES` (13).
* success: new f_data shares the same handle (`obj_hold`) and the same node
  (`lock add [node+0x20],1`), new fd with `f_type 0xe`.

So two fds can reference one node and one handle.

---

## 5. fileops table `0xffffffffcc0baf20`

| slot | function | meaning |
|---|---|---|
| +0x00 | `0xffffffffca78f7d0` | read → `EOPNOTSUPP` (0x2d) |
| +0x08 | `0xffffffffca78f7e0` | write → `EOPNOTSUPP` |
| +0x10 | `0xffffffffca78f7f0` | truncate → `EOPNOTSUPP` |
| +0x18 | `0xffffffffca78f800` | **ioctl** |
| +0x20 | `0xffffffffca78f840` | poll → `EOPNOTSUPP` |
| +0x28 | `0xffffffffca78f850` | kqfilter → `EOPNOTSUPP` |
| +0x30 | `0xffffffffca78f860` | stat |
| +0x38 | `0xffffffffca78f8d0` | **close / destroy** |
| +0x40 | `0xffffffffca78f920` | chmod → `EOPNOTSUPP` |
| +0x48 | `0xffffffffca78f930` | chown → `EOPNOTSUPP` |

**ioctl `0x40188009`** copies `{start, end-start, flags}` to the user pointer —
a free way to learn a region's address and size.

**close** (`0xffffffffca78f8d0`): `file->f_data = NULL`, `obj_deref(handle)`,
`node_release(node)`, `free(f_data)`.

**node_release** (`0xffffffffca78edd0`): `lock xadd [node+0x20],-1`; if the old
value was not 1 it just returns. On 0 it takes the mutex, unlinks the node from
the rglist, subtracts from the total if wired, unwires, frees the page array,
frees the node.

---

## 6. mmap path

`kern_mmap` handles `f_type 0xe` inline at `0xffffffffca8841ec`:

```
if (prot & PROT_READ) {
    if (flags & 0x22) require (r14 & 2)
    if (flags & 0x04) require (r14 & 4)
    jitshm_hold_if_size(f_data, len, offset, &out)
}
```

`jitshm_hold_if_size` (`0xffffffffca78f590`):

```
if (offset != 0)                      return EINVAL
if (node->end - node->start != len)   return EINVAL
obj_hold(handle); *out = handle;      return 0
```

i.e. **the mmap length must equal the whole region, at offset 0, with
PROT_READ.** Anything else is EINVAL.

`jitshm_pager_hold_range` (`0xffffffffca78f5d0`) is the pager-side accounting:
under the mutex it walks the rglist, finds nodes overlapping `[start,end)`,
bumps/decrements the per-page byte in `node->page_array`, and calls
`0xffffffffca97f3c0` / `0xffffffffca97f4f0` (wire/unwire) for pages that cross
zero. Callers: `0xffffffffca9824e3`, `0xffffffffca984556`, `0xffffffffca9846c7`,
`0xffffffffca987ac8` (vm_object / pager code).

---

## 7. What this means for the port

* **p8's jitshm call was malformed.** It called `create(size, 0)`, putting the
  size in the ignored slot and leaving the real size at 0. p9 calls
  `create(0, 0x4000, 0)`.
* **No free-while-linked path found yet.** The list holds a permanent reference
  on every node, so closing every fd leaves the node (and its VA range) in the
  rglist for the life of the process. Refcounts on handle and node are balanced
  in create / alias / close. That is a leak, not a UAF.
* Two real anomalies worth remembering:
  1. the over-65-MiB error path (`0xffffffffca78f067`) returns **without
     unlocking the jitshm mutex** — a deadlock, not corruption;
  2. `jitshm_alias` requires only that the requested flags be a subset of the
     region's, and then shares node + handle, so the *lifetime* of a mapped
     region is governed by the mapping, not the fd.
* If jitshm is to be the vector, the interesting surface is the **mapping /
  pager lifetime** (`hold_if_size` + `pager_hold_range` + `node_release`), not
  the fd table. That is the next thing to read line by line, together with the
  four pager call sites.
* If `probe jitshm create=` comes back `e1` (EPERM) on hardware, the privilege
  gate at the top of the handler closes this route regardless, and the port
  falls through to `physhm_pager.c` / `uipc_usrreq.c` as ranked in
  `SCOPING_1404_nondevice_bug.md`.
