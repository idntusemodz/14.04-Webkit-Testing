# FINDING — `/dev/dce` flip dispatcher: 38 ungated sub-commands

## 1. The p15 result

`0xc0588212` (`0xffffffffcab9591f`) is a **correctly locked handle table**. On
hardware it behaved exactly as designed:

```
q0=e22 d0=e22 bi=e22 bm=e22 new=0x0 dup=e16
q1=0x0  d1=0x0 d2=e22 r1=0x0 d3=0x0 created=y
```

- `dup=e16` — a duplicate id is refused with `EBUSY`, so ids are tracked.
- `d2=e22` — a second destroy is refused. **No double free.**
- `r1=0x0` — the id really was released, so the free is correct.

Lane closed. 🔒

## 2. The probe bug, part two

The p14/p15 command list contained:

```js
[v(0x3fcf7dfd, 0xffffffff), "c3eb0b"],   /* "UNGATED -> caba3eb0" */
```

That is inverted. `d_ioctl` computes:

```asm
ffffffffcab9575c: movabs rax, 0xffffffff3fcf7dfd
ffffffffcab95766: add    rax, rbx          ; rbx = cmd
ffffffffcab95769: cmp    rax, 4
ffffffffcab9576d: ja     ...
ffffffffcab9576f: mov    ecx, 0x19         ; bits 0, 3, 4
ffffffffcab95774: bt     rcx, rax
ffffffffcab95778: jb     0xffffffffcab95828   ; -> caba3eb0
```

The constant is **−cmd**, so the command that reaches the handler is the
positive value. Sending the constant itself gives
`0xffffffff3fcf7dfd + 0xffffffff3fcf7dfd = 0xffffffff7f9efbfa`, which fails
`cmp rax,4` and falls through to `EINVAL`. **The whole `caba3eb0` surface was
never actually exercised.**

## 3. Corrected reachable command set

| ioctl | gate | destination |
|---|---|---|
| **`0xc0308203`** | 🟢 none | `caba3eb0` → **`caba57e0`, 38-entry table** |
| **`0xc0308206`** | 🟢 none | `caba3eb0` → flip submit |
| **`0xc0308207`** | 🟢 none | `caba3eb0` → flip submit |
| **`0xc0488204`** | 🟢 none | `caba3eb0` → flip submit (needs `data[0] ^ 0xa5a5 ≤ 1`) |
| `0xc0308200`, `0xc03081ff`, `0xc004820a`, `0xc0048209` | 🟢 none | `caba3eb0` → no match → `EINVAL` |
| `0xc0588212` | 🟢 none | context table — clean |
| `0xc0a8820c` | 🔒 cred | `cab9b0c0` |
| `0xc004820d` | 🔒 cred | `cab9b6b0` |
| `0xc0188213` | 🔒 cred | `caba2b10` |
| `0xc020820e` / `0xf` | 🔒 cred | `cab9c120` / `cab9b960` |
| `0x40808214` | 🔒 cred | `caba37d0` |
| `0x8de88211` | 🔒 cred | `caba2f20` |
| `0x80088209` | 🟢 none | hardcoded `return 0` |

Derivation: `0xffffffff3fcf7dfd + 0xc0308203 = 0` (bit 0) and
`+ 0xc0308206 = 3`, `+ 0xc0308207 = 4` (bits 3 and 4) — the `bt 0x19` mask.

## 4. `caba57e0` — the flip table

```asm
ffffffffcaba5802: mov    eax, dword ptr [rdx]      ; sub = data[0]
ffffffffcaba5804: cmp    rax, 0x25
ffffffffcaba5808: ja     ...                       ; -> EINVAL
ffffffffcaba580e: lea    rcx, [rip + 0x31c647]     ; table 0xffffffffcaec1e5c
ffffffffcaba5818: mov    r15, rdx                  ; data
ffffffffcaba581b: mov    rbx, rdi                  ; priv
ffffffffcaba5823: movsxd rax, dword ptr [rcx + rax*4]
ffffffffcaba5827: add    rax, rcx
ffffffffcaba582a: jmp    rax
```

**No credential check in the prologue or on the path.** Caller is
`0xffffffffcaba41a2`, inside `caba3eb0`'s `0xc0308203` branch, after it waits
for the flip engine to go idle (`msleep` on `ccafce88`, wmesg `dce-f`,
100 ticks).

### Gate census per sub-command

| sub | gate | copyin | notes |
|---|---|---|---|
| `0x00` | none | — | reset / flush, calls `cab725a0(0x7802b100)` |
| `0x01` | none | — | |
| `0x02`, `0x03`, `0x0d`, `0x0e`, `0x11`, `0x16`, `0x17` | — | — | `EINVAL` stubs (`caba8dcd`) |
| **`0x06`, `0x07`, `0x08`** | **none** | **yes** | bitstream / ring submit |
| `0x0b`, `0x0c`, `0x0f`, `0x10` | cred | — | |
| `0x12`–`0x15` | cred | yes | |
| `0x18`–`0x1c` | cred | — | |
| `0x1d`, `0x1e`, `0x1f`, `0x20`, `0x22` | cred | yes | |
| **`0x21`** | **none** | **yes** | |
| `0x24` | none | — | `bzero` |
| **`0x25`** | **none** | **yes** | |

Five handlers — `0x06`, `0x07`, `0x08`, `0x21`, `0x25` — are **ungated and
copyin from userland**. That is the highest-value set on the whole device.

## 5. Sibling submit commands

`0xc0308206`, `0xc0308207` and `0xc0488204` share a body that waits for the
engine, then `bzero`s a `0x11b8`-byte global command block at
`0xffffffffccb00bc8` and zeroes the fields at `ccb00c50`–`ccb00ca0` before
copying the user struct in. That is a large fixed staging buffer fed directly
from userland.

`0xc0488204` additionally requires `(data[0] ^ 0xa5a5) ≤ 1`, i.e. `data[0]` is
`0xa5a5` or `0xa5a4`. `0xc0308206` and `0xc0308207` do not have that check on
their own branch.

## 6. p16 — census only

Walks `0x00…0x25` with a zeroed 64-byte payload, one ioctl each, logging the
index before the call. Then fires `0xc0308206` / `0xc0308207` / `0xc0488204`
with `data[0] = 0xa5a5` and a zeroed `0x1200`-byte buffer.

Nothing shaped, nothing submitted, nothing written outside our own buffer.

See [PROBE_p16_flip_census.md](PROBE_p16_flip_census.md).

## 7. Correction and definitive reachability (p17 analysis)

The table in section 4 is wrong for several rows. Scanning each handler with
**exact** boundaries (next table target as the end) shows that the magic gate
and the container check often live in a *continuation* block reached after the
initial field checks, not in the handler prologue. Handler `0x08`, for
example, only reaches `xor r13,0xa5a5` at `caba76a4` after its `copyin`.

### The magic gate, restated exactly

`
movzx rNd, word ptr [data + 8]
xor   rN, 0xa5a5
cmp   rNd, 1
ja    bad_arguments            ; EINVAL
mov   rax, [priv + 0x20]       ; per-open flip container
test  rax, rax
je    bad_arguments
mov   rax, [rax + rN*8]        ; slot 0 or slot 1
test  rax, rax
je    bad_arguments
cmp   dword ptr [rax + 0x2dc88], 0
jne   bad_arguments
cmp   dword ptr [rax + 0x2c6a4], 0
jne   bad_arguments
`

`data[8] ^ 0xa5a5` is an **array index**: `data[8]` selects one of the two
pointer slots in the container.

### The container slots are never populated

`cabacc90` (called from `d_open`) allocates the container:

`
kmalloc(0x18) -> rbx
bzero(rbx, 0x18)
[rbx + 0x10] = softc
[rbx + 0x00] = 0
[rbx + 0x08] = 0
[softc + 0x20] = rbx
`

Slots `+0` and `+8` start NULL. A taint scan over the whole `cab8`-`cabc`
region for any store through a register loaded from `[X+0x20]` finds **no
write to either slot**, and a windowed scan of every `copyin`/`copyout` call
finds **no call that takes a container-derived pointer** as source or
destination. Nothing in the driver ever fills the slots.

Consequence: **every magic-gated handler is structurally unreachable.** It can
never pass the `je bad_arguments` after loading the slot. p16 sent zeroed
`data[8]` and got `EINVAL`; sending `data[8]=0xa5a5` would pass the first
two gates and then die at the NULL slot. The 38-command surface is closed.

### What is actually reachable

Only handlers whose *entire* path avoids both the magic gate and the container:

| sub | target | what it does |
|---|---|---|
| `0x18` | `cab96590` | command submit. `copyin` 0x50-byte descriptor from `data[0x10]`; validates cmd type <= 8, index <= 1, count <= 0xf; dispatches through a second table at `caec13dc`. No gate on the path. |
| `0x1a` | `caba7b90` | leaks 0x18 bytes of the global at `ccae3e00` via `copyout`. |
| `0x1d` | `caba73d2` | `copyin` 0x10; switch on first dword (1/2/3); sets global `ccae3ed8` to a value <= 0xff. |
| `0x1e` | `caba7234` | leaks 0x54 bytes of the global `ccae3eb8` via `copyout`. |
| `0x24` | `caba6eea` | **dud.** Its data source `ccafcec0` is only ever zeroed, so the `je` takes the NULL branch and it copies out a zeroed buffer. |

All of these are info leaks of module globals or benign one-byte setters. None
of them dereferences a user pointer as a kernel pointer, and none performs an
unvalidated write. The `0x18` submit path bounds-checks its indices
(`[rbp-0x7c] <= 1`, `[rbp-0x78] <= 0xf`) before indexing the per-engine
tables at `ccae23b0` (stride 0x498).

### Verdict

The `/dev/dce` flip surface is **not** a kernel-escalation vector on 14.04.
Its gated half is dead by construction (slots never written); its reachable
half is info leak and control only.
