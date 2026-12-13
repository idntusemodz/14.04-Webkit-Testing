# FINDING — `/dev/dipsw` is not a 14.04 escalation vector

Status: **closed.** Full `cdevsw` + `d_ioctl` audit of the second (and last)
device that opens in the WebKit sandbox. No memory-safety bug exists in it at
any privilege level; the unprivileged surface is four read-only boolean
getters.

Image: `mkv_gen/_scratch/kernel_1404.bin`
(text base `0xffffffffca688000`, RW base `0xffffffffcbba8000`).

---

## 1. The cdevsw

The device is registered under the name string `dipsw_dev`
(VA `0xffffffffcb178926`); the devfs node the sandbox sees is `/dev/dipsw`.

| slot | handler | what it is |
|---|---|---|
| `d_open` | `0xffffffffcacde950` | `xor eax,eax; ret` — **always succeeds** |
| `d_close` | `0xffffffffcacde960` | `xor eax,eax; ret` — no-op |
| `d_read` / `d_write` | `0xffffffffcaa14fd0` | generic **ENODEV** stub |
| `d_mmap` / `d_kqfilter` / `d_mmap_single` / `d_dump` | `0xffffffffcaa14fd0` | generic **ENODEV** stub |
| `d_poll` | `0xffffffffcaa15670` | generic poll trampoline → `ca8939e0` |
| `d_strategy` | `0xffffffffcaa158b0` | generic `buf_strategy` wrapper → `ca91f240` |
| `d_ioctl` | `0xffffffffcacde970` | **the only real entry point** |

So, exactly like `dce`, the entire driver reduces to one ioctl. `open` cannot
fail, so the sandbox can always reach the ioctl.

## 2. The privilege gate

`d_ioctl` prologue:

```
mov rdi, [r8 + 0x130]        ; r8 = td ; [td+0x130] = cred
call caa3b270                ; returns (cred[0x60] >> 0x3e) & 1
test eax, eax
je   unprivileged_dispatch   ; eax == 0
```

`caa3b270` is the same credential predicate the `dce` handlers use:

```
mov rax, [rdi + 0x60]
shr rax, 0x3e
and eax, 1
ret
```

`eax == 0` → the **unprivileged** command set. `eax != 0` → the **privileged**
command set (the `_IO`-style commands with the `0x8002`/`0x8010`/`0xc008`
prefixes).

## 3. Command map

### 3.1 Unprivileged (reachable from the sandbox)

Entry at `cacdea46`. Accepts exactly four commands, all of which **write a
single boolean into the caller's 4-byte data buffer** and return 0:

| cmd | handler | effect |
|---|---|---|
| `0x40048806` | `cacdeba2` | `*(u32*)data = !state()` |
| `0x40048807` | `cacdeb27` | `*(u32*)data = !state()` |
| `0x40088808` | `cacdeb54` | `*(u32*)data+4 = state()` |
| `0x40088809` | `cacdeaa2` | `*(u32*)data+4 = state()` |

`state()` is `ca862590` / `ca862440` (two dip-switch readiness predicates over
the global at `0xffffffffccd504f0`). Every other command returns `EINVAL`
(`0x16`). There is **no write, no pointer, no length, no index** in this set.

### 3.2 Privileged (not reachable from the sandbox)

| cmd | handler | effect | bounded? |
|---|---|---|---|
| `0x80028801` | `cacdde30(idx)` | set bit in global bitmap `0xffffffffccd504d0` | `idx ≤ 0xff` |
| `0x80028802` | `cacddf50(idx)` | set bit in same bitmap | `idx ≤ 0xff` |
| `0xc0088803` | `cacde060(idx)` | read bit from `0xffffffffccd504f0` → `data+4` | `idx ≤ 0xff` |
| `0x80108804` | `cacde0f0` + `copyout` | read NVS block 0x20 B → `*(void**)data` | fixed 0x20 |
| `0x80108805` | `copyin` + `cacde3c0` | write NVS block 0x20 B from `*(void**)data` | fixed 0x20 |
| `0x8010880a` | `cacdece0` + `copyout` | read NVS block 0x20 B | fixed 0x20 |
| `0x20008800` | `cacddd30` | reset globals `0xffffffffccd504d0…` to `~0` | none |
| `0x40048806/07`, `0x40088807/08/09` | as above | boolean getters | none |

### 3.3 Every path is bounded

- The three index commands check `idx ≤ 0xff` **and** use a 0x4b-entry jump
  table (`0xffffffffcb1782c0`, `…83ec`, `…8518`) whose targets are only ever
  two addresses each: the "real work" path (`cacdde7e` / `cacddfa6` /
  `cacde0a8`) for 8 fixed indices, and a bare `ret` (`cacdde3f` /
  `cacddf63` / `cacde0ca`) for the other 67. The non-table path indexes a
  global bitmap by `idx >> 3` (max `0x1f`) — bounded.
- The three NVS commands hard-require `data[8] == 0x20` and copy exactly
  `0x20` bytes. `cacde3c0`'s inversion loop runs a fixed 0x20 iterations.
- The `IOCPARM_LEN` encoded in each command matches the buffer the handler
  touches (2 / 4 / 8 / 0x10 bytes), so the generic ioctl layer cannot be
  tricked into a size mismatch.
- The two `copyout`/`copyin` targets are `*(void**)data` — a *user* pointer,
  and both `copyin` (`0xffffffffca945cb0`) and `copyout` (`0xffffffffca945bc0`)
  range-check it. No kernel pointer is trusted.

## 4. Verdict

`/dev/dipsw` is **not** an escalation vector on 14.04:

- The sandbox-reachable surface is four boolean getters.
- The privileged surface is entirely bounded (fixed sizes, `idx ≤ 0xff`,
  table-driven) with no user-controlled length, index, or trusted pointer.

Even if the WebKit process somehow passed the credential gate, there is no
memory-safety bug to trigger. The device is clean, not merely gated.

This closes the last device that opens in the sandbox. The device surface is
now fully accounted for: `dce` (gated half dead, live half info-leak/control
only — `FINDING_1404_dce_flip.md`) and `dipsw` (this file). `dmem0` is
`EPERM`/`ENODEV`, and every other node is `ENOENT`.
