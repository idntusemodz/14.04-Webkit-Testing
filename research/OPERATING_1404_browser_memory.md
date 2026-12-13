# OPERATING LIMIT: the browser runs out of memory after enough probe loads

Status: **observed on hardware, 2026-12-13**
Symptom: a full-screen PS4 dialog reading *"There is not enough free system
memory."* with a single `OK` button.

## What it is

It is **not** a kernel panic and **not** a crash of the probe. It is the
browser application reporting that its process cannot get more memory. The
probe page is still alive underneath; the dialog is the browser's own
out-of-memory path.

## Why it happens

`jb-g.js` installs the primitive with promotion off:

```
installWindowP(carrier, { promote: false });
...
mark("PAIR-STATUS", "state=... promoted=... (promotion off: the 137 MB stays pinned)");
```

That 137 MB is the grooming allocation the afterglow primitive needs. With
promotion off it is **never returned** to the system for the life of the
browser process. Every `launch.html` load therefore costs the process ~137 MB
that it will not get back.

The access log had recorded **82** `launch.html` fetches when the dialog
appeared. The exact number of those that shared one browser process is not
recorded, but the shape is clear: this is cumulative, and it is a property of
the chain, not of any individual case.

It also means the failure is **proportional to the number of page loads**, not
to how heavy any one case is. A 20-step sweep costs the same as 20 single runs.

## What it is not

- Not caused by `case=stubs`. That case allocates nothing (it never calls
  `alloc()`), and it is a pure read of the library image.
- Not caused by the AIO, evf, osem or typefuzz cases. Those were all clean on
  earlier loads.
- Not a sign that the console is jailbroken, corrupted or in a bad state. The
  kernel is untouched.

## Recovery

1. Press `OK`.
2. Close the browser application completely (hold PS, then *Close
   Application*), or power the console off and on again.
3. Reload the probe URL.

Nothing is lost: the fuzzer is stateless across page loads, and every case is
safe to re-run.

## Safe operating procedure from now on

- Restart the browser after roughly **5–8** probe loads, not 20.
- Prefer `&case=NAME` over a full numbered sweep when only one case matters.
- When a sweep is genuinely needed, split it: steps 1–5, restart, 6–10,
  restart, 11–15, restart, 16–18.
- If the dialog appears mid-sweep, the steps that already printed
  `[kp] fuzz done step=N` are still valid results — the log on the host has
  them. Only the interrupted step needs repeating.

## Consequence for `case=stubs`

The stub census walks up to `0x200000` bytes of libkernel, which is 131072
`read8` calls. That is not a large allocation, but on a process already short
of memory it is the load that finally fails. So the case is **sliced**:

```
?afterglow=fuzz&case=stubs                  full 0x200000 sweep
?afterglow=fuzz&case=stubs&limit=0x80000    first 512 KB only
?afterglow=fuzz&case=stubs&from=0x80000&limit=0x80000   second slice
```

and it prints progress every `0x40000` bytes:

```
[kp] stubs +0x40000 of 0x200000 hits=57
```

so a scan that is cut short still reports where it got to, and the slices can
be stitched together on the host.

Run the census **first after a fresh browser start**, not last in a sweep.
