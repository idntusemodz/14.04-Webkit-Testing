# DECISIVE FINDING — there is NO public kernel bug to port to 14.04

## The complete public kernel-bug list (psdevwiki "Vulnerabilities", archived 2026-07-10)
Every kernel (Ring-0) vulnerability the scene has ever published, with its
upper firmware bound (= the last FW it works on):

| # | Bug | Last FW |
|---|-----|---------|
| 7.1 | exFAT integer overflow (exFAThax v2) | <= 13.50 (DoS only) |
| 7.2 | Double fdrop via sys_netcontrol | <= 13.00 |
| 7.3 | udf_readlink inf_len | <= ?13.00? |
| 7.4 | pfs_readdir filename overflow | <= 12.52 |
| 7.5 | aio_multi_delete double free | 5.00-12.02 |
| 7.6 | bnet_netevent_set_queue double fdrop | <= 11.52 |
| 7.7 | spp remote (kern R/W) | <= 11.00 |
| 7.8 | PPPoE remote overflow (CVE-2022-29867) | <= 9.00 |
| 7.9 | exFAT heap overflow (CVE-2022-3349) | <= 9.00 |
| 7.10 | IP6_EXTHDR_CHECK double free (CVE-2020-9892) | <= 7.55 |
| 7.11 | IPV6_2292PKTOPTIONS UaF (CVE-2020-7457) | <= 7.02 |
| 7.12/7.13 | BPF race double free / UaF | <= 5.07 / 4.55 |
| 7.14/7.15 | getcontext / thr_get_ucontext info leak | <= 6.00 / 4.07 |
| 7.16 | NamedObj type confusion | <= 4.05 |
| 7.19/7.20 | dlclose overflow / BadIRET | <= 1.76 |
| 7.17/7.18/7.22 | kernel .symtab leaks | <= 3.15 / 2.04 / 1.02 |

**Highest ceiling is 13.50 (and that one is only a DoS).** No public kernel
bug reaches 14.00, 14.02, or 14.04.

## Newer bugs (post-snapshot, Nov 2026)
- **afterglow / APM UaF** — works 9.00-14.02; **patched in 14.04** (apm_clone
  handler deleted). This is the ONLY public 14.02 kernel bug.
- **prolapse / AIO** — works 5.00-14.00; **patched since 14.02** (/dev/dce).
- **dynlib race** — works <= 14.00; **patched since 14.02**.

## Why this kills the "port an existing bug" strategy
1. Our own kernel diff proved 14.04 == 14.02 byte-for-byte except the
   `apm_clone` handler removal.
2. So the ONLY kernel bug that could differ between 14.02 and 14.04 is the
   apm one — and it is exactly the one Sony removed.
3. Every other public kernel bug is patched at or before 13.50, i.e. it does
   NOT work on 14.02 either, therefore it does NOT work on 14.04.
4. Conclusion: **there is no public kernel bug that works on 14.04, and none to
   port.** 14.02 itself only works because well0nez found a *brand-new* bug
   (afterglow) in Nov 2026.

## What the private 14.04 jailbreak actually is
- SaudiDos and mansoor0x each report a **freshly discovered** 14.04 kernel
  vulnerability (mansoor0x, ~9 Dec: "There is a vulnerability in version 14.04,
  but I will not be publishing anything regarding it").
- Because 14.04 == 14.02, that fresh bug also exists in 14.02; the public scene
  simply never found it. It is NOT a port of anything public.
- SaudiDos will only release "when Sony patches the kex bug and stops PSN".

## Therefore a 14.04 jailbreak requires ONE of:
- **(A) Original kernel-vuln research** — find a new bug reachable from our
  working WebKit userland (libkernel_web syscall/device surface). Long odds,
  but it is exactly what the two researchers did.
- **(B) A richer userland/kernel attack surface first** — e.g. PS2emu
  (mast1c0re) gives libkernel_sys with `nmount` etc., a much larger kernel
  surface than libkernel_web. Still needs a bug, but a bigger net. Requires a
  PS2onPS4 game (Okage Shadow King / Star Wars Racer Revenge).
- **(C) Wait** for SaudiDos's conditional release.

No amount of "address-delta porting" produces a 14.04 jailbreak, because there
is no matching public bug to port.
