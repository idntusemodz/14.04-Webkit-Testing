# 14.04 WebKit Testing

> PlayStation 4 firmware 14.04 jailbreak — WebKit RCE + kernel r/w chain (testing build)

**Live host:** https://idntusemodz.github.io/14.04-Webkit-Testing/

---

## Status

| Stage | Status |
|---|---|
| WebKit UAF (Math.expm1) | PASS |
| Kernel read primitive | PASS |
| Kernel patch preflight (15/15) | PASS |
| dipsw spray / UAF | in progress |
| uid 0 + RWX mmap | pending |

---

## Supported firmware

| Firmware | Support |
|---|---|
| 14.04 | primary target |
| 14.02 | fallback (offsets included) |

---

## Usage

### Self-host

Requirements: Python 3.10+

```
python server.py 8080
```

Navigate the PS4 browser to the printed URL.  
Set `CF_TUNNEL` env var to expose via Cloudflare tunnel:

```
set CF_TUNNEL=https://your-tunnel.trycloudflare.com
python server.py 8080
```

### GitHub Pages

Navigate PS4 browser to:

```
https://idntusemodz.github.io/14.04-Webkit-Testing/
```

---

## Files

| File | Purpose |
|---|---|
| `afterglow-g.js` | Main exploit chain (WebKit → kernel r/w) |
| `core.js` | WebKit exploit primitives |
| `jb-g.js` | Jailbreak payload dispatcher |
| `sp_hx_krw.js` | Kernel r/w via spray |
| `sp_hx_tables.js` | Spray tables |
| `ps4_offsets.js` | Firmware offset tables |
| `patchset.bin` | Kernel patch blob |
| `hen1402_184.bin` | HEN payload (14.02 fallback) |
| `server.py` | Exploit HTTP host |

---

## Credits

- Afterglow exploit chain — well0nez  
- Kernel offset research — yxbxO  
- 14.04 port — iDntUseModz / PhantomHEN  

---

## Disclaimer

For educational and research purposes only. Use on hardware you own.
