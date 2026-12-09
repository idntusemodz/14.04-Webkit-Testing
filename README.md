<div align="center">

<img src="logo.png" width="180" alt="iDntUseModz Logo"/>

# 🎮 PS4 Media Player Jailbreak Exploit
### **Made by iDntUseModz** 🔴

> A research exploit targeting **PS4 Firmware 14.04** via the built-in Media Player (`becore.elf`)

[![Status](https://img.shields.io/badge/Status-In%20Development-yellow?style=for-the-badge)](#)
[![Target FW](https://img.shields.io/badge/Target-FW%2014.04-red?style=for-the-badge)](#)
[![Author](https://img.shields.io/badge/Made%20by-iDntUseModz-darkred?style=for-the-badge)](#)

</div>

---

## 🧠 What Is This?

This project exploits an **Out-of-Bounds (OOB) write vulnerability** in the PS4's built-in Media Player application (`BECPLYR` / `becore.elf`).

By crafting a specially made `.mkv` file with **75 Vorbis audio tracks**, we can hijack the media player's internal vtable, redirect code execution, and ultimately achieve **kernel-level access** — enabling a full PS4 jailbreak on **FW 14.04**.

> ⚠️ **For educational and research purposes only.**
> Made by **iDntUseModz** — all original research.

---

## 🔥 How The Exploit Works

```
📄 Malicious .mkv file
        │
        ▼
🎵 75 A_VORBIS tracks parsed by becore.elf
        │
        ▼ OOB write (slot 74 overflows array)
🧱 outer_ctx[+0x308] = track_struct[74]
        │
        ▼ Fake vtable dispatch
📌 vtable[33] → rbx = SPRAY_BASE (our heap spray blob)
        │
        ▼
🎯 vtable[14] = call_rbx gadget in becore.elf
        │
        ▼
💉 Shellcode executes at SPRAY_BASE
        │
        ▼
🔓 mmap → open hen1404.bin → read → kernel exploit
        │
        ▼
👑 GoldHEN 2.4 loaded — PS4 Jailbroken!
```

---

## 📁 Project Structure

| File | Description |
|------|-------------|
| `exploit_gen2.py` | 🔧 Main MKV exploit generator |
| `diag_exploit.py` | 📡 Diagnostic MKV with TCP callback (confirms execution) |
| `kern_exploit_sc.py` | 💣 Kernel exploit shellcode (Afterglow UAF port for FW 14.04) |
| `brute_listener.py` | 🎧 Persistent TCP listener — detects when exploit fires |
| `gen_bruteforce.py` | 🔄 Generates ASLR bruteforce MKV set (128 files) |
| `ps4_offsets_1402.js` | 📐 Verified WebKit ROP gadget offsets for FW 14.02 |
| `brute_diag/` | 📂 64 diagnostic MKVs sweeping becore.elf load addresses |
| `brute_spray/` | 📂 12 MKVs sweeping jemalloc SPRAY_BASE candidates |

---

## ✅ Current Progress

- [x] 🎯 OOB write trigger confirmed (75 Vorbis tracks → vtable hijack)
- [x] 💀 `call rbx` gadget located in `becore.elf` at offset `0xa9ed`
- [x] 🔬 WebKit ROP gadgets verified against real FW 14.02 binary
- [x] 💣 Kernel exploit shellcode written (Afterglow UAF — `BOOTSTRAP_1404`)
- [x] 🐛 Heap spray bug fixed (`blob[0x58]` = `SPRAY_BASE` for vtable[33] dispatch)
- [ ] 🎯 Confirm correct `becore.elf` ASLR base address on FW 14.x
- [ ] 🎯 Confirm correct `SPRAY_BASE` (jemalloc heap base for BECPLYR)
- [ ] ✅ Full end-to-end test on FW 14.04

---

## 🛠️ Requirements

- 🐍 Python 3.8+
- 🎮 PS4 on **FW 14.04** (target) or **FW 14.02** (testing)
- 💾 USB drive (FAT32) with `hen1404.bin` at `/hen1404.bin`
- 🌐 PS4 and PC on same LAN (for TCP diagnostic callback)

---

## 🚀 Usage

### 1️⃣ Generate a single exploit MKV
```bash
python exploit_gen2.py 0x802bc000 exploit.mkv
```
Replace `0x802bc000` with the confirmed `becore.elf` base address.

### 2️⃣ Generate ASLR bruteforce set (128 MKVs)
```bash
python gen_bruteforce.py
```
Outputs to `D:/Jailbreak/brute/`

### 3️⃣ Run the diagnostic listener (PC side)
```bash
python brute_listener.py
```
Listens on port `9091`. When an MKV triggers shellcode, it prints the confirmed base address + diagnostic results.

### 4️⃣ Play MKVs on PS4
Put MKVs on USB → open PS4 Media Player → play files in order until listener gets a callback.

---

## 📡 Exploit Chain Details

### 🔴 Userland Stage
| Component | Value |
|-----------|-------|
| Tracks needed | 75 × `A_VORBIS` |
| OOB offset | `outer_ctx + 0x308` |
| `call_rbx` gadget offset | `becore.elf + 0xa9ed` |
| Vtable slot hijacked | Slot 14 (`+0x70`) |
| Heap spray base | `SPRAY_BASE` (brute-forced) |
| Blob size | `0x1000` bytes |

### 🔴 Kernel Stage (Afterglow UAF)
| Component | Value |
|-----------|-------|
| Bug type | knote UAF (pipe/kqueue) |
| Bootstrap shellcode | `BOOTSTRAP_1404` (142 bytes) |
| Patchset | `patchset-1404.bin` (655 bytes) |
| HEN payload | `hen1404.bin` = GoldHEN 2.4b18.9 |
| HEN load address | `0x926200000` |

---

## 🤝 Contributing

This project is **open to collaboration!** 🙌

If you can help with any of the following, please open an issue or PR:

- 🔍 **Reverse engineering** `becore.elf` on FW 14.04 to confirm gadget offsets
- 🧠 **PS4 jemalloc internals** — finding heap base for FW 14.x BECPLYR process
- 💣 **Kernel exploit** refinement for FW 14.04
- 🧪 **Testing** on a physical FW 14.04 console

---

## ⚡ Technical Background

The PS4 runs **Orbis OS** — a modified FreeBSD 9 (x86-64).

`becore.elf` is the core Media Player engine. It parses Matroska/MKV containers and manages codec state via vtable-dispatched C++ objects. The 75-track OOB write corrupts an adjacent codec context object's vtable pointer, redirecting virtual dispatch into our controlled spray buffer.

Kernel exploitation uses the **Afterglow** knote UAF chain, ported to FW 14.04 with verified MSR/LSTAR offsets.

---

## 📜 Disclaimer

> This project is provided for **educational and security research purposes only.**
> Do not use on hardware you do not own.
> **Made by iDntUseModz** — independent security research.

---

<div align="center">

<img src="logo.png" width="80" alt="iDntUseModz"/>

**Made by iDntUseModz** 🔴 | PS4 Security Research

</div>
