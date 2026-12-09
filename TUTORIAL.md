<div align="center">

<img src="logo.png" width="140" alt="iDntUseModz"/>

# 📖 Setup Tutorial
### **Made by iDntUseModz** 🔴
#### Step-by-step guide to running the PS4 FW 14.04 Media Player Exploit

</div>

---

## 🧰 What You Need Before Starting

| Item | Details |
|------|---------|
| 🎮 **PS4 console** | FW **14.02** (for testing) OR **14.04** (target) |
| 💾 **USB drive** | FAT32 formatted, at least 1GB |
| 💻 **Windows PC** | On the **same Wi-Fi/LAN** as your PS4 |
| 🐍 **Python 3.8+** | [Download here](https://www.python.org/downloads/) |
| 📁 **GoldHEN files** | `hen1404.bin` — place in the **root of your USB** |

> ⚠️ Your PC and PS4 **must be on the same network** for the callback to work!

---

## 🔽 Step 1 — Download The Project

```
1. Go to: https://github.com/idntusemodz/ps4-mediaplayer-jailbreak
2. Click the green "Code" button
3. Click "Download ZIP"
4. Extract the ZIP anywhere on your PC (e.g. Desktop)
```

**OR** if you have Git installed:
```bash
git clone https://github.com/idntusemodz/ps4-mediaplayer-jailbreak.git
cd ps4-mediaplayer-jailbreak
```

---

## 🐍 Step 2 — Install Python

1. 🌐 Go to **https://www.python.org/downloads/**
2. Download **Python 3.11** (or newer)
3. Run the installer
4. ✅ **IMPORTANT** — Check **"Add Python to PATH"** before clicking Install
5. Click **Install Now**

**Verify it worked** — open Command Prompt and type:
```bash
python --version
```
You should see something like `Python 3.11.x` ✅

---

## 💾 Step 3 — Prepare Your USB Drive

```
1. Format your USB drive as FAT32
2. Copy "hen1404.bin" to the ROOT of the USB
   (not inside any folder — right on the drive itself)
3. Your USB should look like:
   
   USB Drive (D:)
   └── hen1404.bin  ✅
```

> 📌 `hen1404.bin` = GoldHEN 2.4b18.9 — this is the actual jailbreak payload

---

## 🔍 Step 4 — Find Your PC's IP Address

You need your PC's local IP address so the PS4 can call back to it.

**On Windows:**
1. Press **Win + R**, type `cmd`, press Enter
2. Type: `ipconfig`
3. Look for **IPv4 Address** under your Wi-Fi adapter
4. It'll look like `192.168.1.xxx` — **write this down!** 📝

---

## ⚙️ Step 5 — Configure the Exploit

Open the project folder and edit **`diag_exploit.py`** in Notepad (or any text editor):

Find this line near the top:
```python
PC_IP = '192.168.1.171'
```

Change `192.168.1.171` to **your PC's IP address** from Step 4:
```python
PC_IP = '192.168.1.XXX'   # ← your actual IP here
```

💾 Save the file.

---

## 🎲 Step 6 — Generate the Bruteforce MKV Files

Open **Command Prompt** in the project folder:

1. Hold **Shift + Right-click** inside the project folder
2. Select **"Open PowerShell window here"** (or Command Prompt)
3. Run:

```bash
python gen_bruteforce.py
```

This creates **64 MKV files** in a `brute_diag\` folder.
Each one tries a different base address for `becore.elf`.

> ⏱️ Takes about 30 seconds to generate all files.

---

## 🎧 Step 7 — Start the Listener (PC Side)

This keeps your PC listening for a signal from the PS4.

In the same Command Prompt window, run:
```bash
python brute_listener.py
```

You should see:
```
[*] brute_listener running on port 9091
[*] Ctrl-C to stop

[~] waiting for attempt 1 (play next MKV now)...
```

✅ **Leave this running** — don't close it!

---

## 💾 Step 8 — Copy MKV Files to USB

1. Open the `brute_diag\` folder that was just generated
2. Copy **all the MKV files** to your USB drive
3. Your USB should now look like:

```
USB Drive (D:)
├── hen1404.bin              ✅
├── diag_000_base80000000.mkv
├── diag_001_base80200000.mkv
├── diag_002_base80400000.mkv
│   ... (64 files total)
└── diag_063_base87e00000.mkv
```

---

## 🎮 Step 9 — Run on PS4

1. 🔌 Plug the USB into your PS4
2. 🏠 Go to the PS4 **Home Screen**
3. Open **Media Player** app
4. Navigate to your USB drive
5. Play `diag_000_base80000000.mkv` first

**Watch your PC screen!**
- If nothing happens after ~45 seconds → play the **next file** (`diag_001...`)
- Keep going in order until your PC shows a hit

---

## 🎯 Step 10 — Reading the Result

When the right file triggers, your PC will show something like:

```
[~] waiting for attempt 7...  CONNECTED from 192.168.1.59

============================================================
  *** HIT on attempt 7 ***
  mmap result : 0x0000000926200000  OK
  open fd     : 3  OK
  read ret    : 293532  OK
  buf[0:16]   : 554889e5...  OK
============================================================

  Likely becore.elf base: 0x80c00000
  Set BASE_ADDR = 0x80c00000 in exploit_gen2.py

[+] SHELLCODE WORKS FULLY — base confirmed, ready to build final exploit
```

📝 **Write down the base address it gives you!**

---

## 🔨 Step 11 — Build the Final Exploit

Now that you have the confirmed base address, generate the **real exploit**:

```bash
python exploit_gen2.py 0x80c00000 final_exploit.mkv
```
*(Replace `0x80c00000` with your actual base address from Step 10)*

Copy `final_exploit.mkv` to your USB drive.

---

## 🔓 Step 12 — Jailbreak!

1. 🎮 On your PS4 FW **14.04** console
2. Open **Media Player**
3. Play **`final_exploit.mkv`**
4. Wait a few seconds...
5. 🎉 **GoldHEN splash screen should appear!**

---

## ❓ Troubleshooting

| Problem | Fix |
|---------|-----|
| 🔴 All MKVs crash Media Player | Normal during bruteforce — keep going in order |
| 🔴 No TCP callback ever | Check PC IP is correct in `diag_exploit.py` and both are on same network |
| 🔴 `python` not found | Re-install Python with "Add to PATH" checked |
| 🔴 `hen1404.bin` not found | Make sure it's in the **root** of the USB, not in a subfolder |
| 🔴 Exploit hits but GoldHEN doesn't load | FW may differ — open an issue on GitHub |
| 🔴 PS4 restarts instead of jailbreaking | Kernel exploit crashed — check the [Issues](https://github.com/idntusemodz/ps4-mediaplayer-jailbreak/issues) page |

---

## 💬 Need Help?

🐛 Open an issue: **https://github.com/idntusemodz/ps4-mediaplayer-jailbreak/issues**

Include:
- Your PS4 firmware version
- Which MKV file number got a callback (or none)
- What your listener output showed

---

<div align="center">

<img src="logo.png" width="80" alt="iDntUseModz"/>

**Made by iDntUseModz** 🔴 | PS4 Security Research

</div>
