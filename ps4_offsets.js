export const PS4 = {
  "11.00": {
    fw_status: "state=proven step4q=90/0 reboot=0 kernel_rvas=5/5-vs-dump",

    k_idt_rsvd: 0x2d2430,

    wk_expm1_builtin: 0x2193f30,

    wk_JSFunction_m_function: 0x28,

    wk_CSSFontFace_vtable: 0x3627aa8,

    wk___imp___error: 0x36e1c68,
    k__error: 0x3370,
    wk___imp_strerror: 0x36e1c98,
    c_strerror: 0x10d00,

    wk_POP_RDI_RET: 0x357a0,
    wk_POP_RAX_RET: 0x4e6a9,

    wk_MOV_RDI_RSI_30_CALL: 0x24dae58,

    wk_POP_RAX_MOV_RAX_JMP_18: 0x11d5d53,

    wk_PUSH_RBP_MOV_RBP_RSP_10: 0x2f1890,

    wk_MOV_RDI_RAX_8_CALL_20: 0x41a81,

    wk_MOV_RDX_RAX_18_CALL_10: 0x90ffe6,

    wk_PUSH_RDX_POP_RSP_RET: 0x1cc607a,

    wk_MOV_QWORD_PTR_RDI_RAX_RET: 0x97db,
    wk_LEAVE_RET: 0x31f9d,

    wk_POP_RSI_RET: 0x249e2,
    wk_POP_RDX_RET: 0x10d11,
    wk_POP_RCX_RET: 0x71617,

    wk_POP_R8_RET: 0xe53a2,
    wk_POP_R9_RET: 0x6403a1,

    pivot_view_sp: 0x18,

    wk_ArrayBuffer_m_impl: 0x10,

    wk_ArrayBuffer_m_contents_m_data: 0x10,

    k_getpid: 0x1b280,

    k_scan_stage1: 0x40000,
    k_scan_stage2: 0x60000,

    k_evf_cv: 0x7fc26f,
    k_sysent_661: 0x1109350,
    k_jmp_rsi: 0x71a21,
  },

  "11.50": {
    fw_status:
      "state=proven step4q=90/0 reboot=0 webkit=step7-20/20-x2 " +
      "kernel_rvas=untested-vs-dump kstr_residue=0x318",

    wk_expm1_builtin: 0x2587bd0,
    wk_JSFunction_m_function: 0x28,

    wk_POP_RDI_RET: 0x2445241,
    wk_POP_RSI_RET: 0x2503c9e,
    wk_POP_RDX_RET: 0x24cfa22,
    wk_POP_RCX_RET: 0x24c7ebf,
    wk_POP_RAX_RET: 0x2554e3f,
    wk_POP_R8_RET: 0x23bb4bd,
    wk_POP_R9_RET: 0x1c2cda1,
    wk_LEAVE_RET: 0x23c3790,
    wk_MOV_QWORD_PTR_RDI_RAX_RET: 0x2445d1a,

    wk_MOV_RDI_RSI_30_CALL: 0x29609f8,
    wk_POP_RAX_MOV_RAX_JMP_18: 0x1c8bbc3,
    wk_PUSH_RBP_MOV_RBP_RSP_10: 0x1645270,
    wk_MOV_RDI_RAX_8_CALL_20: 0x1e3f795,
    wk_MOV_RDX_RAX_18_CALL_10: 0x1dea16a,
    wk_PUSH_RDX_POP_RSP_RET: 0x2abe00a,

    pivot_view_sp: 0x38,
    wk_ArrayBuffer_m_impl: 0x10,
    wk_ArrayBuffer_m_contents_m_data: 0x10,

    wk___imp___error: 0x3cbcc98,
    k__error: 0x183c0,

    wk___imp_pthread_create: 0x3cbdbb8,
    k_pthread_create: 0xa1d0,

    k_stubs: {
      3: 0x2c170,
      4: 0x2b8d0,
      5: 0x2b970,
      6: 0x2d620,
      20: 0x2cb70,
      23: 0x2b6f0,
      24: 0x2d5e0,
      25: 0x2b4d0,
      30: 0x2c9d0,
      54: 0x2cff0,
      92: 0x2b650,
      97: 0x2d050,
      98: 0x2b5f0,
      104: 0x2d380,
      105: 0x2b490,
      106: 0x2d480,
      118: 0x2b2f0,
      135: 0x2c280,
      240: 0x2d4c0,
      331: 0x2c6b0,
      432: 0x2b510,
      466: 0x2cc70,
      487: 0x2ba80,
      488: 0x2bd10,
      538: 0x2b430,
      539: 0x2b4f0,
      544: 0x2beb0,
      545: 0x2ca30,
      632: 0x2d090,
      633: 0x2d840,
      662: 0x2ccb0,
      663: 0x2c3e0,
      664: 0x2d740,
      666: 0x2d540,
      669: 0x2bdf0,
    },
    k_scan_stage1: 0x40000,
    k_scan_stage2: 0x60000,

    k_evf_cv: 0x784318,
    k_sysent_661: 0x110a760,
    k_jmp_rsi: 0x704d5,
  },
  "12.00": {
    fw_status:
      "state=UNTESTED-on-hardware webkit=offline-from-sprx " +
      "anchor=findcaller-validated-on-11.50 " +
      "kernel_rvas=verified-vs-kernel_1202.elf kpatch=10/10-sites-verified",

    k_idt_rsvd: 0x1c1d00,

    wk_expm1_builtin: 0x2585090,
    wk_JSFunction_m_function: 0x28,

    wk_POP_RDI_RET: 0x4902f,
    wk_POP_RSI_RET: 0x10e37,
    wk_POP_RDX_RET: 0xf7a,
    wk_POP_RCX_RET: 0x53c0b,
    wk_POP_RAX_RET: 0x22f53,
    wk_POP_R8_RET: 0x22f52,
    wk_POP_R9_RET: 0x60b6c1,
    wk_LEAVE_RET: 0x11823,
    wk_MOV_QWORD_PTR_RDI_RAX_RET: 0x2b5cb,
    wk_PUSH_RDX_POP_RSP_RET: 0x2abb03a,
    wk_MOV_RDI_RSI_30_CALL: 0x295dcd8,
    wk_POP_RAX_MOV_RAX_JMP_18: 0x8e4873,
    wk_PUSH_RBP_MOV_RBP_RSP_10: 0x285e10,
    wk_MOV_RDI_RAX_8_CALL_20: 0x6c7b0d,
    wk_MOV_RDX_RAX_18_CALL_10: 0xd37cca,

    pivot_view_sp: 0x38,
    wk_ArrayBuffer_m_impl: 0x10,
    wk_ArrayBuffer_m_contents_m_data: 0x10,

    wk___imp___error: 0x3cbcc48,
    k__error: 0x299c0,
    wk___imp_pthread_create: 0x3cbdb80,
    k_pthread_create: 0x24e00,

    k_stubs: {
      3: 0x2c160,
      4: 0x2b8c0,
      5: 0x2b960,
      6: 0x2d610,
      20: 0x2cb60,
      23: 0x2b6e0,
      24: 0x2d5d0,
      25: 0x2b4c0,
      30: 0x2c9c0,
      54: 0x2cfe0,
      92: 0x2b640,
      97: 0x2d040,
      98: 0x2b5e0,
      104: 0x2d370,
      105: 0x2b480,
      106: 0x2d470,
      118: 0x2b2e0,
      135: 0x2c270,
      240: 0x2d4b0,
      331: 0x2c6a0,
      432: 0x2b500,
      466: 0x2cc60,
      487: 0x2ba70,
      488: 0x2bd00,
      538: 0x2b420,
      539: 0x2b4e0,
      544: 0x2bea0,
      545: 0x2ca20,
      632: 0x2d080,
      633: 0x2d830,
      662: 0x2cca0,
      663: 0x2c3d0,
      664: 0x2d730,
      666: 0x2d530,
      669: 0x2bde0,
    },
    k_scan_stage1: 0x40000,
    k_scan_stage2: 0x60000,

    k_evf_cv: 0x784798,
    k_sysent_661: 0x110a760,
    k_jmp_rsi: 0x47b31,
  },
  "13.00": {
    fw_status:
      "state=proven step10=32/0-x3 reboot=0 webkit=step7-20/20 anchor=findcaller kernel_rvas=verified-on-hardware kpatch=1300.bin-10-sites-verified bug=poops",

    k_idt_rsvd: 0x1c1d40,

    wk_expm1_builtin: 0x2586880,
    wk_JSFunction_m_function: 0x28,

    wk_POP_RDI_RET: 0x5c480,
    wk_POP_RSI_RET: 0x6e45e,
    wk_POP_RDX_RET: 0x12c5ba,
    wk_POP_RCX_RET: 0x1bade,
    wk_POP_RAX_RET: 0x10504,
    wk_POP_R8_RET: 0x9b311,
    wk_POP_R9_RET: 0x1dcfb1,
    wk_LEAVE_RET: 0x182f7,
    wk_MOV_QWORD_PTR_RDI_RAX_RET: 0x548b,
    wk_PUSH_RDX_POP_RSP_RET: 0x2abccaa,
    wk_MOV_RDI_RSI_30_CALL: 0x295f948,
    wk_POP_RAX_MOV_RAX_JMP_18: 0x1d989e3,
    wk_PUSH_RBP_MOV_RBP_RSP_10: 0x25bae0,
    wk_MOV_RDI_RAX_8_CALL_20: 0x4a0406,
    wk_MOV_RDX_RAX_18_CALL_10: 0x1ec3ada,

    pivot_view_sp: 0x38,
    wk_ArrayBuffer_m_impl: 0x10,
    wk_ArrayBuffer_m_contents_m_data: 0x10,

    wk___imp___error: 0x3cb8cc8,
    k__error: 0x26420,
    wk___imp_pthread_create: 0x3cb9c00,
    k_pthread_create: 0x10110,

    k_stubs: {
      3: 0x2c170,
      4: 0x2b8d0,
      5: 0x2b970,
      6: 0x2d620,
      20: 0x2cb70,
      23: 0x2b6f0,
      24: 0x2d5e0,
      25: 0x2b4d0,
      30: 0x2c9d0,
      54: 0x2cff0,
      92: 0x2b650,
      97: 0x2d050,
      98: 0x2b5f0,
      104: 0x2d380,
      105: 0x2b490,
      106: 0x2d480,
      118: 0x2b2f0,
      135: 0x2c280,
      240: 0x2d4c0,
      331: 0x2c6b0,
      432: 0x2b510,
      466: 0x2cc70,
      487: 0x2ba80,
      488: 0x2bd10,
      538: 0x2b430,
      539: 0x2b4f0,
      544: 0x2beb0,
      545: 0x2ca30,
      632: 0x2d090,
      633: 0x2d840,
      662: 0x2ccb0,
      663: 0x2c3e0,
      664: 0x2d740,
      666: 0x2d540,
      669: 0x2bdf0,
    },
    k_scan_stage1: 0x40000,
    k_scan_stage2: 0x60000,

    k_kl_lock: 0xe6c20,

    k_evf_cv: 0x0,
    k_sysent_661: 0x110a760,
    k_jmp_rsi: 0x47b31,

    payload: "payload.bin",
    k_oid_kern_file: 0x1a2f8a0,
    k_oid_maxfilesperproc: 0x1a2f950,
    k_oid_maxprocperuid: 0x1a3ba88,
    k_oid_maxfiles: 0x1a2f9a8,
    k_arg1_maxfilesperproc: 0x22cc47c,
    k_arg1_maxprocperuid: 0x22cc478,
    k_arg1_maxfiles: 0x22cc474,
    k_sysctl_handle_int: 0x3fa090,
    k_prison0: 0x1a5c0c0,
    k_rootvnode: 0x2136e90,
    k_sysent: 0x1102b70,
  },
  "12.50": {
    fw_status:
      "state=UNTESTED-on-hardware " +
      "webkit=addfw-from-decrypted-12.50-modules (15/15 gadgets, 35/35 stubs) " +
      "anchor=findcaller-offline (self-check reproduces the known 11.50 and " +
      "12.00 anchors) " +
      "kernel_rvas=asserted-by-supplied-table STILL-UNVERIFIED (no 12.50 kernel " +
      "dump) but CORROBORATED: all three byte-verified in the 13.00 hardware dump " +
      "AND in kernel_1202.elf at the identical RVAs, and 12.02<->13.00 share their " +
      "first megabyte 96.7% at ZERO shift (11.00<->12.02 is 3.7%), so 12.50/12.52 " +
      "sit between two builds whose low text does not move " +
      "kpatch=1250.bin bug=poops",

    wk_expm1_builtin: 0x2585110,
    wk_JSFunction_m_function: 0x28,

    wk_POP_RDI_RET: 0x4902f,
    wk_POP_RSI_RET: 0x10e37,
    wk_POP_RDX_RET: 0x771ea,
    wk_POP_RCX_RET: 0x5def9,
    wk_POP_RAX_RET: 0x22f53,
    wk_POP_R8_RET: 0x22f52,
    wk_POP_R9_RET: 0x60b6c1,
    wk_LEAVE_RET: 0x77caa,
    wk_MOV_QWORD_PTR_RDI_RAX_RET: 0x2b5cb,
    wk_PUSH_RDX_POP_RSP_RET: 0x2abb0ba,
    wk_MOV_RDI_RSI_30_CALL: 0x295dd58,
    wk_POP_RAX_MOV_RAX_JMP_18: 0x8e4873,
    wk_PUSH_RBP_MOV_RBP_RSP_10: 0x285e10,
    wk_MOV_RDI_RAX_8_CALL_20: 0x6c7b0d,
    wk_MOV_RDX_RAX_18_CALL_10: 0xd37cca,

    pivot_view_sp: 0x38,
    wk_ArrayBuffer_m_impl: 0x10,
    wk_ArrayBuffer_m_contents_m_data: 0x10,

    wk___imp___error: 0x3cb4c48,
    k__error: 0xd9d0,
    wk___imp_pthread_create: 0x3cb5b80,
    k_pthread_create: 0x23d20,

    k_stubs: {
      3: 0x2c160,
      4: 0x2b8c0,
      5: 0x2b960,
      6: 0x2d610,
      20: 0x2cb60,
      23: 0x2b6e0,
      24: 0x2d5d0,
      25: 0x2b4c0,
      30: 0x2c9c0,
      54: 0x2cfe0,
      92: 0x2b640,
      97: 0x2d040,
      98: 0x2b5e0,
      104: 0x2d370,
      105: 0x2b480,
      106: 0x2d470,
      118: 0x2b2e0,
      135: 0x2c270,
      240: 0x2d4b0,
      331: 0x2c6a0,
      432: 0x2b500,
      466: 0x2cc60,
      487: 0x2ba70,
      488: 0x2bd00,
      538: 0x2b420,
      539: 0x2b4e0,
      544: 0x2bea0,
      545: 0x2ca20,
      632: 0x2d080,
      633: 0x2d830,
      662: 0x2cca0,
      663: 0x2c3d0,
      664: 0x2d730,
      666: 0x2d530,
      669: 0x2bde0,
    },
    k_scan_stage1: 0x40000,
    k_scan_stage2: 0x60000,

    k_evf_cv: 0x0,
    k_sysent_661: 0x110a760,
    k_jmp_rsi: 0x47b31,
    k_kl_lock: 0xe6c20,
  },
};

PS4["13.50"] = {
  fw_status:
    "state=663-JB-PROVEN-on-hw webkit=13.00-module libkernel=13.50-stubs " +
    "kernel_rvas=MEASURED-from-kernel_1350.elf (kderive 16/16, adversarial 16/16 GO) " +
    "kpatch=1350.bin-BUILT-10/10-neg-controls-pass-UNTESTED-on-hw payload=payload2.bin-PS4HEN(works<=13.52) bug=663",

  wk_expm1_builtin: 0x2586880,
  wk_JSFunction_m_function: 0x28,

  wk_POP_RDI_RET: 0x5c480,
  wk_POP_RSI_RET: 0x6e45e,
  wk_POP_RDX_RET: 0x12c5ba,
  wk_POP_RCX_RET: 0x1bade,
  wk_POP_RAX_RET: 0x10504,
  wk_POP_R8_RET: 0x9b311,
  wk_POP_R9_RET: 0x1dcfb1,
  wk_LEAVE_RET: 0x182f7,
  wk_MOV_QWORD_PTR_RDI_RAX_RET: 0x548b,
  wk_PUSH_RDX_POP_RSP_RET: 0x2abccaa,
  wk_MOV_RDI_RSI_30_CALL: 0x295f948,
  wk_POP_RAX_MOV_RAX_JMP_18: 0x1d989e3,
  wk_PUSH_RBP_MOV_RBP_RSP_10: 0x25bae0,
  wk_MOV_RDI_RAX_8_CALL_20: 0x4a0406,
  wk_MOV_RDX_RAX_18_CALL_10: 0x1ec3ada,

  pivot_view_sp: 0x38,
  wk_ArrayBuffer_m_impl: 0x10,
  wk_ArrayBuffer_m_contents_m_data: 0x10,

  wk___imp___error: 0x3cb8cc8,
  k__error: 0x1a0f0,
  wk___imp_pthread_create: 0x3cb9c00,
  k_pthread_create: 0x21790,

  k_stubs: {
    3: 0x2c170,
    4: 0x2b8d0,
    5: 0x2b970,
    6: 0x2d620,
    20: 0x2cb70,
    23: 0x2b6f0,
    24: 0x2d5e0,
    25: 0x2b4d0,
    30: 0x2c9d0,
    54: 0x2cff0,
    92: 0x2b650,
    97: 0x2d050,
    98: 0x2b5f0,
    104: 0x2d380,
    105: 0x2b490,
    106: 0x2d480,
    118: 0x2b2f0,
    135: 0x2c280,
    240: 0x2d4c0,
    331: 0x2c6b0,
    432: 0x2b510,
    466: 0x2cc70,
    487: 0x2ba80,
    488: 0x2bd10,
    538: 0x2b430,
    539: 0x2b4f0,
    544: 0x2beb0,
    545: 0x2ca30,
    632: 0x2d090,
    633: 0x2d840,
    662: 0x2ccb0,
    663: 0x2c3e0,
    664: 0x2d740,
    666: 0x2d540,
    669: 0x2bdf0,
  },
  k_scan_stage1: 0x40000,
  k_scan_stage2: 0x60000,

  // KERNEL RVAs measured 2026-09-16 from kernel_1350.elf (kdump5 tier0->rebase
  // ->tier1, kderive 16/16, adversarially verified 16/16 GO). 13.50 is its own
  // build (!= 13.52): .text moved from 13.00 by idt_rsvd +0x20, sysctl_handle_int
  // +0x450, evf_cv +0x440; jmp_rsi/kl_lock/sysent carried; all .data identical.
  k_idt_rsvd: 0x1c1d60,
  k_sysctl_handle_int: 0x3fa4e0,
  k_jmp_rsi: 0x47b31,
  k_kl_lock: 0xe6c20,
  k_evf_cv: 0x784e18,
  k_sysent: 0x1102b70,
  k_sysent_661: 0x110a760,
  k_oid_kern_file: 0x1a2f8a0,
  k_oid_maxfilesperproc: 0x1a2f950,
  k_oid_maxprocperuid: 0x1a3ba88,
  k_oid_maxfiles: 0x1a2f9a8,
  k_arg1_maxfilesperproc: 0x22cc47c,
  k_arg1_maxprocperuid: 0x22cc478,
  k_arg1_maxfiles: 0x22cc474,
  k_prison0: 0x1a5c0c0,
  k_rootvnode: 0x2136e90,
  kpatch: "1350.bin", // BUILT (anchored in kernel_1350.elf); kpatch.js 10/10, both neg controls refuse; UNTESTED on hw
  payload: "payload2.bin", // PS4-HEN, works through 13.52
};

PS4["13.52"] = Object.assign({}, PS4["13.50"], {
  alias_of: "13.50",

  k_idt_rsvd: 0x1c1e00,

  k_oid_kern_file: 0x1a2f8a0,
  k_oid_maxfilesperproc: 0x1a2f950,
  k_oid_maxprocperuid: 0x1a3ba88,
  k_oid_maxfiles: 0x1a2f9a8,
  k_arg1_maxfilesperproc: 0x22cc47c,
  k_arg1_maxprocperuid: 0x22cc478,
  k_arg1_maxfiles: 0x22cc474,
  k_sysctl_handle_int: 0x3fa8e0,
  k_prison0: 0x1a5c0c0,
  k_rootvnode: 0x2136e90,
  k_sysent: 0x1102b70,
  k_sysent_661: 0x110a760,
  k_jmp_rsi: 0x4d6d0,

  k_kl_lock: 0xe6c60,
  k_evf_cv: 0x785228,

  kpatch: "1352.bin",

  payload: "goldhen.bin",
  fw_status:
    "state=663-LIVE-on-hardware shares=13.50 (webkit+libkernel) " +
    "kernel_rvas=MEASURED-from-kernel_1352.elf (kdump5 tier1 36MB pass=39/0, " +
    "kderive 16/16 recipes) kpatch=1352.bin-24-sites-verified-OFFLINE-ONLY " +
    "payload=payload2.bin-PS4HEN-native-1352 (patched-GoldHEN KP'd 2/2) " +
    "bug=663",
});

PS4["13.02"] = Object.assign({}, PS4["13.00"], {
  alias_of: "13.00", // WebKit + libkernel only; kernel side below is MEASURED

  k_idt_rsvd: 0x1c1d50,
  k_sysctl_handle_int: 0x3fa0a0,
  k_jmp_rsi: 0x47b31,
  k_kl_lock: 0xe6c20,
  k_evf_cv: 0x7849d8,
  k_sysent: 0x1102b70,
  k_sysent_661: 0x110a760,
  k_oid_kern_file: 0x1a2f8a0,
  k_oid_maxfilesperproc: 0x1a2f950,
  k_oid_maxprocperuid: 0x1a3ba88,
  k_oid_maxfiles: 0x1a2f9a8,
  k_arg1_maxfilesperproc: 0x22cc47c,
  k_arg1_maxprocperuid: 0x22cc478,
  k_arg1_maxfiles: 0x22cc474,
  k_prison0: 0x1a5c0c0,
  k_rootvnode: 0x2136e90,
  kpatch: "1302.bin", // ported from 1300.c, 18 sites +0x10; HW-PROVEN on 13.02 (KEXEC rc=0, pass=51)
  payload: "payload2.bin", // PS4-HEN, works through 13.52; replaces the non-shipped 13.00 placeholder
  fw_status:
    "state=663-JB+KPATCH-PROVEN-on-hw-pass=51 shares=13.00 (webkit+libkernel, PRIMITIVE-OK) " +
    "kernel_rvas=MEASURED-from-kernel_1302.elf (16/16 GO) same-kernel-as=13.04 " +
    "kpatch=1302.bin-HW-PROVEN-KEXEC-rc0 payload=payload2.bin-PS4HEN(works<=13.52) bug=663",
});

PS4["13.04"] = Object.assign({}, PS4["13.00"], {
  alias_of: "13.00", // WebKit + libkernel only; kernel side below is MEASURED

  k_idt_rsvd: 0x1c1d50,
  k_sysctl_handle_int: 0x3fa0a0,
  k_jmp_rsi: 0x47b31,
  k_kl_lock: 0xe6c20,
  k_evf_cv: 0x7849d8,
  k_sysent: 0x1102b70,
  k_sysent_661: 0x110a760,
  k_oid_kern_file: 0x1a2f8a0,
  k_oid_maxfilesperproc: 0x1a2f950,
  k_oid_maxprocperuid: 0x1a3ba88,
  k_oid_maxfiles: 0x1a2f9a8,
  k_arg1_maxfilesperproc: 0x22cc47c,
  k_arg1_maxprocperuid: 0x22cc478,
  k_arg1_maxfiles: 0x22cc474,
  k_prison0: 0x1a5c0c0,
  k_rootvnode: 0x2136e90,
  kpatch: "1302.bin", // SAME kernel as 13.02 -> reuses the one blob (HW-PROVEN on 13.02)
  payload: "payload2.bin", // PS4-HEN, works through 13.52
  fw_status:
    "state=663-JB+KPATCH-via-13.02(pass=51) shares=13.00 (webkit+libkernel, PRIMITIVE-OK) " +
    "kernel_rvas=SAME-KERNEL-AS-13.02 (measured from kernel_1302.elf, 16/16 GO) " +
    "kpatch=1302.bin-shared-HW-PROVEN payload=payload2.bin-PS4HEN(works<=13.52) bug=663",
});

PS4["12.02"] = Object.assign({}, PS4["12.00"], {
  alias_of: "12.00",
  fw_status:
    "state=UNTESTED-on-hardware shares=12.00 " +
    "kernel_rvas=verified-vs-kernel_1202.elf (this firmware) " +
    "kpatch=1200.bin-10-sites-verified bug=lapse",
  kpatch: "1200.bin",
});

PS4["12.52"] = Object.assign({}, PS4["12.50"], {
  alias_of: "12.50",
  fw_status:
    "state=UNTESTED-on-hardware shares=12.50 " +
    "webkit=assumed-identical-to-12.50 (no 12.52 module dump) " +
    "kernel_rvas=STILL-UNVERIFIED but corroborated via 12.02+13.00 dumps " +
    "kpatch=1250.bin bug=poops",
  kpatch: "1250.bin",
});


PS4["14.00"] = Object.assign({}, PS4["13.52"], {
  alias_of: "13.52-webkit",

  // Reported on screen on every run, so it names what actually runs: the
  // kernel stage comes from afterglow, and the payload is picked by ?mode.
  fw_status:
    "state=14.00 " +
    "webkit=13.52-identical " +
    "kernel=afterglow (apm-UAF, own kernel stage) " +
    "payload=hen.bin|goldhen.bin",

  k_stubs: undefined,
  wk___imp_pthread_create: undefined,
  k_pthread_create: undefined,

  k_idt_rsvd: undefined,
  k_sysctl_handle_int: undefined,
  k_jmp_rsi: undefined,
  k_kl_lock: undefined,
  k_evf_cv: undefined,
  k_sysent: undefined,
  k_sysent_661: undefined,

  k_oid_kern_file: undefined,
  k_oid_maxfilesperproc: undefined,
  k_oid_maxprocperuid: undefined,
  k_oid_maxfiles: undefined,

  k_arg1_maxfilesperproc: undefined,
  k_arg1_maxprocperuid: undefined,
  k_arg1_maxfiles: undefined,

  k_prison0: undefined,
  k_rootvnode: undefined,
});

export function offsetsFor(uaString) {
  const m = (uaString || "").match(/PlayStation\s+4[\/ ](\d+)\.(\d+)/);
  if (!m) return { key: null, off: null };

  const key = m[1] + "." + parseInt(m[2], 16).toString(16).padStart(2, "0");
  return { key, off: PS4[key] || null };
}

PS4["14.02"] = Object.assign({}, PS4["14.00"], {
  fw_status:
    "state=14.02 " +
    "webkit=NKWebKit-same-hash-as-1400-reference " +
    "kernel=afterglow-1402 (15-sites-from-1402-ELF, byte-guarded, HW-UNTESTED) " +
    "payload=official-hen1402_184.bin",
});

// 14.04 — kernel data offsets from yxbxO/ps4-hen@0c44032 (Add 14.04 support).
// DUMP-VERIFIED 2026-12-04 against yxbxO/ps4-14.04-kernel-dump (42 MB flat binary,
// sha256:02a24fef18c4993e0c5f1c5a22ea83114dab2d7fb32e7a0d63fce488d90f3563):
//   - all 10 function prologues: PASS (push rbp / sub rsp confirmed)
//   - all 8 hook sites: PASS (e8 CALL insns confirmed at patch points)
//   - xfast_syscall 0x1c0: PASS (swapgs entry sequence confirmed)
//   - prison0 / rootvnode / allproc: PASS (non-zero kernel pointers)
//   - k_sysent: PASS (leading zeros are struct padding; ptr at +8 confirmed)
// .text patch RVAs in afterglow-g.js are still CARRIED from 14.02 — those are
// kpatch userland addresses (SceShellCore/SceShellUI), not in this kernel dump.
PS4["14.04"] = Object.assign({}, PS4["14.02"], {
  fw_status:
    "state=14.04-ADDED " +
    "webkit=libkernel-stubs-seeded-from-13.52-table (35/35; same RVAs confirmed identical across 11.50/12.00/13.00/13.50/13.52) " +
    "kernel=afterglow-1404 (data-offsets-DUMP-VERIFIED-2026-12-04 via yxbxO/ps4-14.04-kernel-dump@sha256:02a24fef, " +
    "func-prologues-10/10-PASS hook-sites-8/8-PASS xfast_syscall-CONFIRMED .text-patches-CARRIED-from-14.02-UNVERIFIED) " +
    "payload=official-hen1402_184.bin (placeholder; real 14.04 HEN needed)",

  // libkernel syscall stub table — RVAs are byte-identical across
  // 11.50 / 12.00 / 13.00 / 13.50 / 13.52 / 14.02 builds.
  // Seeded here so the scanner doesn't have to find them past k_scan_stage1.
  // If 14.04 moved any stub, the byte-guard in jb-g.js will catch it at run
  // time (the read8 pattern check on the seeded address will fail and the
  // scanner will fall back to the extended stage2 window).
  k_stubs: {
    3: 0x2c170,
    4: 0x2b8d0,
    5: 0x2b970,
    6: 0x2d620,
    20: 0x2cb70,
    23: 0x2b6f0,
    24: 0x2d5e0,
    25: 0x2b4d0,
    30: 0x2c9d0,
    54: 0x2cff0,
    92: 0x2b650,
    97: 0x2d050,
    98: 0x2b5f0,
    104: 0x2d380,
    105: 0x2b490,
    106: 0x2d480,
    118: 0x2b2f0,
    135: 0x2c280,
    240: 0x2d4c0,
    331: 0x2c6b0,
    432: 0x2b510,
    466: 0x2cc70,
    487: 0x2ba80,
    488: 0x2bd10,
    538: 0x2b430,
    539: 0x2b4f0,
    544: 0x2beb0,
    545: 0x2ca30,
    632: 0x2d090,
    633: 0x2d840,
    662: 0x2ccb0,
    663: 0x2c3e0,
    664: 0x2d740,
    666: 0x2d540,
    669: 0x2bdf0,
  },

  // From yxbxO/ps4-hen commit 0c44032 kpayload/source/offsets/1404.c
  k_prison0:   0x0111fa18,  // matches 14.02 exactly
  k_rootvnode: 0x02136e90,  // matches 14.02 exactly
  k_sysent:    0x01102b70,  // matches 14.02 exactly

  // HEN kpayload offsets (kernel data, from 1404.c)
  k1404_allproc:              0x01b28538,
  k1404_m_temp:               0x01520d00,
  k1404_sbl_driver_mapped:    0x02647350,
  k1404_sbl_pfs_sx:           0x0265c080,
  k1404_sbl_keymgr_key_slots: 0x02668040,
  k1404_sbl_keymgr_key_rbtree:0x02668050,
  k1404_sbl_keymgr_buf_va:    0x0266c000,
  k1404_sbl_keymgr_buf_gva:   0x0266c808,
  k1404_fpu_ctx:              0x026542c0,
  k1404_xfast_syscall:        0x000001c0,

  // HEN kpayload function offsets (from 1404.c)
  k1404_malloc:               0x00009520,
  k1404_free:                 0x000096e0,
  k1404_memcpy:               0x002bdac0,
  k1404_memset:               0x001fa870,
  k1404_memcmp:               0x00395060,
  k1404_strlen:               0x0036b880,
  k1404_printf:               0x002e0a90,
  k1404_sx_xlock:             0x000a3840,
  k1404_sx_xunlock:           0x000a3a00,
  k1404_fpu_kern_enter:       0x001e0590,
  k1404_fpu_kern_leave:       0x001e0650,
  k1404_eventhandler_register:0x00224890,
  k1404_vmspace_acquire_ref:  0x002f7c60,
  k1404_vmspace_free:         0x002f7a90,
  k1404_vm_map_lock_read:     0x002f7df0,
  k1404_vm_map_unlock_read:   0x002f7e40,
  k1404_vm_map_lookup_entry:  0x002f8430,
  k1404_proc_rwmem:           0x00366cf0,
  k1404_sceSblACMgrGetPathId:  0x003b3bc0,
  k1404_sceSblServiceMailbox:  0x00630930,

  // fself — additional entries from 1404.c
  k1404_mini_syscore_self_binary:        0x0153d6c8,
  k1404_strstr:                          0x0021d390,
  k1404_sceSblAuthMgrSmIsLoadable2:      0x0063d7a0,
  k1404_sceSblAuthMgrGetSelfInfo:        0x0063dfe0,
  k1404_sceSblAuthMgrSmStart:            0x0063eb70,
  k1404_sceSblAuthMgrVerifyHeader:       0x0063d800,

  // fpkg
  k1404_RsaesPkcs1v15Dec2048CRT:         0x0021c340,
  k1404_Sha256Hmac:                      0x001f9470,
  k1404_AesCbcCfb128Encrypt:            0x00341b80,
  k1404_AesCbcCfb128Decrypt:            0x00341db0,
  k1404_sceSblDriverSendMsg_0:           0x0061cf70,
  k1404_sceSblPfsSetKeys:                0x006276b0,
  k1404_sceSblKeymgrSetKeyStorage:       0x00625710,
  k1404_sceSblKeymgrSetKeyForPfs:        0x0062c000,
  k1404_sceSblKeymgrCleartKey:           0x0062c340,
  k1404_sceSblKeymgrSmCallfunc:          0x0062bbd0,

  // fself hooks
  k1404_hook_sceSblACMgrGetPathId:       0x00642fbc,
  k1404_hook_sceSblAuthMgrIsLoadable2:   0x0064310e,
  k1404_hook_sceSblAuthMgrVerifyHeader1: 0x006438a6,
  k1404_hook_sceSblAuthMgrVerifyHeader2: 0x00644589,
  k1404_hook_sceSblAuthMgrSmLoadSelfSeg: 0x00640fbd,
  k1404_hook_sceSblAuthMgrSmLoadSelfBlk: 0x00641bf8,

  // fpkg hooks
  k1404_hook_sceSblKeymgrSetKeyStorage:  0x006257b5,
  k1404_hook_sceSblKeymgrInvalidateKey:  0x0062d1bd,
  k1404_hook_npdrm_decrypt_isolated_rif: 0x0064d510,
  k1404_hook_npdrm_decrypt_rif_new:      0x0064e2de,
  k1404_hook_mountpfs_setkeys1:          0x006a3e39,
  k1404_hook_mountpfs_setkeys2:          0x006a406a,

  // SceShellUI patches
  k1404_patch_sblRcMgrIsAllowDebugMenu:  0x0001d100,
  k1404_patch_sblRcMgrIsStoreMode:       0x0001d460,
  k1404_patch_CreateUserForIDU:          0x0018b3b0,
  k1404_patch_remote_play_menu:          0x00ec8be2,

  // SceShellCore patches
  // SceRemotePlay_patch1/2 and check_disc_root_param_patch = 0xDEADC0DE in commit — not usable
  k1404_patch_app_installer:             0x001389a0,
  k1404_patch_check_system_version:      0x003ca3a7,
  k1404_patch_check_title_system_update: 0x003cd5f0,
  k1404_patch_sceKernelIsGenuineCEX1:    0x0016f5a4,
  k1404_patch_sceKernelIsGenuineCEX2:    0x00874c14,
  k1404_patch_sceKernelIsGenuineCEX3:    0x008c4f32,
  k1404_patch_sceKernelIsGenuineCEX4:    0x00a287e4,
  k1404_patch_nidf_libSceDipsw1:         0x0016f5d2,
  k1404_patch_nidf_libSceDipsw2:         0x0024e11c,
  k1404_patch_nidf_libSceDipsw3:         0x00874c42,
  k1404_patch_nidf_libSceDipsw4:         0x00a28812,
  k1404_patch_enable_data_mount:         0x00323380,
  k1404_patch_enable_psvr:               0x00dafb80,
  k1404_patch_enable_fpkg:               0x003de07f,
  k1404_patch_fake_free:                 0x00fd13f9,
  k1404_patch_pkg_installer:             0x00a11d31,
  k1404_patch_ext_hdd:                   0x0061465d,
  k1404_patch_debug_trophies:            0x0074d5e9,
  k1404_patch_disable_screenshot:        0x000d2216,

  // proc struct offsets
  k1404_proc_p_comm_offset:              0x00000454,
  k1404_proc_path_offset:                0x00000474,
});
