/**
 * PS4 WebKit exploit offsets for FW 14.02
 * Extracted by binary analysis of libSceNKWebKit.sprx (70,255,992 bytes)
 * SHA256: 48fa2ace61dfb4598f171fe9420a0b0f5ad965e124921819929838fc84ea16bb
 *
 * ROP gadgets: all VERIFIED against actual 14.02 binary bytes
 * wk_expm1_builtin: best-guess candidate; needs runtime verification
 *
 * FW 13.00 reference (ps4_offsets.js) values are commented for comparison.
 */

var fw_1402 = {
    // --- ROP Gadgets (all verified in 14.02 binary) ---

    // 5f c3 = pop rdi; ret
    // FW 13.00: 0x5c480  (bytes at that offset: 78 48 8b -- WRONG in 14.02 binary)
    wk_POP_RDI_RET:     0x60480,

    // 5e c3 = pop rsi; ret
    // FW 13.00: 0x6e45e  (bytes: 0f 84 31 -- WRONG in 14.02 binary)
    wk_POP_RSI_RET:     0x7245e,

    // 5a c3 = pop rdx; ret
    // FW 13.00: 0x12c5ba (bytes: 24 00 00 -- WRONG in 14.02 binary)
    wk_POP_RDX_RET:     0x1305ba,

    // 58 c3 = pop rax; ret
    // FW 13.00: 0x14e63c (bytes: 83 c0 fe -- WRONG in 14.02 binary)
    wk_POP_RAX_RET:     0x14504,

    // c9 c3 = leave; ret
    // FW 13.00: 0xa0b93  (bytes: 78 00 84 -- WRONG in 14.02 binary)
    wk_LEAVE_RET:       0x1c2f7,

    // 59 c3 = pop rcx; ret
    // FW 13.00: 0x14df87
    wk_POP_RCX_RET:     0x1fade,

    // --- Type confusion target (expm1 built-in) ---
    // Used for ASLR bypass: JIT stores a pointer here in a JS-accessible cell.
    // FW 13.00: 0x2586880 (mid-function in 14.02 binary -- value changed)
    // Best candidate from 14.02 binary analysis:
    //   operationMathIntrinsicExpm1 / mathProtoFuncExpm1 region:
    //   function containing 'expm1' addFunction call starts at 0x1d843c0
    //   xref to 'expm1' string is at 0x1d84d1f (inside this fn at offset +0x95f)
    // TODO: verify at runtime which address JSC exposes via Math.expm1 cell
    wk_expm1_builtin:   0x1d843c0,  // UNVERIFIED — runtime confirmation needed

    // --- Other useful gadgets (alternates) ---
    wk_POP_RDI_RET_alt: 0x6e0bc,    // 2nd hit: 5f c3
    wk_POP_RSI_RET_alt: 0x8ee07,    // 2nd hit: 5e c3
    wk_POP_RDX_RET_alt: 0x1ca742,   // 2nd hit: 5a c3
    wk_POP_RAX_RET_alt: 0x7203c,    // 2nd hit: 58 c3
    wk_LEAVE_RET_alt:   0xc90a8,    // 2nd hit: c9 c3
};

/**
 * How to verify wk_expm1_builtin at runtime on a jailbroken PS4:
 *
 *   // In browser console on jailbroken 14.02:
 *   var f = Math.expm1;
 *   // Spray and leak: get the native code pointer from f's FunctionExecutable
 *   // The leaked pointer minus wk_expm1_builtin gives WebKit base.
 *
 * Binary file info:
 *   Text segment: vaddr=0x0, size=0x3a95e18 (file offset = RVA)
 *   Data segment: vaddr=0x03cbc000
 */
