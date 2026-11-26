.text
.balign 16

// Darwin admission also covers native->guest entry without ThreadInit. The
// native policy caches successful admission in native TLS; one syscall/thread.
// Gate 0 skips the call. x16/x17 are dispatcher scratch; preserve guest argument
// registers, all caller-clobbered SIMD, FPCR/FPSR, NZCV, LR and the original (possibly
// 8-byte-aligned) guest SP before invoking the ARM64EC->unix trampoline.
.macro macrunner_hwtso_enter
#ifdef FEX_WINE_DARWIN
  adrp x16, MacRunnerHardwareTSOMode
  ldr w16, [x16, :lo12:MacRunnerHardwareTSOMode]
  cbz w16, .Lhwtso_done\@
  ldr x16, [x18, #0x1788]
  ldr x16, [x16, #0x38] // EmulatorData[1]: owning FEX thread record
  cbz x16, .Lhwtso_slow\@
  adrp x17, MacRunnerFrontendPtrOffset
  ldr x17, [x17, :lo12:MacRunnerFrontendPtrOffset]
  ldr x16, [x16, x17]
  cbz x16, .Lhwtso_slow\@
  ldr x16, [x16] // FrontendThreadData::HardwareTSOIdentity (offset 0)
  cbz x16, .Lhwtso_slow\@
  mrs x17, tpidrro_el0
  and x17, x17, #-8
  eor x16, x16, x17
  cbz x16, .Lhwtso_done\@
.Lhwtso_slow\@:
  mov x16, sp
  and x17, x16, #-16
  mov sp, x17
  sub sp, sp, #688
  mrs x17, nzcv
  str x16, [sp, #656]
  str x17, [sp, #664]
  mrs x17, fpcr
  str x17, [sp, #672]
  mrs x17, fpsr
  str x17, [sp, #680]
  stp x0, x1, [sp, #0]
  stp x2, x3, [sp, #16]
  stp x4, x5, [sp, #32]
  stp x6, x7, [sp, #48]
  stp x8, x9, [sp, #64]
  stp x10, x11, [sp, #80]
  stp x12, x13, [sp, #96]
  stp x14, x15, [sp, #112]
  stp x29, x30, [sp, #128]
  stp q0, q1, [sp, #144]
  stp q2, q3, [sp, #176]
  stp q4, q5, [sp, #208]
  stp q6, q7, [sp, #240]
  stp q16, q17, [sp, #272]
  stp q18, q19, [sp, #304]
  stp q20, q21, [sp, #336]
  stp q22, q23, [sp, #368]
  stp q24, q25, [sp, #400]
  stp q26, q27, [sp, #432]
  stp q28, q29, [sp, #464]
  stp q30, q31, [sp, #496]
  stp q8, q9, [sp, #528]
  stp q10, q11, [sp, #560]
  stp q12, q13, [sp, #592]
  stp q14, q15, [sp, #624]
  bl "#MacRunnerHardwareTSOEnter"
  ldp q8, q9, [sp, #528]
  ldp q10, q11, [sp, #560]
  ldp q12, q13, [sp, #592]
  ldp q14, q15, [sp, #624]
  ldp q0, q1, [sp, #144]
  ldp q2, q3, [sp, #176]
  ldp q4, q5, [sp, #208]
  ldp q6, q7, [sp, #240]
  ldp q16, q17, [sp, #272]
  ldp q18, q19, [sp, #304]
  ldp q20, q21, [sp, #336]
  ldp q22, q23, [sp, #368]
  ldp q24, q25, [sp, #400]
  ldp q26, q27, [sp, #432]
  ldp q28, q29, [sp, #464]
  ldp q30, q31, [sp, #496]
  ldp x0, x1, [sp, #0]
  ldp x2, x3, [sp, #16]
  ldp x4, x5, [sp, #32]
  ldp x6, x7, [sp, #48]
  ldp x8, x9, [sp, #64]
  ldp x10, x11, [sp, #80]
  ldp x12, x13, [sp, #96]
  ldp x14, x15, [sp, #112]
  ldp x29, x30, [sp, #128]
  ldr x17, [sp, #672]
  msr fpcr, x17
  ldr x17, [sp, #680]
  msr fpsr, x17
  ldr x16, [sp, #656]
  ldr x17, [sp, #664]
  msr nzcv, x17
  mov sp, x16
.Lhwtso_done\@:
#endif
.endm

// x87 environment and YMM-high have no native ARM64EC ABI representation.
// A key-enabled native NtContinue/API capture publishes a private per-thread
// payload in the reserved first CPU-area page. Preserve the entire native
// entry ABI while importing it before the existing EC dispatcher fills SRA.
.macro macrunner_winctx_enter native_return=0
  adrp x16, MacRunnerWinctxExactMode
  ldr w16, [x16, :lo12:MacRunnerWinctxExactMode]
  cbz w16, .Lwinctx_done\@
  ldr x17, [x18, #0x1788]
  cbz x17, .Lwinctx_done\@
  ldrh w16, [x17, #0x80e] // private shadow.valid
.if \native_return
  ldrh w17, [x17, #0xc0e] // private NV-return.valid
  orr w16, w16, w17
.endif
  cbz w16, .Lwinctx_done\@
  mov x16, sp
  and x17, x16, #-16
  mov sp, x17
  sub sp, sp, #688
  mrs x17, nzcv
  str x16, [sp, #656]
  str x17, [sp, #664]
  mrs x17, fpcr
  str x17, [sp, #672]
  mrs x17, fpsr
  str x17, [sp, #680]
  stp x0, x1, [sp, #0]
  stp x2, x3, [sp, #16]
  stp x4, x5, [sp, #32]
  stp x6, x7, [sp, #48]
  stp x8, x9, [sp, #64]
  stp x10, x11, [sp, #80]
  stp x12, x13, [sp, #96]
  stp x14, x15, [sp, #112]
  stp x29, x30, [sp, #128]
  stp q0, q1, [sp, #144]
  stp q2, q3, [sp, #176]
  stp q4, q5, [sp, #208]
  stp q6, q7, [sp, #240]
  stp q16, q17, [sp, #272]
  stp q18, q19, [sp, #304]
  stp q20, q21, [sp, #336]
  stp q22, q23, [sp, #368]
  stp q24, q25, [sp, #400]
  stp q26, q27, [sp, #432]
  stp q28, q29, [sp, #464]
  stp q30, q31, [sp, #496]
  stp q8, q9, [sp, #528]
  stp q10, q11, [sp, #560]
  stp q12, q13, [sp, #592]
  stp q14, q15, [sp, #624]
  mov x0, sp // owned saved entry ABI, not the compiler's thunk frame
  mov x1, #\native_return
  bl "#MacRunnerWinctxApplyPendingFP"
  ldp q8, q9, [sp, #528]
  ldp q10, q11, [sp, #560]
  ldp q12, q13, [sp, #592]
  ldp q14, q15, [sp, #624]
  ldp q0, q1, [sp, #144]
  ldp q2, q3, [sp, #176]
  ldp q4, q5, [sp, #208]
  ldp q6, q7, [sp, #240]
  ldp q16, q17, [sp, #272]
  ldp q18, q19, [sp, #304]
  ldp q20, q21, [sp, #336]
  ldp q22, q23, [sp, #368]
  ldp q24, q25, [sp, #400]
  ldp q26, q27, [sp, #432]
  ldp q28, q29, [sp, #464]
  ldp q30, q31, [sp, #496]
  ldp x0, x1, [sp, #0]
  ldp x2, x3, [sp, #16]
  ldp x4, x5, [sp, #32]
  ldp x6, x7, [sp, #48]
  ldp x8, x9, [sp, #64]
  ldp x10, x11, [sp, #80]
  ldp x12, x13, [sp, #96]
  ldp x14, x15, [sp, #112]
  ldp x29, x30, [sp, #128]
  ldr x17, [sp, #672]
  msr fpcr, x17
  ldr x17, [sp, #680]
  msr fpsr, x17
  ldr x16, [sp, #656]
  ldr x17, [sp, #664]
  msr nzcv, x17
  mov sp, x16
.Lwinctx_done\@:
.endm

  // __os_arm64x_x64_jump in ARM64EC docs
  // Expects target code address in x9
.globl DispatchJump
DispatchJump:
  str lr, [sp, #-8]! // Push return address to stack, this will be popped by the x86 RET instr.
  b check_target_ec

  // __os_arm64x_dispatch_ret in ARM64EC docs
  // Expects target code address in lr
.globl RetToEntryThunk
RetToEntryThunk:
  // Only a native-to-guest return after the compiler's entry epilogue can
  // consume explicit NV edits. Native-to-native returns keep them pending.
  adrp x16, MacRunnerWinctxExactMode
  ldr w16, [x16, :lo12:MacRunnerWinctxExactMode]
  cbz w16, .Lwinctx_nv_return_done
  ldr x16, [x18, #0x60]
  ldr x16, [x16, #0x368]
  lsr x17, lr, #18
  ldr x16, [x16, x17, lsl #3]
  lsr x17, lr, #12
  lsr x16, x16, x17
  tbnz x16, #0, .Lwinctx_nv_return_done
  macrunner_winctx_enter 1
.Lwinctx_nv_return_done:
  // The compiler's ientry thunk uses x1 as the dispatch-ret branch register.
  // Consume only an identity-tagged invalid CloseHandle completion after that
  // thunk, so its implementation pointer is not exposed to x64 as RDX.
  adrp x16, MacRunnerWinctxExactMode
  ldr w16, [x16, :lo12:MacRunnerWinctxExactMode]
  cbz w16, .Lwinctx_close_return_done
  ldr x16, [x18, #0x1788]
  cbz x16, .Lwinctx_close_return_done
  add x16, x16, #0xf10
  ldar w17, [x16]
  cbz w17, .Lwinctx_close_return_done
  str w17, [x16, #4]
  stlr wzr, [x16]
  ldr x17, [x16, #8]
  eor x17, x17, lr
  cbz x17, .Lwinctx_close_return_match
  adrp x17, X64ReturnInstr
  ldr x17, [x17, :lo12:X64ReturnInstr]
  eor x17, x17, lr
  cbnz x17, .Lwinctx_close_return_done
.Lwinctx_close_return_match:
  ldr w17, [x16, #4]
  tbz w17, #0, .Lwinctx_return_flags
  mov x1, xzr
.Lwinctx_return_flags:
  tbz w17, #1, .Lwinctx_close_return_done
  mov w17, #1
  str w17, [x16, #16]
.Lwinctx_close_return_done:
  mov x9, lr

check_target_ec:
  // Check if target is in fact x86 code
  ldr x16, [x18, #0x60] // TEB->PEB
  ldr x16, [x16, #0x368] // PEB->EcCodeBitMap
  lsr x17, x9, #18
  ldr x16, [x16, x17, lsl #3]
  lsr x17, x9, #12
  lsr x16, x16, x17
  tbnz x16, #0, ExitFunctionEC
  b enter_jit

  // __os_arm64x_dispatch_call_no_redirect in ARM64EC docs
  // Expects target code address in x9, and to be called using a 'blr x16' instruction.
.globl ExitToX64
ExitToX64:
  str lr, [sp, #-8]! // Push return address to stack, this will be popped by the x86 RET instr.

enter_jit:
  macrunner_hwtso_enter
  macrunner_winctx_enter
  ldr x17, [x18, #0x1788] // TEB->ChpeV2CpuAreaInfo
  mov w16, #1
  strb w16, [x17, #0x0] // ChpeV2CpuAreaInfo->InSimulation
  ldr x16, [x17, #0x40] // ChpeV2CpuAreaInfo->EmulatorData[2] - DispatcherLoopTopEnterEC
  br x16 // DispatcherLoopTopEnterEC(RIP:x9, CPUArea:x17)

  // Invoked by KiUserEmulationDispatcher after e.g. an NtContinue to x86 code
.global BeginSimulation
BeginSimulation:
  ldr x17, [x18, #0x1788] // TEB->ChpeV2CpuAreaInfo
  ldr x16, [x17, #0x8] // ChpeV2CpuAreaInfo->EmulatorStackBase
  mov sp, x16
  macrunner_hwtso_enter
  ldr x17, [x18, #0x1788]
  ldr x0, [x17, #0x18] // ChpeV2CpuAreaInfo->ContextAmd64
  bl "#SyncThreadContext"
  ldr x17, [x18, #0x1788] // TEB->ChpeV2CpuAreaInfo
  ldr x16, [x17, #0x48] // ChpeV2CpuAreaInfo->EmulatorData[3] - DispatcherLoopTopEnterECFillSRA
  mov x11, #0 // Zero ENTRY_FILL_SRA_SINGLE_INST_REG to avoid single step
  br x16 // DispatcherLoopTopEnterECFillSRA(SingleInst:x10, CPUArea:x17)

  // Called into by FEXCore
  // Expects the target code address in x9
.global ExitFunctionEC
ExitFunctionEC:
  // Query's guest-entry SP is separate from native EC capture frames. Record
  // the live guest SP before the ABI bridge consumes/aligns its return address.
  // Native-to-native redirects (InSimulation=0) must not replace this value.
  adrp x17, MacRunnerWinctxExactMode
  ldr w17, [x17, :lo12:MacRunnerWinctxExactMode]
  cbz w17, .Lwinctx_entry_rsp_done
  ldr x17, [x18, #0x1788]
  ldrb w16, [x17]
  cbz w16, .Lwinctx_entry_rsp_done
  mov x16, sp
  str x16, [x17, #0x9d0]
  str x9, [x17, #0x9d8]
  str wzr, [x17, #0xf10]
  str wzr, [x17, #0xf20]
  // MacRunner CLAUDE-EXC 0114: XMM0-5 гостя на входе в родной вызов (v0-v5 до любого кода Си). Потребитель — PE-ntdll под MACRUNNER_SETJMP_EXACT=1
  // (longjmp/RtlUnwindEx оставляют летучие XMM0-5 такими, как при вызове, как на Windows). 96 байт по смещению 0xa80; x16 свободен.
  add x16, x17, #0xa80
  stp q0, q1, [x16]
  stp q2, q3, [x16, #32]
  stp q4, q5, [x16, #64]
.Lwinctx_entry_rsp_done:
  // Clear any the AFP NEP and AH bits in FPCR as native code won't expect their behaviour.
  mrs x17, fpcr
  // x16 is scratch here. Preserve NZCV: native callees observe the caller's flags.
  ubfx x16, x17, #1, #2
  cbz x16, .Lnative_fpcr_ready
  and x17, x17, #~6 // NEP + AH
  msr fpcr, x17
.Lnative_fpcr_ready:
  ldr x17, [x18, #0x1788] // TEB->ChpeV2CpuAreaInfo
  strb wzr, [x17, #0x0] // ChpeV2CpuAreaInfo->InSimulation
  ldr x17, [x17, #0x20] // ChpeV2CpuAreaInfo->SuspendDoorbell
  ldr w17, [x17]
  cbnz w17, ExitFunctionSuspendPoint

.global ExitFunctionSuspendResumePoint
ExitFunctionSuspendResumePoint:
  // Either return to an exit thunk (return to ARM64EC function) or call an entry thunk (call to ARM64EC function).
  // It is assumed that a 'blr x16' instruction is only ever used to call into x86 code from an exit thunk, and that all
  // exported ARM64EC functions have a 4-byte offset to their entry thunk immediately before their first instruction.
  mov x17, x9
  mov w16, #0x200
  movk w16, #0xd63f, lsl 16 // blr x16
  ldursw x23, [x17, #-0x4] // Load either the entry thunk offset or the calling instruction.
  cmp w23, w16
  beq ret_sp_aligned

  and x23, x23, #-0x4
  add x17, x17, x23 // Resolve entry thunk address.

  mov x4, sp
  tbz x4, #3, ret_sp_misaligned
  ldr lr, [x4], #0x8 // Pop the return address into lr.
  mov sp, x4

ret_sp_aligned:
  br x17

ret_sp_misaligned:
  // In the case of the x64 caller leaving sp only 8-byte aligned, leave the return address on the stack to keep 16-byte
  // alignment and have the callee return to an x86 ret instruction. FEX can then return to the actual caller keeping
  // the misaligned RSP.
  adrp lr, X64ReturnInstr
  ldr lr, [lr, #:lo12:X64ReturnInstr]
  br x17

.global ExitFunctionSuspendPoint
ExitFunctionSuspendPoint:
  brk #0xCAFE
  // Resume will jump back to `ExitFunctionSuspendResumePoint`

  // Makes a wrapper for calling a system call directly, skipping the usual ntdll thunks
#define HASH #
#define DIRECT_SYSCALL_WRAPPER(Name, WineIdName, WindowsId) \
  .global Name; \
  Name:; \
    adrp x16, WineSyscallDispatcher; \
    ldr x16, [x16, HASH:lo12:WineSyscallDispatcher]; \
    cbz x16, 1f; \
    mov x9, x30; \
    adrp x8, WineIdName; \
    ldr x8, [x8, HASH:lo12:WineIdName]; \
    blr x16; \
    ret; \
  1:; \
    svc HASH WindowsId; \
    ret

  // Allows for continuing from a full native context, as the NTDLL NtContinue export takes in an x64 context with EC and
  // the conversion to that loses the ARM64EC ABI-disallowed registers that FEX uses.
DIRECT_SYSCALL_WRAPPER("#NtContinueNative", WineNtContinueSyscallId, 0x43)

  // Both of these are wrapped as FEX needs them to setup its call checker at startup time and their NTDLL thunks could
  // already be patched by then (and because the call checker isn't installed, their patched x86 versions would be invoked
  // when called by FEX).
DIRECT_SYSCALL_WRAPPER("#NtAllocateVirtualMemoryNative", WineNtAllocateVirtualMemorySyscallId, 0x18)
DIRECT_SYSCALL_WRAPPER("#NtProtectVirtualMemoryNative", WineNtProtectVirtualMemorySyscallId, 0x50)

  // Native ARM context query for pending virtual DR state at ThreadInit.
  // Wine's ID is parsed with the existing syscall table at ProcessInit.
  // No guessed Windows syscall number or first-use loader lookup.
  .global "#NtGetContextThreadNative"
"#NtGetContextThreadNative":
  adrp x16, WineSyscallDispatcher
  ldr x16, [x16, #:lo12:WineSyscallDispatcher]
  cbz x16, 1f
  mov x9, x30
  adrp x8, WineNtGetContextThreadSyscallId
  ldr x8, [x8, #:lo12:WineNtGetContextThreadSyscallId]
  blr x16
  ret
1:
  mov w0, #2
  movk w0, #0xc000, lsl #16 // STATUS_NOT_IMPLEMENTED outside this Wine ABI
  ret

  // A replacement for the standard ARM64EC call checker that ignores any FFS patches and always redirects to a function's
  // native implementation. As the only library FEX calls into is NTDLL, this is done using a LUT generated at init time.
  // Expects the FFS address in x11, exit thunk address in x10 (unused) and it's own address in x9. Return address is in x11.
.global "CheckCall"
"CheckCall":
  adrp x9, NtDllBase
  ldr x9, [x9, #:lo12:NtDllBase]
  subs x16, x11, x9
  b.lo end
  adrp x17, NtDllRedirectionLUTSize
  // Module.cpp declares a uint32_t count: W-load zero-extends and never reads
  // the neighbouring object or requires accidental 8-byte link alignment.
  ldr w17, [x17, #:lo12:NtDllRedirectionLUTSize]
  cmp x16, x17
  b.hs end
  adrp x17, NtDllRedirectionLUT
  ldr x17, [x17, #:lo12:NtDllRedirectionLUT]
  ldr w11, [x17, x16, lsl #2]
  add x11, x11, x9
end:
  ret

  // Expects target address in x0, and the SP to set in x1
.global "#JumpSetStack"
"#JumpSetStack":
  mov sp, x1
  br x0
