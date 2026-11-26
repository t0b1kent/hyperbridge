// SPDX-License-Identifier: MIT
// Modifications (c) 2026 MacRunner contributors, MIT
// ★ MacRunner FEXXFER (03.11.2026): cheaper control transfers in translated code. Every key defaults to 0 = the previous
// emitted code byte for byte; read once during IR passes / code generation, never from a signal handler.
// ★ TRANS32 07.11.2026: this tree builds the WOW64 translator (xtajit.dll) and its 32-bit native stands; CMP_ZC, RET_NOPOLL and
// HEADER_BY_PC are read there too, under their own names MACRUNNER_FEX32_CMP_ZC / _RET_NOPOLL / _HEADER_BY_PC (independent of the
// 64-bit keys; default 0 = previous code). RIP_LITERAL stays ARM64EC only: a 32-bit guest RIP never needs more than movz+movk.
#pragma once
#include <atomic>
#include <cstdint>
#include <cstdlib>

namespace FEXCore::Utils {
inline std::atomic<uint64_t> MRInlineCallSites {}, MRInlineCallEmitted {}, MRInlineScanFail {}, MRInlineInsts {};
inline std::atomic<uint64_t> MRInlineRejects[8] {};
inline constexpr unsigned MRInlineLeafBudget = 8;

namespace MRXferDetail {
inline unsigned ReadMask(const char* Name, unsigned Max) {
  const char* Value = std::getenv(Name);
  if (!Value || Value[0] < '0' || Value[0] > '9' || Value[1]) {
    return 0;
  }
  const unsigned V = static_cast<unsigned>(Value[0] - '0');
  return V <= Max ? V : 0;
}
} // namespace MRXferDetail

inline bool MacRunnerInlineInterlocked32() {
  static const bool Enabled = MRXferDetail::ReadMask("MACRUNNER_FEX32_INLINE_INTERLOCKED", 1) == 1;
  return Enabled;
}

inline bool MacRunnerTier2Leaf32() {
  static const bool Enabled = MRXferDetail::ReadMask("MACRUNNER_FEX32_TIER2", 1) == 1;
  return Enabled;
}

inline bool MacRunnerInlineCall32Log() {
  static const bool Enabled = MRXferDetail::ReadMask("MACRUNNER_FEX32_INLINE_INTERLOCKED_LOG", 1) == 1;
  return Enabled;
}

// ★ CALLRET4 13.11.2026 MACRUNNER_FEX_CODEBUF_KEEP=N (0..8, default 0 = previous code): keep the first N full code buffers alive
// and copy their guest->host map into the next buffer's map instead of discarding every translation (apply_keep.py).
inline unsigned MacRunnerCodeBufKeep() {
  static const unsigned N = MRXferDetail::ReadMask("MACRUNNER_FEX_CODEBUF_KEEP", 8);
  return N;
}
// ★ CALLRET4 13.11.2026 MACRUNNER_FEX32_WARM=1|2 (default 0 = previous code): warm translation (apply_warm.py, DESIGN §11).
inline unsigned MacRunnerWarm32() {
  static const unsigned M = MRXferDetail::ReadMask("MACRUNNER_FEX32_WARM", 2);
  return M;
}
// Set by the WOW64 frontend when the key is on; called after every successful translation (Core.cpp CompileCode): thread, entry,
// ticks (cntvct) of the whole translation.
inline void (*MRWarmCompiled)(void* Thread, uint64_t GuestRIP, uint64_t Ticks) = nullptr;
// Test only: MACRUNNER_FEX_CODEBUF_TEST_MB=1..9 -> every code buffer has that many MB (0 = normal sizes).
inline size_t MacRunnerCodeBufTestBytes() {
  static const size_t B = size_t {MRXferDetail::ReadMask("MACRUNNER_FEX_CODEBUF_TEST_MB", 9)} << 20;
  return B;
}

// MACRUNNER_FEX_CMP_ZC=1 (item 1): an 8/16-bit compare (SubNZCV) whose live flags are only ZF/CF and whose operands are a
// zero-extending load of that width and a constant / another such load is emitted as a 32-bit compare: `ldrb; cmp w, #imm`
// instead of `mov w, #imm; ldrb; lsl #24; cmp w, w, lsl #24`. ZF and CF of the two forms are equal for zero-extended
// operands; SF/OF are not, so the rewrite needs N and V dead (the flag pass's own liveness, which already treats every unit
// exit, suspend edge and - with MACRUNNER_FEX_PRECISE_MEM_FLAGS=1 - every guest memory access as reading all flags).
inline bool MacRunnerCmpZCEnabled() {
#ifdef ARCHITECTURE_arm64ec
  static const bool On = MRXferDetail::ReadMask("MACRUNNER_FEX_CMP_ZC", 1) == 1;
#else
  static const bool On = MRXferDetail::ReadMask("MACRUNNER_FEX32_CMP_ZC", 1) == 1;
#endif
  return On;
}

// ★ REGION4 13.11.2026 MACRUNNER_FEX32_IMPORT_BIND=<mask>: 1 = `call dword ptr [abs32]`, 2 = `jmp dword ptr [abs32]` whose slot is in a
// read-only non-executable image page (an import address table) are translated as a direct call / jump to the slot's value.
// The page becomes a page of the unit; the frontend invalidates on any protection change away from PAGE_READONLY and on free.
// ★ REGION4 13.11.2026 MACRUNNER_FEX32_EXIT_SCAN=1: a CALL whose target (direct, or bound by IMPORT_BIND) provably overwrites every
// status flag before reading any does not materialise the caller's flags (Decoder::MRTargetKillsFlags). Off with
// MACRUNNER_FEX_REVIVE=1 for the same reason as IMPORT_BIND: the caller's own bytes do not cover the callee's.
inline std::atomic<uint64_t> MacRunnerExitScanDead {0}, MacRunnerExitScanLive {0};
// Why a scan ended live: 0 = bytes not executable / past 4 GB, 1 = writable code range, 2 = first instruction not listed, 3 = a later one.
inline std::atomic<uint64_t> MacRunnerExitScanWhy[4] {};
// v2 (precise suspend): window entry polls emitted; suspend faults at them skipped (entered by a call), not skipped (no call /
// cap), skipped at the dispatcher poll.
inline std::atomic<uint64_t> MacRunnerExitScanWindowPolls {0}, MacRunnerExitScanSkips {0}, MacRunnerExitScanNoSkip {0}, MacRunnerExitScanDispSkips {0};
inline unsigned MacRunnerExitScanMask() {
  static const unsigned Mask = [] {
    const char* Revive = std::getenv("MACRUNNER_FEX_REVIVE");
    return Revive && Revive[0] == '1' && !Revive[1] ? 0u : MRXferDetail::ReadMask("MACRUNNER_FEX32_EXIT_SCAN", 1);
  }();
  return Mask;
}

// Counters for the macrunner-fex-jit line: slots bound as call / jmp, slots refused by the frontend, pages dropped by a notification.
inline std::atomic<uint64_t> MacRunnerImportBound[2] {}, MacRunnerImportRefused {0}, MacRunnerConstDataDrops {0};
// Not with MACRUNNER_FEX_REVIVE=1: a revived translation is matched by the hash of its own code bytes, which does not cover the slot.
// ★ REGION4-0003 13.11.2026 MACRUNNER_FEX32_THUNK_SKIP=1: a direct call or a bound call / jump whose target is an import thunk
// (`jmp dword ptr [abs32]` with the slot in a read-only image page) goes to the thunk's target (Decoder::MRFollowThunks). Off with
// MACRUNNER_FEX_REVIVE=1 for the same reason as IMPORT_BIND.
inline std::atomic<uint64_t> MacRunnerThunkSkipped {0}, MacRunnerThunkRefused {0};
inline bool MacRunnerThunkSkip() {
  static const bool On = [] {
    const char* Revive = std::getenv("MACRUNNER_FEX_REVIVE");
    return !(Revive && Revive[0] == '1' && !Revive[1]) && MRXferDetail::ReadMask("MACRUNNER_FEX32_THUNK_SKIP", 1) == 1;
  }();
  return On;
}

inline unsigned MacRunnerImportBindMask() {
  static const unsigned Mask = [] {
    const char* Revive = std::getenv("MACRUNNER_FEX_REVIVE");
    return Revive && Revive[0] == '1' && !Revive[1] ? 0u : MRXferDetail::ReadMask("MACRUNNER_FEX32_IMPORT_BIND", 3);
  }();
  return Mask;
}

// MACRUNNER_FEX_RIP_LITERAL=<mask> (item 2): guest-RIP constants (EntrypointOffset) that need three or four mov/movk are
// loaded from a PC-relative literal in the unit (one `ldr x, lit`, relocation RELOC_GUEST_RIP_LITERAL as the existing
// literals): 1 = the return address pushed by CALL, 2 = every other such constant (RIP-relative data addresses).
inline unsigned MacRunnerRipLiteralMask() {
#ifdef ARCHITECTURE_arm64ec
  static const unsigned Mask = MRXferDetail::ReadMask("MACRUNNER_FEX_RIP_LITERAL", 3);
  return Mask;
#else
  return 0;
#endif
}

// MACRUNNER_FEX_RET_NOPOLL=1 (item 4, first step): a block that is the return block of a CALL in the same unit is laid out
// without the suspend poll inline: the call-return-stack landing (and the fall-through after `bl`) enters header + spill +
// body; every other entry (L1, block links, dispatcher) goes through an out-of-line entry stub that stores the header,
// allocates the spill area, polls exactly as the inline entry did, and branches into the body. No branch is added on the
// return path (MACRUNNER_FEX_RET_LANDING added one and gained nothing). Suspend latency stays bounded: an unpolled landing
// needs a matching call-return-stack entry, i.e. a prior CALL through a polled entry; the run of consecutive unpolled
// landings is at most the call-return-stack depth, and loops inside bodies keep their backedge polls.
inline bool MacRunnerRetNoPollEnabled() {
#ifdef ARCHITECTURE_arm64ec
  static const bool On = MRXferDetail::ReadMask("MACRUNNER_FEX_RET_NOPOLL", 2) != 0;
#else
  static const bool On = MRXferDetail::ReadMask("MACRUNNER_FEX32_RET_NOPOLL", 2) != 0;   // PARITY32: 2 = the unpublished form
#endif
  return On;
}
// MACRUNNER_FEX_HEADER_BY_PC=<mode> (item 3): 1 = block entries no longer store InlineJITBlockHeader (`adr; str [x28]`, 2 per entry);
// every reader resolves the unit from the host PC through the code buffer's unit table (MRHeaderByPC.h) on its own rare path.
// 2 = probe only: entries keep the store, every reader ALSO resolves and compares (same / diff / no unit / poison / control) and
// prints macrunner-fex-header-probe lines; the emitted code is that of mode 0. Mode 1 stays off while FEX code caching is on
// (mapped cache units are not in the table).
inline unsigned MacRunnerHeaderByPCMode() {
#ifdef ARCHITECTURE_arm64ec
  static const unsigned Mode = MRXferDetail::ReadMask("MACRUNNER_FEX_HEADER_BY_PC", 2);
#else
  static const unsigned Mode = MRXferDetail::ReadMask("MACRUNNER_FEX32_HEADER_BY_PC", 2);
#endif
  return Mode;
}
// ★ PARITY32 12.11.2026 MACRUNNER_FEX32_HOT_FALLTHROUGH=<mask> (default 0 = previous code): the 32-bit form of the 64-bit
// MACRUNNER_FEX_HOT_FALLTHROUGH bits 1, 2 and 4. On ARM64EC, read MACRUNNER_FEX_HOT_FALLTHROUGH (including bit 1 = entry poll).
inline unsigned MacRunnerHotFallthrough32Mask() {
#ifdef ARCHITECTURE_arm64ec
  static const unsigned Mask = MRXferDetail::ReadMask("MACRUNNER_FEX_HOT_FALLTHROUGH", 7);
#else
  static const unsigned Mask = MRXferDetail::ReadMask("MACRUNNER_FEX32_HOT_FALLTHROUGH", 7) & 6;
#endif
  return Mask;
}
// ★ PARITY32 12.11.2026 MACRUNNER_FEX32_ICALL_IC (default 0 = previous code): inline target cache of an indirect CALL with a
// known return block (the idea of MACRUNNER_FEX_ICALL_IC, relaid for the 32-bit translator). v2: the cache is ONE 64-bit literal
// per site, {guest target : 32, host offset from the site's return point : 32}, read by a single load:
//   adr; stp (call-return entry); ldr x pair; sub w (guest half - target); cbnz miss; add host = return point + offset; blr
// so the check and the branch target always come from the same value: the pair is rewritten atomically (no code is patched), which
// makes RE-TAGGING safe. A site whose target changed is re-tagged on a sampled miss (one miss in 64 reaches the linker); a site that
// flips faster than re-tagging pays (four re-tags in a row each sooner than ~3 us after the previous one) is frozen on its current
// target: that target still hits, the others take the shared L1 path, and one miss in 4096 is a vote to thaw it (the same new target
// twice in a row). Off with far jumps and FEX code caching.
// 1 = every such site; 2 = only sites whose target is loaded from an absolute address (`call [disp32]`: import table, global function
// pointer -- one target by construction), so a polymorphic `call reg` / `call [reg + ...]` keeps the plain L1 path.
// ★ CALLRET4 13.11.2026 MACRUNNER_FEX32_ICALL_CENSUS=1 (default 0 = previous code): diagnostic edge census of indirect calls.
// Forces ICALL_IC mode 1 with pairs that never hit; every call reaches the shared stub, which reports {site, target} to
// MacRunnerICallCensusRecord (JIT.cpp). Lines `macrunner-fex32-icall-census:` / `-site:` every 2^k calls. Not for timing.
inline bool MacRunnerICallCensus32() {
  static const bool On = MRXferDetail::ReadMask("MACRUNNER_FEX32_ICALL_CENSUS", 1) == 1;
  return On;
}
void MacRunnerICallCensusRecord(uint32_t Ret, uint32_t Target);
inline unsigned MacRunnerICallIC32Mode() {
  static const unsigned Mode = MacRunnerICallCensus32() ? 1u : MRXferDetail::ReadMask("MACRUNNER_FEX32_ICALL_IC", 2);
  return Mode;
}
inline bool MacRunnerICallIC32Enabled() {
  return MacRunnerICallIC32Mode() != 0;
}
// ★ PARITY32 12.11.2026 MACRUNNER_FEX32_RET_NOPOLL form: 1 = TRANS32 (the return block's published entry is an out-of-line stub:
// header, spill area, poll, branch into the body: +1 instruction per return block on WOW64 with HEADER_BY_PC, more without);
// 2 = a return block that is not the unit's own entry gets NO published entry point: no stub and no poll (-1 instruction per
// return block against key 0). It is reached only through its call-return-stack landing and the fall-through after the call;
// every other transfer to that guest address (return miss, indirect branch, a direct branch from another unit) finds no block
// and compiles a unit of its own with the ordinary polled entry. Suspend latency is bounded as in form 1: a landing needs a
// matching CALL, the CALL entered its target through a polled entry, loops inside bodies keep their backedge polls.
inline unsigned MacRunnerRetNoPollMode() {
#ifdef ARCHITECTURE_arm64ec
  static const unsigned Mode = MRXferDetail::ReadMask("MACRUNNER_FEX_RET_NOPOLL", 2);
#else
  static const unsigned Mode = MRXferDetail::ReadMask("MACRUNNER_FEX32_RET_NOPOLL", 2);
#endif
  return Mode;
}
// ★ CALLRET4 12.11.2026 MACRUNNER_FEX32_STACK_ENGINE=1 (default 0 = previous code): software stack engine. x86 cores rename the
// stack pointer in push / pop / call / ret (stack engine); ARM64 write-back forms (`str w, [x8, #-4]!`, `ldr w, [x8], #4`) make every
// one of them a 1-cycle link of ONE serial chain through the guest ESP register. With the key, inside an IR block a run of two or
// more such steps is addressed from a copy of ESP taken at the start of the run (x19, removed from the allocator's set):
//   push:  stur w, [x19, #d-4] ; sub w8, w19, #-(d-4)        pop:  ldur w, [x19, #d] ; add w8, w19, #(d+4)
//   add / sub esp, imm:  add w8, w19, #(d +/- imm)             ret imm (pop through a copy of ESP): the same from x19
// INVARIANT: x8 holds the architectural ESP before and after every guest instruction, and inside a push / pop exactly as the
// write-back form does (the memory access first, the new ESP after it: an access that faults leaves ESP unchanged). x19 is only an
// alternative base for addresses; nothing reads it but this code, a run never crosses an IR block, a helper call or any operation
// outside a short list of plain ones. So every exit (fault, suspend, context capture, block exit, SMC exit) sees ESP in x8 as before.
// Value: 1 = a run starts at two or more steps ahead in the block, 2 = at three or more, 3 = at four or more (fewer added
// instructions, fewer links removed).
inline unsigned MacRunnerStackEngine32Min() {
  static const unsigned Min = [] {
    const unsigned V = MRXferDetail::ReadMask("MACRUNNER_FEX32_STACK_ENGINE", 4);
    return V ? V + 1 : 0u;
  }();
  return Min;
}
// Value 4 = FOLDED form, no added instructions and no second register: a run of pushes addresses its slots from the ESP of its
// start (`stur w, [x8, #-4k]`) and its LAST push carries the whole update (`str w, [x8, #-D]!`); a run of pops makes the whole
// update with its FIRST pop (`ldr w, [x8], #D`) and reads the others below the new ESP (`ldur w, [x8, #-(D-4k)]`); `ret imm` and
// a trailing `add esp, imm` are part of D. Inside such a run x8 is NOT the architectural ESP; the only place that can look there
// is a fault on one of the run's own accesses (nothing else that can fault, read ESP or leave the block is allowed inside a run),
// and that access tells the difference by its form: an access through x8 with a NEGATIVE offset and no write-back is emitted by
// nothing else (ordinary guest accesses below ESP go through a temporary), so the reconstruction (MRStackFoldDelta, called where
// the guest context is rebuilt from the host one) adds: store -> offset + bytes stored, load -> offset.
inline bool MacRunnerStackFold32() {
  return MacRunnerStackEngine32Min() == 5;
}
inline bool MacRunnerStackEngine32() {
  return MacRunnerStackEngine32Min() != 0;
}
// ★ FEX64 (24.11.2026) MACRUNNER_FEX64_STACK_ENGINE=4 (default 0): 64-bit folded stack engine (x23 = guest RSP on ARM64EC).
inline bool MacRunnerStackFold64() {
  static const bool On = MRXferDetail::ReadMask("MACRUNNER_FEX64_STACK_ENGINE", 4) == 4;
  return On;
}
// ★ FEX64 (24.11.2026) MACRUNNER_FEX64_SLOT_FORWARD=1|2 (default 0): 64-bit GPR + 128-bit XMM stack slot forwarding.
inline unsigned MacRunnerSlotForward64() {
  static const unsigned Level = MRXferDetail::ReadMask("MACRUNNER_FEX64_SLOT_FORWARD", 2);
  return Level;
}
inline unsigned MacRunnerSlotForward64Hold() {
  static const unsigned Hold = MRXferDetail::ReadMask("MACRUNNER_FEX64_SLOT_FORWARD_HOLD", 9) * 4;
  return Hold;
}
// ★ FEX64 (24.11.2026) MACRUNNER_FEX64_ICALL_IC=1..6 (default 0): 64-bit inline target cache for indirect CALLs.
// 1 = 1-way (all), 2 = 1-way (const-addr only), 3 = 2-way poly, 4 = 4-way poly, 5 = adaptive freq-ordered 4-way, 6 = adaptive freq-ordered 8-way.
inline unsigned MacRunnerICallIC64Mode() {
  static const unsigned Mode = MRXferDetail::ReadMask("MACRUNNER_FEX64_ICALL_IC", 6);
  return Mode;
}
// ★ FEX64 Round-16 (HB64-T2 v4, default 0): profile-guided indirect call promotion, speculative inlining, and cross-block SCCP.
inline bool MacRunnerICallProfile64() {
  static const bool On = MRXferDetail::ReadMask("MACRUNNER_FEX64_ICALL_PROFILE", 1) == 1;
  return On;
}
inline bool MacRunnerICallInline64() {
  static const bool On = MRXferDetail::ReadMask("MACRUNNER_FEX64_ICALL_INLINE", 1) == 1;
  return On;
}
inline bool MacRunnerTier2Sccp64() {
  static const bool On = MRXferDetail::ReadMask("MACRUNNER_FEX64_TIER2_SCCP", 1) == 1;
  return On;
}
// ★ FEX64 Round-17 (HB64-T2 v5 / Adaptive Optimizer, default 0):
// MACRUNNER_FEX64_ADAPTIVE_OPT=0|1|2|3:
//   1 = static cost model (region size / pressure gate)
//   2 = profile-guided heuristic (calibrated stability window >= 8 samples, >= 90% dominant, recompile cap <= 2)
//   3 = bounded runtime autotuning (tracks retag/degradation feedback, locks best policy per site without thrashing)
inline unsigned MacRunnerAdaptiveOpt64Mode() {
  static const unsigned Mode = MRXferDetail::ReadMask("MACRUNNER_FEX64_ADAPTIVE_OPT", 3);
  return Mode;
}
// MACRUNNER_FEX64_STACK_ELIDE=0|1: proven-safe guest stack push/pop optimization (multi-block acyclic PureReg Class A
// full push/pop elision + Class B fast-path return keeping Push(ReturnRIP) for SEH/VEH/guard-page/aliasing soundness).
inline bool MacRunnerStackElide64() {
  static const bool On = MRXferDetail::ReadMask("MACRUNNER_FEX64_STACK_ELIDE", 1) == 1;
  return On;
}
// MACRUNNER_FEX64_TIER2_SUPEROPT=0|1: SMT-proved (20/20 UNSAT) bit-vector, address-folding, shift+mask->BFE, NEON bitwise rewrites.
inline bool MacRunnerTier2Superopt64() {
  static const bool On = MRXferDetail::ReadMask("MACRUNNER_FEX64_TIER2_SUPEROPT", 1) == 1;
  return On;
}
// MACRUNNER_FEX64_TIER2_GLOBAL_RA=0|1: cross-block GPR/FPR liveness dead-store elim, copy coalescing & constant rematerialization.
inline bool MacRunnerTier2GlobalRa64() {
  static const bool On = MRXferDetail::ReadMask("MACRUNNER_FEX64_TIER2_GLOBAL_RA", 1) == 1;
  return On;
}
inline unsigned MacRunnerICallIC64EffectiveMode() {
  const unsigned M = MacRunnerICallIC64Mode();
  if (M != 0) return M;
  if (MacRunnerICallInline64() || MacRunnerICallProfile64()) return 1u;
  return 0u;
}
inline unsigned MacRunnerICallIC64Ways() {
  const unsigned M = MacRunnerICallIC64EffectiveMode();
  return M == 6 ? 8u : (M == 4 || M == 5) ? 4u : M == 3 ? 2u : M != 0 ? 1u : 0u;
}
inline bool MacRunnerICallIC64Enabled() {
  return MacRunnerICallIC64EffectiveMode() != 0;
}
void MRRecordSpeculativeIndirectTarget(uint64_t ReturnRIP, uint64_t TargetRIP);
uint64_t MRLookupSpeculativeIndirectTarget(uint64_t ReturnRIP);
void MRInvalidateSpeculativeIndirectTarget(uint64_t Start, uint64_t Length);
void MRRecordMegamorphicIndirectSite(uint64_t ReturnRIP);
bool MRIsMegamorphicIndirectSite(uint64_t ReturnRIP);

// ★ FEX64 Round-6 (24.11.2026) MACRUNNER_FEX64_RET_CACHE=1|2 (default 0):
// 1 = 64-bit RET hot-fallthrough (out-of-line L1 miss stub) + 2-deep CallRetStack resync on desynced returns.
// 2 = also return-landing no-poll + entry-poll hot-fallthrough (when !CheckTF and !MacRunnerWinctxExactMode).
inline unsigned MacRunnerRetCache64Mode() {
  static const unsigned Mode = MRXferDetail::ReadMask("MACRUNNER_FEX64_RET_CACHE", 2);
  return Mode;
}

// ★ FEX64 Round-3 (24.11.2026):
// MACRUNNER_FEX64_ZEXT_ELIM=1 (default 0): fold redundant 32-bit Bfe(32,0) zero-extensions into 32-bit ALU ops in KillMove.
inline bool MacRunnerZextElim64() {
  static const bool On = MRXferDetail::ReadMask("MACRUNNER_FEX64_ZEXT_ELIM", 1) == 1;
  return On;
}

// MACRUNNER_FEX64_IMPORT_BIND=1|2|3 (default 0): bind read-only 64-bit IAT slots (FF 15 / FF 25 [rip+disp32]) to direct branches.
inline unsigned MacRunnerImportBind64Mask() {
  static const unsigned Mask = [] {
    const char* Revive = std::getenv("MACRUNNER_FEX_REVIVE");
    return Revive && Revive[0] == '1' && !Revive[1] ? 0u : MRXferDetail::ReadMask("MACRUNNER_FEX64_IMPORT_BIND", 3);
  }();
  return Mask;
}

// MACRUNNER_FEX64_THUNK_SKIP=1 (default 0): follow 64-bit `FF 25 [rip+disp32]` import thunks to their read-only target.
inline bool MacRunnerThunkSkip64() {
  static const bool On = [] {
    const char* Revive = std::getenv("MACRUNNER_FEX_REVIVE");
    return !(Revive && Revive[0] == '1' && !Revive[1]) && MRXferDetail::ReadMask("MACRUNNER_FEX64_THUNK_SKIP", 1) == 1;
  }();
  return On;
}

// MACRUNNER_FEX64_INLINE_LEAF=1|2 (default 0): inline small straight-line 64-bit leaf functions at direct/bound CALL sites.
// 1 = forward targets only, <= 16 insns; 2 = also backward PureReg leaves (Target < EntryPoint) and <= 24 insns budget.
inline unsigned MacRunnerInlineLeaf64Mode() {
  static const unsigned Mode = MRXferDetail::ReadMask("MACRUNNER_FEX64_INLINE_LEAF", 2);
  return Mode;
}
inline bool MacRunnerInlineLeaf64() {
  return MacRunnerInlineLeaf64Mode() != 0;
}

// MACRUNNER_FEX64_EXIT_SCAN=1 (default 0): scan direct/IAT-bound 64-bit CALL targets; if prologue overwrites all 6 status flags
// before reading any (e.g. `sub rsp, imm`), mark caller flags dead before the CALL so DeadFlagCalculationElimination drops them.
inline bool MacRunnerExitScan64() {
  static const bool On = [] {
    const char* Revive = std::getenv("MACRUNNER_FEX_REVIVE");
    return !(Revive && Revive[0] == '1' && !Revive[1]) && MRXferDetail::ReadMask("MACRUNNER_FEX64_EXIT_SCAN", 1) == 1;
  }();
  return On;
}

// MACRUNNER_FEX64_AVX_HIGH_SRA=1 (default 0): statically map YMM0..YMM7 upper 128 bits (avx_high[0..7]) into NEON v24..v31 on ARM64EC.
inline bool MacRunnerAVXHighSRA64() {
  static const bool On = MRXferDetail::ReadMask("MACRUNNER_FEX64_AVX_HIGH_SRA", 1) == 1;
  return On;
}

// ★ FEX64 Round-7/9 (24.11.2026):
// MACRUNNER_FEX64_LDP_STP=1|2 (default 0): post-RA 64-bit LoadMem/StoreMem pair coalescing into ARM64 ldp/stp
// (GPR 32/64-bit ldp/stp, FPR 32/64-bit ldp/stp, FPR 128-bit stp; avoids 128-bit ldp q,q on HW-TSO Apple Silicon).
// 1 = immediately adjacent non-metadata ops only; 2 = bounded window (up to 8 pure register-only intervening ops).
inline unsigned MacRunnerLdpStp64Mode() {
  static const unsigned Mode = MRXferDetail::ReadMask("MACRUNNER_FEX64_LDP_STP", 2);
  return Mode;
}
inline bool MacRunnerLdpStp64() {
  return MacRunnerLdpStp64Mode() != 0;
}

// MACRUNNER_FEX64_IJMP_HOT=1 (default 0): 64-bit indirect JMP / non-IC CALL hot-fallthrough (MRHotFallthrough |= 4).
inline bool MacRunnerIJmpHot64() {
  static const bool On = MRXferDetail::ReadMask("MACRUNNER_FEX64_IJMP_HOT", 1) == 1;
  return On;
}

// ★ FEX64 Round-8 (24.11.2026):
// MACRUNNER_FEX64_BITTEST_TBZ=1 (default 0): fold power-of-2 bit-test branches (`test reg/mem, #(1<<k); jz/jnz` and
// `and reg, #(1<<k); jz/jnz`) into single ARM64 `tbz`/`tbnz` instructions in DeadFlagCalculationElimination::FoldBranch.
inline bool MacRunnerBitTestTbz64() {
  static const bool On = MRXferDetail::ReadMask("MACRUNNER_FEX64_BITTEST_TBZ", 1) == 1;
  return On;
}

// MACRUNNER_FEX64_MADD_FUSION=1 (default 0): post-RA fusion of 32/64-bit `Mul`/`UMul` (single-use) + adjacent `Add`/`Sub`
// into single ARM64 `madd`/`msub` instructions.
inline bool MacRunnerMaddFusion64() {
  static const bool On = MRXferDetail::ReadMask("MACRUNNER_FEX64_MADD_FUSION", 1) == 1;
  return On;
}

// ★ FEX64 Round-9/10 (24.11.2026):
// MACRUNNER_FEX64_SCALAR_ZERO_UPPER=1|2 (default 0): per-VReg zero-upper-lane tracking ([127:32]==0 / [127:64]==0)
// to emit single scalar ARM64 FP ops (fadd/fsub/fmul/fdiv/fsqrt/fcvt/scvtf/frint/fcsel/fmadd/fmov) without mov Dst.Q + VTMP1 + ins.
// 1 = block-local; 2 = multiblock CFG greatest-fixpoint dataflow across loops and branches.
inline unsigned MacRunnerScalarZeroUpper64Mode() {
  static const unsigned Mode = MRXferDetail::ReadMask("MACRUNNER_FEX64_SCALAR_ZERO_UPPER", 2);
  return Mode;
}
inline bool MacRunnerScalarZeroUpper64() {
  return MacRunnerScalarZeroUpper64Mode() != 0;
}

// ★ FEX64 Round-10 (24.11.2026):
// MACRUNNER_FEX64_FP_CMP_OPT=1 (default 0): eliminate OP_AXFLAG after FP compares (comiss/ucomiss) feeding
// CondJump and NZCVSelect/NZCVSelectV/NZCVSelectIncrement (cmova/cmovb/seta/setb/ja/jb) using exact ARM64 FP conditions.
inline bool MacRunnerFpCmpOpt64() {
  static const bool On = MRXferDetail::ReadMask("MACRUNNER_FEX64_FP_CMP_OPT", 1) == 1;
  return On;
}

// MACRUNNER_FEX64_FLAGS_AT_BRANCH=1 (default 0): sink 32/64-bit NZCV producers past register-cache flushes to sit
// adjacent to CondJump for Apple Silicon cmp+b.cond macro-fusion.
inline bool MacRunnerFlagsAtBranch64() {
  static const bool On = MRXferDetail::ReadMask("MACRUNNER_FEX64_FLAGS_AT_BRANCH", 1) == 1;
  return On;
}

// ★ FEX64 Round-11 (24.11.2026):
// MACRUNNER_FEX64_SHUFPS_OPT=1 (default 0): delegate same-source 32-bit SHUFPS/VSHUFPS (LHS == RHS) to
// Single128Bit4ByteVectorShuffle (1-insn dup for 0x55/0xaa/0xff, register-only swizzles for 0x1b/0x39/0x93/0xb1/etc.)
// and add register-only 3-insn 0xc9/0xd2 cross-product swizzles without constant-table memory loads or VTBL2.
inline bool MacRunnerShufpsOpt64() {
  static const bool On = MRXferDetail::ReadMask("MACRUNNER_FEX64_SHUFPS_OPT", 1) == 1;
  return On;
}

// MACRUNNER_FEX64_VEC_ELEM_FUSE=1 (default 0): per-block post-RA fusion of 128-bit VDupElement (i32/i64) +
// VFMul/VFMLA/VFMLS/VFNMLA/VFNMLS into native ARM64 NEON by-element fmul/fmla/fmls, with safe dead-dup elision.
inline bool MacRunnerVecElemFuse64() {
  static const bool On = MRXferDetail::ReadMask("MACRUNNER_FEX64_VEC_ELEM_FUSE", 1) == 1;
  return On;
}

// MACRUNNER_FEX64_VFMINMAX_OPT=1 (default 0): emit 2-insn fcmgt+bsl instead of 3-insn fcmgt+mov+bif for
// 3-operand 128-bit VFMin/VFMax when Dst != Vector1 && Dst != Vector2 on non-AFP hosts.
inline bool MacRunnerVFMinMaxOpt64() {
  static const bool On = MRXferDetail::ReadMask("MACRUNNER_FEX64_VFMINMAX_OPT", 1) == 1;
  return On;
}

// ★ FEX64 Round-12 (default 0):
// MACRUNNER_FEX64_DPPS_OPT=1: fast 128-bit dpps/vdpps/dppd/vdppd lowering on non-SVE hosts:
// in-register `ins v.s[k], wzr` for 3-of-4 source masks (also eliminating double-masking under LazyMXCSR)
// and elide redundant zip1-with-zero when DstMask==1.
inline bool MacRunnerDppsOpt64() {
  static const bool On = MRXferDetail::ReadMask("MACRUNNER_FEX64_DPPS_OPT", 1) == 1;
  return On;
}

// MACRUNNER_FEX64_AVX_SHUF_FUSE=1: reuse same-source GPR in AVX128_VSHUF and propagate VDupElement
// tracking across 128-bit VMov/LoadRegister/StoreRegister for 256-bit vbroadcastss/vshufps + FMA fusion.
inline bool MacRunnerAvxShufFuse64() {
  static const bool On = MRXferDetail::ReadMask("MACRUNNER_FEX64_AVX_SHUF_FUSE", 1) == 1;
  return On;
}

// ★ FEX64 Round-13 — HB64 Tier 2 (default 0):
// MACRUNNER_FEX64_TIER2=<bitmask 0..7>:
//   bit 0 (1): Multi-level L4 region closure (multi-BB + nested calls up to depth 3, budget 96 insns -> single ARM64 region).
//   bit 1 (2): HB64Tier2OptPass (dominator-tree GVN, algebraic folding, LICM, iterative DCE, inter-block dead-flag elimination).
//   bit 2 (4): Dynamic YMM/XMM allocation (free unused static XMM v0..v15 in natural loops to hold hot AVXHigh[0..15] with exact SEH/suspend recovery).
inline unsigned MacRunnerTier2Mask64() {
  static const unsigned Mask = MRXferDetail::ReadMask("MACRUNNER_FEX64_TIER2", 7);
  return Mask;
}
inline bool MacRunnerTier2Region64() {
  return (MacRunnerTier2Mask64() & 1u) != 0;
}
inline bool MacRunnerTier2Opt64() {
  return (MacRunnerTier2Mask64() & 2u) != 0;
}
inline bool MacRunnerTier2DynYmm64() {
  return (MacRunnerTier2Mask64() & 4u) != 0;
}
inline bool MacRunnerTier2LicmMem64() {
  static const bool Enabled = MRXferDetail::ReadMask("MACRUNNER_FEX64_TIER2_LICM", 1) == 1;
  return Enabled;
}
inline bool MacRunnerTier2Mem64() {
  static const bool Enabled = MRXferDetail::ReadMask("MACRUNNER_FEX64_TIER2_MEM", 1) == 1;
  return Enabled;
}
inline bool MacRunnerTier2CrossGvn64() {
  static const bool Enabled = MRXferDetail::ReadMask("MACRUNNER_FEX64_TIER2_GVN", 1) == 1;
  return Enabled;
}

// ★ FEX64 telemetry counters (printed once at ProcessTerm when any FEX64 flag or MACRUNNER_FEX64_STATS=1 is active).
inline std::atomic<uint64_t> MRZextElim64 {0}, MRInlinePureReg64 {0}, MRInlineBackward64 {0}, MRICallSites64 {0}, MRAVXHighSRALoads {0};
inline std::atomic<uint64_t> MRExitScanDead64 {0}, MRExitScanLive64 {0};
inline std::atomic<uint64_t> MRICallPolySites64 {0}, MRICallPolyFills64 {0}, MRRetCacheSites64 {0};
inline std::atomic<uint64_t> MRLdpGPR64 {0}, MRLdpFPR64 {0}, MRStpGPR64 {0}, MRStpFPR64 {0}, MRLdpStpWin64 {0}, MRIJmpHotSites64 {0};
inline std::atomic<uint64_t> MRBitTestTbz64 {0}, MRMaddFused64 {0}, MRMsubFused64 {0};
inline std::atomic<uint64_t> MRScalarZeroUpperArith64 {0}, MRScalarZeroUpperMov64 {0}, MRScalarZeroUpperCfg64 {0};
inline std::atomic<uint64_t> MRFpCmpOpt64 {0}, MRFlagsAtBranch64 {0};
inline std::atomic<uint64_t> MRShufpsOpt64 {0}, MRShufpsCross64 {0}, MRVecElemFuse64 {0}, MRVecDupElide64 {0}, MRVFMinMaxOpt64 {0};
inline std::atomic<uint64_t> MRDppsMaskIns64 {0}, MRDppsZipElide64 {0}, MRAvxShufSame64 {0}, MRVecDupProp64 {0};
inline std::atomic<uint64_t> MRT2Regions64 {0}, MRT2NestedCalls64 {0}, MRT2InlinedBlocks64 {0};
inline std::atomic<uint64_t> MRT2GvnHits64 {0}, MRT2LicmHoisted64 {0}, MRT2DceRemoved64 {0}, MRT2DeadFlags64 {0};
inline std::atomic<uint64_t> MRT2DynYmmLoops64 {0}, MRT2DynYmmRegs64 {0}, MRT2CompileUs64 {0}, MRT2CodeBytes64 {0};
inline std::atomic<uint64_t> MRT2LicmGpr64 {0}, MRT2LicmXmm64 {0}, MRT2DeadStores64 {0};
inline std::atomic<uint64_t> MRT2MemFwd64 {0}, MRT2MemRle64 {0}, MRT2CrossGvn64 {0};
inline std::atomic<uint64_t> MRICallProfSites64 {0}, MRICallProfSamples64 {0}, MRICallProfMono64 {0}, MRICallProfPoly64 {0}, MRICallProfMega64 {0};
inline std::atomic<uint64_t> MRICallFreqReorders64 {0}, MRICallSpecPromoted64 {0}, MRICallSpecInlined64 {0}, MRICallSpecRecompiles64 {0};
inline std::atomic<uint64_t> MRT2SccpConstProp64 {0}, MRT2SccpCopyProp64 {0}, MRT2SccpBranchFold64 {0}, MRT2SccpDeadMoves64 {0}, MRT2SccpUnreachBlocks64 {0};
inline std::atomic<uint64_t> MRAdaptStaticSkip64 {0}, MRAdaptPgoPromote64 {0}, MRAdaptPgoDefer64 {0}, MRAdaptAutotuneLock64 {0}, MRAdaptRecompCap64 {0};
inline std::atomic<uint64_t> MRStackElidePureReg64 {0}, MRStackElideFastRet64 {0};
inline std::atomic<uint64_t> MRT2SuperoptHits64 {0}, MRT2SuperoptBfe64 {0}, MRT2SuperoptAddr64 {0}, MRT2SuperoptNeon64 {0};
inline std::atomic<uint64_t> MRT2GraDeadStores64 {0}, MRT2GraRemat64 {0}, MRT2GraCoalesced64 {0};
inline uint64_t MRRetResyncHits64 {0};
inline bool MacRunnerStats64Enabled() {
  static const bool On = MRXferDetail::ReadMask("MACRUNNER_FEX64_STATS", 1) == 1 ||
    MacRunnerStackFold64() || MacRunnerSlotForward64() != 0 || MacRunnerICallIC64Enabled() ||
    MacRunnerICallProfile64() || MacRunnerICallInline64() || MacRunnerTier2Sccp64() ||
    MacRunnerAdaptiveOpt64Mode() != 0 || MacRunnerStackElide64() || MacRunnerTier2Superopt64() || MacRunnerTier2GlobalRa64() ||
    MacRunnerRetCache64Mode() != 0 || MacRunnerLdpStp64() || MacRunnerIJmpHot64() ||
    MacRunnerBitTestTbz64() || MacRunnerMaddFusion64() || MacRunnerScalarZeroUpper64() ||
    MacRunnerFpCmpOpt64() || MacRunnerFlagsAtBranch64() ||
    MacRunnerShufpsOpt64() || MacRunnerVecElemFuse64() || MacRunnerVFMinMaxOpt64() ||
    MacRunnerDppsOpt64() || MacRunnerAvxShufFuse64() || MacRunnerTier2Mask64() != 0 ||
    MacRunnerTier2LicmMem64() || MacRunnerTier2Mem64() || MacRunnerTier2CrossGvn64() ||
    MacRunnerZextElim64() || MacRunnerImportBind64Mask() != 0 || MacRunnerThunkSkip64() ||
    MacRunnerInlineLeaf64() || MacRunnerExitScan64() || MacRunnerAVXHighSRA64();
  return On;
}
// ★ CALLRET4 13.11.2026 MACRUNNER_FEX32_SLOT_FORWARD (default 0 = previous code): store-to-load forwarding of stack slots inside an
// IR block (pass MRSlotForward, after the x87 pass, before register allocation). A slot is an address `register value + constant`
// (ESP at some point of the block, or another guest register: EBP frames); a StoreMem / Push to it records (value, size, class); a
// later LoadMem of exactly that slot, size and class takes the value from the register instead of memory (GPR: zero-extending
// move of the stored width, FPR: VMov of the stored width). The store itself is never removed, memory is always written.
// What forgets the recorded slots:
//   a store through an address that is not `the same register value + constant` (it may alias), a store that overlaps,
//   any operation that can write guest memory or leave to other code (atomics, MemSet / MemCpy, syscall, thunk, CPUID, fence ...);
//   value 1 (strict): additionally every operation that can raise a guest exception between the store and the load (any other
//     guest memory access, a division): an exception handler that rewrites the slot and resumes is then still observed;
//   value 2: other loads and non-overlapping stores through the same register value do not forget (a handler rewriting the
//     slot of the faulting frame between the store and the load of ONE block would not be observed).
// Another thread writing the slot between the store and the load: reading one's own store is what an x86 store buffer does (TSO),
// and operations that drain the store buffer (locked operations, fences) forget the slots.
inline unsigned MacRunnerSlotForward32() {
  static const unsigned Level = MRXferDetail::ReadMask("MACRUNNER_FEX32_SLOT_FORWARD", 2);
  return Level;
}
// counters of the pass: loads forwarded (GPR, FPR), loads of a recorded slot with another size or class (not forwarded)
inline std::atomic<uint64_t> MRSFwdGPR {0}, MRSFwdFPR {0}, MRSFwdMismatch {0}, MRSFwdStores {0}, MRSFwdHeld {0}, MRSFwdSkipped {0}, MRSFwdConv {0}, MRSFwdFloatHeld {0};
// diagnostic: the operation that first uses a load that was NOT forwarded because its value is no longer in a register (index: IR op)
inline std::atomic<uint32_t> MRSFwdSkipUser[512] {};
// A forwarded value must still be in a register at the load. It is there for free when it has a later use anyway or when it is a
// guest register that is not rewritten in between; otherwise the register allocator has to hold it longer (copies, spills in a
// block that is short of registers). MACRUNNER_FEX32_SLOT_FORWARD_HOLD=N (0..9, default 0): such a load is forwarded only when it
// is at most 4*N IR operations after the store.
inline unsigned MacRunnerSlotForward32Hold() {
  static const unsigned Hold = MRXferDetail::ReadMask("MACRUNNER_FEX32_SLOT_FORWARD_HOLD", 9) * 4;
  return Hold;
}
// counters (line macrunner-fex32-stack-engine at powers of two of Runs): runs started, steps emitted from the base, re-bases
// (offset out of range), single steps left in the write-back form.
inline std::atomic<uint64_t> MRSERuns {0}, MRSESteps {0}, MRSERebases {0}, MRSESingles {0};
// IR operations that ended an open run (index = IR op), for the diagnostic line
inline std::atomic<uint32_t> MRSEEndOps[512] {};
} // namespace FEXCore::Utils
