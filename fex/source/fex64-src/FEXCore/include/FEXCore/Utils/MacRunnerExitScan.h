// SPDX-License-Identifier: MIT
// Modifications (c) 2026 MacRunner contributors, MIT
// ★ REGION4 13.11.2026 MACRUNNER_FEX32_EXIT_SCAN: the one-instruction step of the flag scan (Decoder::MRTargetKillsFlags), shared with
// the WOW64 suspend handler, which must recognise the same windows "entry .. first full flag write" as the translator.
// One prefix-free x86-32 instruction at P (16 readable bytes): its length, the status flags it writes (bit 0 C, 1 P, 2 A, 3 Z, 4 S,
// 5 O). Only instructions whose OpcodeDispatcher handlers write (or invalidate) exactly these flags unconditionally and read none are
// listed; anything else stops the scan with "flags live". Kept deliberately small: prologues are push / mov / lea / sub / test / cmp.
#pragma once
#include <cstdint>

namespace FEXCore::Utils {
struct MRScanStep {
  uint8_t Length; // 0 = stop: unknown, reads flags, or transfers control
  uint8_t Kills;
};
inline constexpr uint8_t MRAllFlags = 0x3f, MRAllButCarry = 0x3e;
inline unsigned MRModRMLength(const uint8_t* P) { // P -> ModRM; 32-bit addressing
  const unsigned Mod = P[0] >> 6, RM = P[0] & 7;
  unsigned Length = 1;
  if (Mod != 3) {
    if (RM == 4) {
      ++Length;
      if (Mod == 0 && (P[1] & 7) == 5) Length += 4;
    }
    if (Mod == 1) Length += 1;
    else if (Mod == 2 || (Mod == 0 && RM == 5)) Length += 4;
  }
  return Length;
}
inline MRScanStep MRScanOne(const uint8_t* P) {
  unsigned Prefix = 0;
  if (P[0] == 0x64) { // fs: on a plain move only (SEH prologues: mov eax, fs:[0]; mov fs:[0], esp)
    if (P[1] != 0x8B && P[1] != 0x89 && P[1] != 0xA1 && P[1] != 0xA3) return {0, 0};
    Prefix = 1;
    ++P;
  }
  if (!Prefix && P[0] == 0x66 && P[1] == 0x90) return {2, 0}; // two-byte nop: the hot-patch pad at the entry of Wine's i386 functions
  const uint8_t B = P[0];
  const unsigned Reg = (P[1] >> 3) & 7;
  const auto Len = [Prefix](unsigned L) { return static_cast<uint8_t>(Prefix + L); };
  if (B < 0x40 && (B & 7) < 6) { // add or adc sbb and sub xor cmp
    const unsigned Kind = (B >> 3) & 7;
    if (Kind == 2 || Kind == 3 || Prefix) return {0, 0};
    return {Len((B & 7) < 4 ? 1 + MRModRMLength(P + 1) : (B & 7) == 4 ? 2 : 5), MRAllFlags};
  }
  if (B >= 0x40 && B <= 0x4F) return Prefix ? MRScanStep {0, 0} : MRScanStep {1, MRAllButCarry}; // inc / dec r32
  if (B >= 0x50 && B <= 0x5F) return Prefix ? MRScanStep {0, 0} : MRScanStep {1, 0};             // push / pop r32
  switch (B) {
  case 0x68: return Prefix ? MRScanStep {0, 0} : MRScanStep {5, 0};
  case 0x6A: return Prefix ? MRScanStep {0, 0} : MRScanStep {2, 0};
  case 0x80:
  case 0x81:
  case 0x83:
    if (Reg == 2 || Reg == 3 || Prefix) return {0, 0};
    return {Len(1 + MRModRMLength(P + 1) + (B == 0x81 ? 4 : 1)), MRAllFlags};
  case 0x84:
  case 0x85: return Prefix ? MRScanStep {0, 0} : MRScanStep {Len(1 + MRModRMLength(P + 1)), MRAllFlags};
  case 0x88:
  case 0x89:
  case 0x8A:
  case 0x8B: return {Len(1 + MRModRMLength(P + 1)), 0};
  case 0x8D: return (P[1] >> 6) == 3 || Prefix ? MRScanStep {0, 0} : MRScanStep {Len(1 + MRModRMLength(P + 1)), 0};
  case 0x90: return Prefix ? MRScanStep {0, 0} : MRScanStep {1, 0};
  case 0xA0:
  case 0xA1:
  case 0xA2:
  case 0xA3: return {Len(5), 0};
  case 0xA8: return Prefix ? MRScanStep {0, 0} : MRScanStep {2, MRAllFlags};
  case 0xA9: return Prefix ? MRScanStep {0, 0} : MRScanStep {5, MRAllFlags};
  case 0xC6:
  case 0xC7: return Reg != 0 || Prefix ? MRScanStep {0, 0} : MRScanStep {Len(1 + MRModRMLength(P + 1) + (B == 0xC7 ? 4 : 1)), 0};
  case 0xF6:
  case 0xF7:
    if (Prefix) return {0, 0};
    if (Reg == 0 || Reg == 1) return {Len(1 + MRModRMLength(P + 1) + (B == 0xF7 ? 4 : 1)), MRAllFlags}; // test
    if (Reg == 2) return {Len(1 + MRModRMLength(P + 1)), 0};                                          // not
    if (Reg == 3) return {Len(1 + MRModRMLength(P + 1)), MRAllFlags};                                 // neg
    return {0, 0};
  case 0xFE:
  case 0xFF:
    if (Prefix) return {0, 0};
    if (Reg == 0 || Reg == 1) return {Len(1 + MRModRMLength(P + 1)), MRAllButCarry}; // inc / dec r/m
    if (B == 0xFF && Reg == 6) return {Len(1 + MRModRMLength(P + 1)), 0};            // push r/m
    return {0, 0};
  case 0x0F:
    if (Prefix) return {0, 0};
    if (P[1] == 0xB6 || P[1] == 0xB7 || P[1] == 0xBE || P[1] == 0xBF || P[1] == 0x1F) return {Len(2 + MRModRMLength(P + 2)), 0}; // movzx / movsx / nop
    return {0, 0};
  default: return {0, 0};
  }
}

// ★ FEX64 (24.11.2026) MACRUNNER_FEX64_EXIT_SCAN=1: 64-bit prologue flag-kill scanner.
// Handles optional 1-byte REX (0x40..0x4F), flag-preserving SSE/SSE2 prologue moves/NOPs (66/F2/F3 0F),
// gs: TEB loads (65 [REX] 89/8B), endbr64 (F3 0F 1E FA), and common x86-64 ALU / compare / move instructions.
// Stops conservatively ({0, 0}) on anything that reads flags, transfers control, or uses unhandled prefixes (VEX/EVEX).
inline MRScanStep MRScanOne64(const uint8_t* P) {
  // F3 0F 1E FA = endbr64 (flag-preserving CET landing pad)
  if (P[0] == 0xF3 && P[1] == 0x0F && P[2] == 0x1E && P[3] == 0xFA) return {4, 0};
  // 66 90 = two-byte NOP
  if (P[0] == 0x66 && P[1] == 0x90) return {2, 0};

  // 66 / F3 / F2 mandatory-prefix SSE/SSE2 flag-preserving moves, zero-idioms, and multi-byte NOPs.
  if (P[0] == 0x66 || P[0] == 0xF3 || P[0] == 0xF2) {
    const uint8_t M = P[0];
    unsigned Off = 1;
    if (P[Off] >= 0x40 && P[Off] <= 0x4F) ++Off; // optional REX
    if (P[Off] == 0x0F) {
      const uint8_t Op2 = P[Off + 1];
      if (M == 0x66 && (Op2 == 0x1F || Op2 == 0x28 || Op2 == 0x29 || Op2 == 0x57 ||
                        Op2 == 0x6E || Op2 == 0x7E || Op2 == 0x6F || Op2 == 0x7F || Op2 == 0xEF)) {
        return {static_cast<uint8_t>(Off + 2 + MRModRMLength(P + Off + 2)), 0};
      }
      if (M == 0xF3 && (Op2 == 0x10 || Op2 == 0x11 || Op2 == 0x6F || Op2 == 0x7F)) {
        return {static_cast<uint8_t>(Off + 2 + MRModRMLength(P + Off + 2)), 0};
      }
      if (M == 0xF2 && (Op2 == 0x10 || Op2 == 0x11)) {
        return {static_cast<uint8_t>(Off + 2 + MRModRMLength(P + Off + 2)), 0};
      }
    }
    return {0, 0};
  }

  // 65 (gs:) segment override on plain mov r/m, r or mov r, r/m (Windows x64 TEB/TLS prologue loads).
  if (P[0] == 0x65) {
    unsigned Off = 1;
    if (P[Off] >= 0x40 && P[Off] <= 0x4F) ++Off; // optional REX
    if (P[Off] == 0x89 || P[Off] == 0x8B) {
      return {static_cast<uint8_t>(Off + 1 + MRModRMLength(P + Off + 1)), 0};
    }
    return {0, 0};
  }

  unsigned Prefix = 0;
  bool HasRexW = false;
  if (P[0] >= 0x40 && P[0] <= 0x4F) {
    HasRexW = (P[0] & 0x08) != 0;
    Prefix = 1;
    ++P;
  }
  const uint8_t B = P[0];
  const unsigned Reg = (P[1] >> 3) & 7;
  const auto Len = [Prefix](unsigned L) { return static_cast<uint8_t>(Prefix + L); };
  if (B < 0x40 && (B & 7) < 6) { // add or adc sbb and sub xor cmp
    const unsigned Kind = (B >> 3) & 7;
    if (Kind == 2 || Kind == 3) return {0, 0}; // adc / sbb read CF
    return {Len((B & 7) < 4 ? 1 + MRModRMLength(P + 1) : (B & 7) == 4 ? 2 : 5), MRAllFlags};
  }
  if (B >= 0x50 && B <= 0x5F) return {Len(1), 0}; // push / pop r64
  if (B >= 0xB0 && B <= 0xB7) return {Len(2), 0}; // mov r8, imm8
  if (B >= 0xB8 && B <= 0xBF) return {Len(HasRexW ? 9 : 5), 0}; // mov r32, imm32 / mov r64, imm64
  switch (B) {
  case 0x63: return {Len(1 + MRModRMLength(P + 1)), 0}; // movsxd
  case 0x68: return {Len(5), 0}; // push imm32
  case 0x6A: return {Len(2), 0}; // push imm8
  case 0x80:
  case 0x81:
  case 0x83:
    if (Reg == 2 || Reg == 3) return {0, 0}; // adc / sbb
    return {Len(1 + MRModRMLength(P + 1) + (B == 0x81 ? 4 : 1)), MRAllFlags}; // includes sub rsp, imm8/imm32
  case 0x84:
  case 0x85: return {Len(1 + MRModRMLength(P + 1)), MRAllFlags}; // test
  case 0x88:
  case 0x89:
  case 0x8A:
  case 0x8B: return {Len(1 + MRModRMLength(P + 1)), 0}; // mov
  case 0x8D: return (P[1] >> 6) == 3 ? MRScanStep {0, 0} : MRScanStep {Len(1 + MRModRMLength(P + 1)), 0}; // lea
  case 0x90: return {Len(1), 0}; // nop
  case 0xA8: return {Len(2), MRAllFlags}; // test al, imm8
  case 0xA9: return {Len(5), MRAllFlags}; // test eax/rax, imm32
  case 0xC6:
  case 0xC7: return Reg != 0 ? MRScanStep {0, 0} : MRScanStep {Len(1 + MRModRMLength(P + 1) + (B == 0xC7 ? 4 : 1)), 0}; // mov r/m, imm
  case 0xF6:
  case 0xF7:
    if (Reg == 0 || Reg == 1) return {Len(1 + MRModRMLength(P + 1) + (B == 0xF7 ? 4 : 1)), MRAllFlags}; // test
    if (Reg == 2) return {Len(1 + MRModRMLength(P + 1)), 0};                                             // not
    if (Reg == 3) return {Len(1 + MRModRMLength(P + 1)), MRAllFlags};                                    // neg
    return {0, 0};
  case 0xFE:
  case 0xFF:
    if (Reg == 0 || Reg == 1) return {Len(1 + MRModRMLength(P + 1)), MRAllButCarry}; // inc / dec
    if (B == 0xFF && Reg == 6) return {Len(1 + MRModRMLength(P + 1)), 0};            // push r/m64
    return {0, 0};
  case 0x0F:
    if (P[1] == 0xB6 || P[1] == 0xB7 || P[1] == 0xBE || P[1] == 0xBF || P[1] == 0x1F ||
        P[1] == 0x10 || P[1] == 0x11 || P[1] == 0x28 || P[1] == 0x29 || P[1] == 0x57) {
      return {Len(2 + MRModRMLength(P + 2)), 0}; // movzx/movsx/nop/movups/movaps/xorps
    }
    return {0, 0};
  default: return {0, 0};
  }
}

// Windows of the scan, scanned from Address over at most 24 listed instructions. Readable(Address, Size) answers whether the bytes
// may be read (the translator: executable and not writable; the suspend handler: committed and readable -- never stricter than the
// translator, so every window the translator relied on is recognised).
template<typename ReadableFn>
inline bool MRScanKillsAllFlags(uint64_t Address, ReadableFn&& Readable) {
  unsigned Need = MRAllFlags;
  for (unsigned Count = 0; Count < 24; ++Count) {
    constexpr uint64_t Window = 16;
    if (Address + Window > 0x100000000ULL || !Readable(Address, Window)) {
      return false;
    }
    const MRScanStep Step = MRScanOne(reinterpret_cast<const uint8_t*>(Address));
    if (!Step.Length) {
      return false;
    }
    Need &= ~Step.Kills;
    if (!Need) {
      return true;
    }
    Address += Step.Length;
  }
  return false;
}
} // namespace FEXCore::Utils
