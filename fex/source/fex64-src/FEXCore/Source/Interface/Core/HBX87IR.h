// SPDX-License-Identifier: MIT
// Portions derived from FEX-Emu, Copyright (c) 2019 Ryan Houdek and FEX contributors, MIT License
// Modifications (c) 2026 MacRunner contributors, MIT
#pragma once
#include "Interface/IR/IREmitter.h"
#include "Interface/Core/HBX87Guard.h"
#include <FEXCore/Core/CoreState.h>
#include <cstdlib>
namespace FEXCore::HBX87 {
inline bool Gate(const char* name) { const char* p=std::getenv(name);return p&&p[0]=='1'&&!p[1]; }
inline bool Enabled() {
#ifdef VIXL_SIMULATOR
 return false;
#else
 static const bool v=Gate("MACRUNNER_HB_X87_FAST");return v;
#endif
}
inline bool PC24() { static const bool v=Gate("MACRUNNER_HB_X87_FAST_PC24");return v; }
// 0162: an exact-only precursor to the register region. It does not enable
// reduced precision or carry an authoritative cache through a backedge.
inline bool InlineRegionEnabled() {
#ifdef VIXL_SIMULATOR
 return false;
#else
 static const bool v=Gate("MACRUNNER_HB_X87_INLINE_REGION");return v;
#endif
}
// 0164: reserve the PE32 bank before enabling persistent-cache emission.
// The precise INLINE_REGION path remains an independent experiment.
inline bool StaticRegsEnabled() {
#ifdef VIXL_SIMULATOR
 return false;
#else
 static const bool v=Gate("MACRUNNER_HB_X87_STATIC_REGS");return v;
#endif
}
// 0210: Guest64 exact forms keep RAW80 authoritative. Never reserve the
// PE32 persistent bank: v24-v31 are Guest64 XMM8-XMM15.
inline bool Guest64Enabled() {
#ifdef VIXL_SIMULATOR
 return false;
#else
 static const bool v=Gate("MACRUNNER_HB_X87_FAST64");return v;
#endif
}
// 0213: a per-operation Guest64 guard duplicates both precision paths and
// exact fallback, expanding short real-code blocks by more than 25%.
// FAST64 admits certified counted regions with one guard per loop; isolated
// operations retain the precise RAW80 path. The explicit INLINE_REGION
// experiment and the accepted Guest32 bank remain independent.
inline bool ExactFormsEnabled(bool Guest32) { return Guest32 && StaticRegsEnabled(); }
// 0217: standalone memory conversions need no persistent x87 bank or loop
// qualification. RAW80 remains authoritative and specials keep their helper.
inline bool MemoryFormsEnabled(bool Guest32) { return ExactFormsEnabled(Guest32) || (!Guest32 && Guest64Enabled()); }
inline bool RegionEnabled(bool Guest32) { return InlineRegionEnabled() || (!Guest32 && Guest64Enabled()); }
inline bool ArithmeticEnabled(bool Guest32 = false) { return Enabled() || RegionEnabled(Guest32) || ExactFormsEnabled(Guest32); }
inline constexpr uint8_t InlineExactKindBit = 0x80;
// 0215: retain a semantic candidate for whole-loop qualification without
// emitting a guard, a double path, or speculative arithmetic per operation.
inline constexpr uint8_t RegionOnlyKindBit = 0x40;
inline constexpr uint8_t ArithmeticKindMask = 0x3f;
inline bool Supports(IR::IROps op) {
  return op==IR::OP_F80ADD||op==IR::OP_F80SUB||op==IR::OP_F80MUL||op==IR::OP_F80DIV||op==IR::OP_F80SQRT;
}
template<class Builder> struct GuardIR {
  Builder& B; using V=IR::Ref; static constexpr auto S=IR::OpSize::i64Bit;
  V C(uint64_t x){return B._Constant(static_cast<int64_t>(x));}
  V And(V a,V d){return B._And(S,a,d);} V Or(V a,V d){return B._Or(S,a,d);}
  V Xor(V a,V d){return B._Xor(S,a,d);} V Sub(V a,V d){return B._Sub(S,a,d);}
  V Shl(V a,V n){return B._Lshl(S,a,n);} V Shr(V a,V n){return B._Lshr(S,a,n);}
  V Clz(V a){return B._CountLeadingZeroes(S,a);}
};
template<class Builder>
IR::Ref Emit(Builder& B,IR::IROps op,IR::Ref a,IR::Ref d,bool Guest32 = false) {
  const Kind k=op==IR::OP_F80ADD?Add:op==IR::OP_F80SUB?Sub:op==IR::OP_F80MUL?Mul:op==IR::OP_F80DIV?Div:Sqrt;
  const auto Q=IR::OpSize::i128Bit, D=IR::OpSize::i64Bit;
  GuardIR<Builder> g{B};
  const bool LegacyExact=InlineRegionEnabled() || ExactFormsEnabled(Guest32);
  // RegionOnly never consumes a CW register: admission reads Frame once,
  // and declined candidates use the original helper. Do not create a load.
  if(!LegacyExact && !Guest32 && Guest64Enabled())
    return B._HBX87FastCW(a,d,B._InlineConstant(0),uint8_t(k)|InlineExactKindBit|RegionOnlyKindBit);
  IR::Ref cw=B._LoadContextGPR(IR::OpSize::i16Bit,offsetof(FEXCore::Core::CPUState,FCW));
  if(LegacyExact) return B._HBX87FastCW(a,d,cw,uint8_t(k)|InlineExactKindBit);
  static const bool early=Gate("MACRUNNER_HB_X87_EARLY_FCW");
  if(early) return B._HBX87FastCW(a,d,cw,uint8_t(k));
  IR::Ref as=B._VExtractToGPR(Q,D,a,0),ae=B._VExtractToGPR(Q,D,a,1);
  IR::Ref ds=k==Sqrt?as:B._VExtractToGPR(Q,D,d,0);
  IR::Ref de=k==Sqrt?ae:B._VExtractToGPR(Q,D,d,1);
  auto cls=Guard(g,cw,as,ae,ds,de,k,PC24());
  return B._HBX87Fast(a,d,cls,uint8_t(k));
}
}
