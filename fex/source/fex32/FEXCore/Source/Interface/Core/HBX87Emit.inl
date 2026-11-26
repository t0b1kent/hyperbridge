// SPDX-License-Identifier: MIT
// Portions derived from FEX-Emu, Copyright (c) 2019 Ryan Houdek and FEX contributors, MIT License
// Modifications (c) 2026 MacRunner contributors, MIT
// Included at the BEGINNING of Arm64JITCore::Op_Unhandled.
// Full FEX integration NOT BUILT. Uses only TMP1..TMP4, VTMP1..VTMP2.
using namespace ARMEmitter;
auto HBStats = [&](unsigned id) {
  if (!FEXCore::HBX87::Stats::Enabled()) return;
  LoadConstant(Size::i64Bit,TMP1,reinterpret_cast<uintptr_t>(&FEXCore::HBX87::Stats::Values[id]));
  if (CTX->HostFeatures.SupportsAtomics) {
    LoadConstant(Size::i64Bit,TMP2,1);
    ldaddal(SubRegSize::i64Bit,TMP2,TMP2,TMP1);
  } else {
    BackwardLabel Retry;
    (void)Bind(&Retry);
    ldaxr(SubRegSize::i64Bit,TMP2,TMP1);
    add(Size::i64Bit,TMP3,TMP2,1);
    stlxr(SubRegSize::i64Bit,TMP4,TMP3,TMP1);
    (void)cbnz(Size::i32Bit,TMP4,&Retry);
  }
  // One bounded stderr witness per outcome; exact final values also survive
  // externally bounded Wine termination in the already owned mapped file.
  ForwardLabel SkipStatsSnapshot;
  (void)cbnz(Size::i64Bit,TMP2,&SkipStatsSnapshot);
  IR::IROp_F80Add Dummy; std::memset(&Dummy,0,sizeof(Dummy));
  Dummy.Header.Op=IR::OP_F80ADD; Dummy.Header.Size=IR::OpSize::i128Bit;
  FallbackInfo Info {};
  if (!InterpreterOps::GetFallbackHandler(&Dummy.Header,&Info) || Info.ABI!=FABI_F80_I16_F80_F80_PTR) std::abort();
  mrs(TMP1,SystemRegister::FPSR);
  stp<IndexType::PRE>(XReg::lr,TMP1,Reg::rsp,-16);
  mov(VTMP2.Q(),VTMP1.Q());
  ldr(TMP1,FALLBACK_HANDLER_OFFSET(Info.HandlerIndex,ABIHandler));
  LoadConstant(Size::i64Bit,TMP4,reinterpret_cast<uintptr_t>(&FEXCore::HBX87::StatsSnapshot));
  blr(TMP1);
  ldp<IndexType::POST>(XReg::lr,TMP1,Reg::rsp,16);
  msr(SystemRegister::FPSR,TMP1);
  (void)Bind(&SkipStatsSnapshot);
};
auto HBObserve = [&](unsigned id) {
  HBStats(id); // first twelve categories have the same numbering
  if (!FEXCore::HBX87::Coverage::Enabled()) return;
  LOGMAN_THROW_A_FMT(FEXCore::HBX87::Coverage::Shared && CTX->HostFeatures.SupportsAtomics,
                    "HB x87 coverage requires mapped storage and LSE");
  LoadConstant(Size::i64Bit,TMP1,reinterpret_cast<uintptr_t>(&FEXCore::HBX87::Coverage::Shared->outcomes[id]));
  LoadConstant(Size::i64Bit,TMP2,1);
  ldaddal(SubRegSize::i64Bit,TMP2,TMP2,TMP1);
};
auto HBCount = [&](unsigned id, ARMEmitter::VRegister Value) {
  if (!FEXCore::HBX87::Proof()) return;
  LOGMAN_THROW_A_FMT(CTX->HostFeatures.SupportsAtomics, "HB x87 proof requires LSE");
  ForwardLabel Skip;
  LoadConstant(Size::i64Bit,TMP1,reinterpret_cast<uintptr_t>(&FEXCore::HBX87::Counters[id]));
  LoadConstant(Size::i64Bit,TMP2,1);
  ldaddal(SubRegSize::i64Bit,TMP2,TMP2,TMP1); // old count in TMP2
  add(Size::i64Bit,TMP3,TMP2,1);
  and_(Size::i64Bit,TMP3,TMP3,TMP2); // n & (n-1), preserves NZCV
  (void)cbnz(Size::i64Bit,TMP3,&Skip);
  IR::IROp_F80Add Dummy; memset(&Dummy,0,sizeof(Dummy)); Dummy.Header.Op=IR::OP_F80ADD;Dummy.Header.Size=IR::OpSize::i128Bit;
  FallbackInfo ProofInfo{};
  LOGMAN_THROW_A_FMT(InterpreterOps::GetFallbackHandler(&Dummy.Header,&ProofInfo),"No F80 ABI for proof");
  LOGMAN_THROW_A_FMT(ProofInfo.ABI==FABI_F80_I16_F80_F80_PTR,"Unexpected F80 proof ABI");
  // Preserve FPSR across the diagnostic wrapper as well as across speculative FP.
  mrs(TMP1,SystemRegister::FPSR);
  stp<IndexType::PRE>(XReg::lr,TMP1,Reg::rsp,-16);
  mov(VTMP1.Q(),Value.Q());
  mov(VTMP2.Q(),VTMP1.Q());
  ldr(TMP1,FALLBACK_HANDLER_OFFSET(ProofInfo.HandlerIndex,ABIHandler));
  LoadConstant(Size::i64Bit,TMP4,reinterpret_cast<uintptr_t>(&FEXCore::HBX87::Report));
  blr(TMP1);
  ldp<IndexType::POST>(XReg::lr,TMP1,Reg::rsp,16);
  msr(SystemRegister::FPSR,TMP1);
  mov(Value.Q(),VTMP1.Q());
  (void)Bind(&Skip);
};
#include "Interface/Core/HBX87FPSR.inl"
#include "Interface/Core/HBX87ScaleEmit.inl"
// 0167: signed m16/m32 -> RAW80 is exact for every FCW. No host FP, NZCV,
// FPSR, precision reduction or exception state is touched. The usual x87
// push/stack fault handling remains in the frontend. FILD m64 uses its old
// exact integer IR; FI arithmetic shares these same 16/32-bit converter forms.
if (FEXCore::HBX87::ExactFormsEnabled(!CTX->Config.Is64BitMode()) &&
    IROp->Op == IR::OP_F80CVTTOINT) {
  const auto Cvt = IROp->C<IR::IROp_F80CVTToInt>();
  if (Cvt->SrcSize == IR::OpSize::i16Bit || Cvt->SrcSize == IR::OpSize::i32Bit) {
    ForwardLabel Pack;
    sbfx(Size::i64Bit, TMP2, GetReg(Cvt->Src), 0, IR::OpSizeAsBits(Cvt->SrcSize));
    asr(Size::i64Bit, TMP1, TMP2, 63);
    eor(Size::i64Bit, TMP2, TMP2, TMP1);
    sub(Size::i64Bit, TMP2, TMP2, TMP1); // abs, including signed minimum
    and_(Size::i64Bit, TMP1, TMP1, 0x8000);
    (void)cbz(Size::i64Bit, TMP2, &Pack);
    clz(Size::i64Bit, TMP3, TMP2);
    lslv(Size::i64Bit, TMP2, TMP2, TMP3);
    LoadConstant(Size::i64Bit, TMP4, 16383 + 63);
    sub(Size::i64Bit, TMP3, TMP4, TMP3);
    orr(Size::i64Bit, TMP1, TMP1, TMP3);
    (void)Bind(&Pack);
    fmov(Size::i64Bit, VTMP1.D(), TMP2);
    fmov(Size::i64Bit, VTMP1.D(), TMP1, true);
    mov(GetVReg(Node).Q(), VTMP1.Q());
    HBStats(Cvt->SrcSize == IR::OpSize::i16Bit ? FEXCore::HBX87::Stats::IntLoad16Hit :
            FEXCore::HBX87::Stats::IntLoad32Hit);
    return;
  }
}
// Exact binary32/64 -> F80 for normal or signed-zero inputs. Specials/subnormals
// retain the original converter. No additional guest memory read.
// 0218: compact Guest64 packing, with the same exact domain and RAW80 fallback.
// Shift discards the source sign/exponent; insert the explicit integer bit.
// Zero and subnormal share the release pack; diagnostics retain their outcomes.
// 0219 E: retain the source sign in a bounded 16-bit word, insert the final
// exponent once, and share the normal/subnormal bias. RAW80 remains exact.
if (CTX->Config.Is64BitMode() && FEXCore::HBX87::Guest64Enabled() && IROp->Op == IR::OP_F80CVTTO) {
  const auto Cvt = IROp->C<IR::IROp_F80CVTTo>();
  if (Cvt->SrcSize == IR::OpSize::i32Bit || Cvt->SrcSize == IR::OpSize::i64Bit) {
    const bool D = Cvt->SrcSize == IR::OpSize::i64Bit;
    const unsigned F = D ? 52 : 23, Shift = D ? 11 : 40, Bias = D ? 1023 : 127;
    const unsigned ExpMax = D ? 2047 : 255, SignBit = D ? 63 : 31;
    const bool Diagnostic = FEXCore::HBX87::Stats::Enabled() || FEXCore::HBX87::Proof() || FEXCore::HBX87::Coverage::Enabled();
    ForwardLabel Slow, Subnormal, Pack, Done;
    auto PackRaw = [&]() {
      // 0219: both halves are final after admission; no scratch vector copy.
      const auto Dst = GetVReg(Node);
      bfxil(Size::i64Bit, TMP1, TMP3, 0, 15);
      fmov(Size::i64Bit, Dst.D(), TMP2);
      fmov(Size::i64Bit, Dst.D(), TMP1, true);
    };
    umov<SubRegSize::i64Bit>(TMP2, GetVReg(Cvt->X80Src), 0);
    // i32 inputs may have unrelated upper lane bits. Bound the extraction
    // explicitly so the F80 high word has zero padding above bit 15.
    ubfx(Size::i64Bit, TMP1, TMP2, SignBit - 15, 16);
    ubfx(Size::i64Bit, TMP3, TMP2, F, D ? 11 : 8);
    sub(Size::i64Bit, TMP4, TMP3, ExpMax);
    (void)cbz(Size::i64Bit, TMP4, &Slow);
    LoadConstant(Size::i64Bit, TMP4, 16383 - Bias);
    (void)cbz(Size::i64Bit, TMP3, &Subnormal);
    add(Size::i64Bit, TMP3, TMP3, TMP4);
    lsl(Size::i64Bit, TMP2, TMP2, Shift);
    orr(Size::i64Bit, TMP2, TMP2, UINT64_C(1) << 63);
    (void)b(&Pack);
    (void)Bind(&Subnormal);
    and_(Size::i64Bit, TMP2, TMP2, (UINT64_C(1) << F) - 1);
    // At zero, TMP2 and TMP3 are already zero; common pack keeps its sign.
    (void)cbz(Size::i64Bit, TMP2, &Pack);
    clz(Size::i64Bit, TMP3, TMP2);
    lslv(Size::i64Bit, TMP2, TMP2, TMP3);
    add(Size::i64Bit, TMP4, TMP4, 64 - F);
    sub(Size::i64Bit, TMP3, TMP4, TMP3);
    if (Diagnostic) {
      PackRaw();
      HBStats(D ? FEXCore::HBX87::Stats::Load64Subnormal : FEXCore::HBX87::Stats::Load32Subnormal);
      HBObserve(FEXCore::HBX87::Coverage::CvtHit);
      (void)b(&Done);
    }
    (void)Bind(&Pack);
    PackRaw();
    HBCount(D ? 27 : 25, GetVReg(Node));
    HBObserve(FEXCore::HBX87::Coverage::CvtHit);
    (void)b(&Done);
    (void)Bind(&Slow);
    HBCount(D ? 28 : 26, GetVReg(Cvt->X80Src));
    HBObserve(FEXCore::HBX87::Coverage::CvtReject);
    FallbackInfo Info {};
    LOGMAN_THROW_A_FMT(InterpreterOps::GetFallbackHandler(IROp, &Info), "Missing F80 conversion");
    str<IndexType::PRE>(XReg::lr, Reg::rsp, -16);
    if (D) fmov(VTMP1.D(), GetVReg(Cvt->X80Src).D());
    else fmov(VTMP1.S(), GetVReg(Cvt->X80Src).S());
    ldr(TMP1, FALLBACK_HANDLER_OFFSET(Info.HandlerIndex, ABIHandler));
    ldr(TMP4, FALLBACK_HANDLER_OFFSET(Info.HandlerIndex, Func));
    blr(TMP1);
    ldr<IndexType::POST>(XReg::lr, Reg::rsp, 16);
    mov(GetVReg(Node).Q(), VTMP1.Q());
    (void)Bind(&Done);
    return;
  }
}
const bool HBStaticLoad = FEXCore::HBX87::MemoryFormsEnabled(!CTX->Config.Is64BitMode());
if ((FEXCore::HBX87::Enabled() || HBStaticLoad) && IROp->Op==IR::OP_F80CVTTO) {
  const auto Cvt=IROp->C<IR::IROp_F80CVTTo>();
  if(Cvt->SrcSize==IR::OpSize::i32Bit || Cvt->SrcSize==IR::OpSize::i64Bit) {
    const bool D=Cvt->SrcSize==IR::OpSize::i64Bit;
    const unsigned f=D?52:23,shift=D?11:40,bias=D?1023:127,expmax=D?2047:255;
    const uint64_t frac=(UINT64_C(1)<<f)-1;
    const bool Subnormals = HBStaticLoad || FEXCore::HBX87::Gate("MACRUNNER_HB_X87_FAST_LOAD_SUBNORMAL");
    ForwardLabel Slow,Zero,Subnormal,Pack,Done;
    umov<SubRegSize::i64Bit>(TMP2,GetVReg(Cvt->X80Src),0);
    if(!D)uxtw(Size::i64Bit,TMP2,TMP2);
    and_(Size::i64Bit,TMP3,TMP2,D?UINT64_C(0x7fffffffffffffff):UINT64_C(0x7fffffff));
    (void)cbz(Size::i64Bit,TMP3,&Zero);
    lsr(Size::i64Bit,TMP3,TMP3,f);
    (void)cbz(Size::i64Bit,TMP3,Subnormals?&Subnormal:&Slow);
    sub(Size::i64Bit,TMP4,TMP3,expmax);
    (void)cbz(Size::i64Bit,TMP4,&Slow);
    LoadConstant(Size::i64Bit,TMP4,16383-bias);
    add(Size::i64Bit,TMP3,TMP3,TMP4);
    lsr(Size::i64Bit,TMP4,TMP2,D?48:16);
    and_(Size::i64Bit,TMP4,TMP4,0x8000);
    orr(Size::i64Bit,TMP3,TMP3,TMP4);
    and_(Size::i64Bit,TMP2,TMP2,frac);
    orr(Size::i64Bit,TMP2,TMP2,UINT64_C(1)<<f);
    lsl(Size::i64Bit,TMP2,TMP2,shift);
    (void)b(&Pack);
    if(Subnormals) {
      (void)Bind(&Subnormal);
      // Exact binary subnormal normalization; no host FP/rounding/status writes.
      lsr(Size::i64Bit,TMP3,TMP2,D?48:16);
      and_(Size::i64Bit,TMP3,TMP3,0x8000);
      and_(Size::i64Bit,TMP2,TMP2,frac);
      clz(Size::i64Bit,TMP4,TMP2);
      lslv(Size::i64Bit,TMP2,TMP2,TMP4);
      // Save normalized significand while recording this actual subnormal hit.
      fmov(Size::i64Bit,VTMP1.D(),TMP2);
      LoadConstant(Size::i64Bit,TMP2,16383+64-bias-f);
      sub(Size::i64Bit,TMP4,TMP2,TMP4);
      orr(Size::i64Bit,TMP3,TMP3,TMP4);
      fmov(Size::i64Bit,VTMP1.D(),TMP3,true);
      mov(GetVReg(Node).Q(),VTMP1.Q());
      HBStats(D?FEXCore::HBX87::Stats::Load64Subnormal:FEXCore::HBX87::Stats::Load32Subnormal);
      HBObserve(FEXCore::HBX87::Coverage::CvtHit);
      (void)b(&Done);
    }
    (void)Bind(&Zero);
    lsr(Size::i64Bit,TMP3,TMP2,D?48:16);
    and_(Size::i64Bit,TMP3,TMP3,0x8000);
    LoadConstant(Size::i64Bit,TMP2,0);
    (void)Bind(&Pack);
    fmov(Size::i64Bit,VTMP1.D(),TMP2);
    fmov(Size::i64Bit,VTMP1.D(),TMP3,true);
    mov(GetVReg(Node).Q(),VTMP1.Q());
    HBCount(D?27:25,GetVReg(Node));
    HBObserve(FEXCore::HBX87::Coverage::CvtHit);
    (void)b(&Done);
    (void)Bind(&Slow);
    HBCount(D?28:26,GetVReg(Cvt->X80Src));
    HBObserve(FEXCore::HBX87::Coverage::CvtReject);
    // Same call protocol as the original F32/F64 -> F80 case; no recursive
    // re-entry through this enrichment and no second guest-memory load.
    FallbackInfo OriginalInfo{};
    LOGMAN_THROW_A_FMT(InterpreterOps::GetFallbackHandler(IROp,&OriginalInfo),"Missing F80 conversion");
    str<IndexType::PRE>(XReg::lr,Reg::rsp,-16);
    if(D)fmov(VTMP1.D(),GetVReg(Cvt->X80Src).D());
    else fmov(VTMP1.S(),GetVReg(Cvt->X80Src).S());
    ldr(TMP1,FALLBACK_HANDLER_OFFSET(OriginalInfo.HandlerIndex,ABIHandler));
    ldr(TMP4,FALLBACK_HANDLER_OFFSET(OriginalInfo.HandlerIndex,Func));
    blr(TMP1);
    ldr<IndexType::POST>(XReg::lr,Reg::rsp,16);
    mov(GetVReg(Node).Q(),VTMP1.Q());
    (void)Bind(&Done);
    return;
  }
}
#include "Interface/Core/HBX87StoreEmit.inl"
#include "Interface/Core/HBX87EarlyEmit.inl"
if(IROp->Op==IR::OP_HBX87FAST) {
 const auto Op=IROp->C<IR::IROp_HBX87Fast>();
 const auto A=GetVReg(Op->X80Src1),D=GetVReg(Op->X80Src2),Dst=GetVReg(Node);
 const auto Class=GetReg(Op->Class);
 const auto kind=static_cast<FEXCore::HBX87::Kind>(Op->Kind);
 LOGMAN_THROW_A_FMT(kind<=FEXCore::HBX87::Sqrt,"Invalid HB x87 opcode");
 ForwardLabel PreSlow,FPCRSlow,RangeSlow,Path24,Done;
 and_(Size::i64Bit,TMP1,Class,3);
 (void)cbz(Size::i64Bit,TMP1,&PreSlow);
 mrs(TMP1,SystemRegister::FPCR);
 LoadConstant(Size::i64Bit,TMP2,UINT64_C(0x00c09f03));
 and_(Size::i64Bit,TMP1,TMP1,TMP2);
 (void)cbnz(Size::i64Bit,TMP1,&FPCRSlow);
 (void)tbnz(Class,1,&Path24);
 auto EmitPrecision=[&](bool isDouble) {
   unsigned f=isDouble?52:23,shift=isDouble?11:40,bias=isDouble?1023:127;
   unsigned maxNormalExp=isDouble?2046:254;
   uint64_t absMask=isDouble?UINT64_C(0x7fffffffffffffff):UINT64_C(0x7fffffff);
   auto PackInput=[&](auto Src,auto VDst) {
     ForwardLabel Zero,Finish;
     umov<SubRegSize::i64Bit>(TMP3,Src,1);
     and_(Size::i64Bit,TMP4,TMP3,0x8000);
     lsl(Size::i64Bit,TMP4,TMP4,isDouble?48:16);
     and_(Size::i64Bit,TMP3,TMP3,0x7fff);
     (void)cbz(Size::i64Bit,TMP3,&Zero);
     LoadConstant(Size::i64Bit,TMP2,16383-bias);
     sub(Size::i64Bit,TMP3,TMP3,TMP2);
     lsl(Size::i64Bit,TMP3,TMP3,f);
     orr(Size::i64Bit,TMP4,TMP4,TMP3);
     umov<SubRegSize::i64Bit>(TMP2,Src,0);
     lsr(Size::i64Bit,TMP2,TMP2,shift);
     and_(Size::i64Bit,TMP2,TMP2,(UINT64_C(1)<<f)-1);
     orr(Size::i64Bit,TMP4,TMP4,TMP2);
     (void)b(&Finish);
     (void)Bind(&Zero);
     (void)Bind(&Finish);
     if(isDouble)fmov(Size::i64Bit,VDst.D(),TMP4);
     else fmov(Size::i32Bit,VDst.S(),TMP4);
   };
   PackInput(A,VTMP1);
   if(kind!=FEXCore::HBX87::Sqrt)PackInput(D,VTMP2);
   mrs(TMP1,SystemRegister::FPSR);
   if(isDouble) {
     switch(kind){
      case FEXCore::HBX87::Add:fadd(VTMP1.D(),VTMP1.D(),VTMP2.D());break;
      case FEXCore::HBX87::Sub:fsub(VTMP1.D(),VTMP1.D(),VTMP2.D());break;
      case FEXCore::HBX87::Mul:fmul(VTMP1.D(),VTMP1.D(),VTMP2.D());break;
      case FEXCore::HBX87::Div:fdiv(VTMP1.D(),VTMP1.D(),VTMP2.D());break;
      case FEXCore::HBX87::Sqrt:fsqrt(VTMP1.D(),VTMP1.D());break;
     }
   } else {
     switch(kind){
      case FEXCore::HBX87::Add:fadd(VTMP1.S(),VTMP1.S(),VTMP2.S());break;
      case FEXCore::HBX87::Sub:fsub(VTMP1.S(),VTMP1.S(),VTMP2.S());break;
      case FEXCore::HBX87::Mul:fmul(VTMP1.S(),VTMP1.S(),VTMP2.S());break;
      case FEXCore::HBX87::Div:fdiv(VTMP1.S(),VTMP1.S(),VTMP2.S());break;
      case FEXCore::HBX87::Sqrt:fsqrt(VTMP1.S(),VTMP1.S());break;
     }
   }
   HBRestoreFPSR(); // original FPSR restored if changed
   umov<SubRegSize::i64Bit>(TMP2,VTMP1,0);
   if(!isDouble)uxtw(Size::i64Bit,TMP2,TMP2);
   ForwardLabel ZeroResult,PackResult;
   and_(Size::i64Bit,TMP3,TMP2,absMask);
   (void)cbz(Size::i64Bit,TMP3,&ZeroResult);
   lsr(Size::i64Bit,TMP3,TMP3,f);
   sub(Size::i64Bit,TMP3,TMP3,2);
   (void)tbnz(TMP3,63,&RangeSlow);
   sub(Size::i64Bit,TMP4,TMP3,maxNormalExp-2);
   (void)tbz(TMP4,63,&RangeSlow);
   // Recover F80 exponent + sign. No FPR/GPR source is overwritten before acceptance.
   add(Size::i64Bit,TMP3,TMP3,2);
   LoadConstant(Size::i64Bit,TMP4,16383-bias);
   add(Size::i64Bit,TMP3,TMP3,TMP4);
   lsr(Size::i64Bit,TMP4,TMP2,isDouble?48:16);
   and_(Size::i64Bit,TMP4,TMP4,0x8000);
   orr(Size::i64Bit,TMP3,TMP3,TMP4);
   and_(Size::i64Bit,TMP2,TMP2,(UINT64_C(1)<<f)-1);
   orr(Size::i64Bit,TMP2,TMP2,UINT64_C(1)<<f);
   lsl(Size::i64Bit,TMP2,TMP2,shift);
   (void)b(&PackResult);
   (void)Bind(&ZeroResult);
   (void)tbz(Class,2,&RangeSlow); // zero from underflow is NEVER automatically accepted
   lsr(Size::i64Bit,TMP3,TMP2,isDouble?48:16);
   and_(Size::i64Bit,TMP3,TMP3,0x8000);
   LoadConstant(Size::i64Bit,TMP2,0);
   (void)Bind(&PackResult);
   fmov(Size::i64Bit,VTMP1.D(),TMP2);
   fmov(Size::i64Bit,VTMP1.D(),TMP3,true);
   mov(Dst.Q(),VTMP1.Q());
   HBCount(unsigned(kind)*5+(isDouble?0:1),Dst);
   HBObserve(isDouble?FEXCore::HBX87::Coverage::Hit53:FEXCore::HBX87::Coverage::Hit24);
   (void)b(&Done);
 };
 EmitPrecision(true);
 (void)Bind(&Path24);
 EmitPrecision(false);
 auto EmitOriginal=[&](unsigned reason) {
   HBCount(unsigned(kind)*5+reason,A);
   HBObserve(reason==2?FEXCore::HBX87::Coverage::RejectInputDomain:
             reason==3?FEXCore::HBX87::Coverage::RejectFPCR:FEXCore::HBX87::Coverage::RejectRange);
   if(kind==FEXCore::HBX87::Sqrt) {
     IR::IROp_F80SQRT Original; memset(&Original,0,sizeof(Original));
     Original.Header=*IROp;Original.Header.Op=IR::OP_F80SQRT;
     Original.X80Src=Op->X80Src1;
     Op_Unhandled(&Original.Header,Node);
   } else {
     IR::IROp_F80Add Original; memset(&Original,0,sizeof(Original));
     Original.Header=*IROp;
     Original.Header.Op=kind==FEXCore::HBX87::Add?IR::OP_F80ADD:kind==FEXCore::HBX87::Sub?IR::OP_F80SUB:kind==FEXCore::HBX87::Mul?IR::OP_F80MUL:IR::OP_F80DIV;
     Original.X80Src1=Op->X80Src1;Original.X80Src2=Op->X80Src2;
     Op_Unhandled(&Original.Header,Node);
   }
   (void)b(&Done);
 };
 (void)Bind(&PreSlow); EmitOriginal(2);
 (void)Bind(&FPCRSlow); EmitOriginal(3);
 (void)Bind(&RangeSlow); EmitOriginal(4);
 (void)Bind(&Done);
 return;
}
