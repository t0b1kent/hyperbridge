// SPDX-License-Identifier: MIT
// Modifications (c) 2026 MacRunner contributors, MIT
// FST/FSTP m32/m64: exact integer conversion, no speculative FP/NZCV writes.
// The static Guest32 mode reuses this converter for real memory forms; it does
// not require the DEC/JNZ arithmetic-loop qualifier or a double input value.
const bool HBStaticStore = FEXCore::HBX87::ExactFormsEnabled(!CTX->Config.Is64BitMode());
const bool HBGuest64Store = CTX->Config.Is64BitMode() && FEXCore::HBX87::Guest64Enabled();
if (((FEXCore::HBX87::Enabled() && FEXCore::HBX87::Gate("MACRUNNER_HB_X87_FAST_STORE")) || HBStaticStore || HBGuest64Store) && IROp->Op == IR::OP_F80CVT &&
    (IROp->Size == IR::OpSize::i32Bit || IROp->Size == IR::OpSize::i64Bit)) {
  const bool D = IROp->Size == IR::OpSize::i64Bit;
  const auto Src = GetVReg(IROp->Args[0]);
  const auto Dst = GetVReg(Node);
  const unsigned Fraction = D ? 52 : 23, Shift = D ? 11 : 40;
  const unsigned MinExp = 16383 - (D ? 1022 : 126), MaxExp = 16383 + (D ? 1023 : 127);
  const uint64_t LowMask = (UINT64_C(1) << Shift) - 1;
  // Guest64 admits only exactly representable normal values and signed zero.
  // Integer packing is independent of PC, RC and exception masks: there is
  // no rounding, host FP/FPSR write or newly raised exception. Other RAW80
  // values retain the original converter and its guest exception protocol.
  const bool Round = !HBGuest64Store && (HBStaticStore || FEXCore::HBX87::Gate("MACRUNNER_HB_X87_FAST_STORE_ROUND"));
  const bool Stats = FEXCore::HBX87::Stats::Enabled();
  // 0218: pack the explicit integer bit with an exponent one smaller.
  // ADD replaces fraction masking + exponent shift + OR; BFI inserts sign.
  // All rejecting guards precede Dst writes; no host FP/NZCV is changed.
  if (HBGuest64Store) {
    // Precision provenance is established in the pre-RA x87 stack pass.
    // Emission must never interpret post-RA register arguments as SSA nodes.
    const bool ProvenRoundedPack = IROp->ElementSize == IR::OpSize::i16Bit;
    const bool ProvenLowBits = ProvenRoundedPack || IROp->ElementSize == IR::OpSize::iUnsized;
    if (ProvenRoundedPack) {
      // 0219: certified same-or-wider load -> FRNDINT -> store needs no
      // low-bit/range/FCW guard or helper. The rounding operation itself and
      // its guest exception/stack protocol remain the original precise path.
      // Finite nonzero outputs are normal integers; specials are quieted by
      // the unchanged load/round operation or the stack-fault selection.
      ForwardLabel FiniteRounded, PackRounded;
      umov<SubRegSize::i64Bit>(TMP2, Src, 0);
      umov<SubRegSize::i64Bit>(TMP1, Src, 1);
      and_(Size::i64Bit, TMP3, TMP1, 0x7fff);
      LoadConstant(Size::i64Bit, TMP4, MinExp);
      sub(Size::i64Bit, TMP3, TMP3, TMP4);
      lsr(Size::i64Bit, TMP2, TMP2, Shift);
      (void)cbz(Size::i64Bit, TMP2, &PackRounded);
      (void)tbz(TMP3, 14, &FiniteRounded);
      // Low target exponent bits become ExpMax-1; the explicit integer bit
      // in TMP2 supplies the remaining one when the exponent is packed.
      orr(Size::i64Bit, TMP3, TMP3, D ? 2046 : 254);
      (void)Bind(&FiniteRounded);
      add(Size::i64Bit, TMP2, TMP2, TMP3, ShiftType::LSL, Fraction);
      (void)Bind(&PackRounded);
      lsr(Size::i64Bit, TMP1, TMP1, 15);
      bfi(Size::i64Bit, TMP2, TMP1, D ? 63 : 31, 1);
      if (D) fmov(Size::i64Bit, Dst.D(), TMP2);
      else fmov(Size::i32Bit, Dst.S(), TMP2);
      HBStats(D ? FEXCore::HBX87::Stats::Store64Hit : FEXCore::HBX87::Stats::Store32Hit);
      return;
    }
    ForwardLabel Slow64, NotNormal64, Pack64, Done64, Domain64, Range64, Rounding64;
    umov<SubRegSize::i64Bit>(TMP2, Src, 0);
    if (!Stats && !ProvenLowBits) {
      // 0219F: nonzero discarded bits always require the original converter,
      // regardless of exponent/tag classification. Reject before reading and
      // checking the upper limb. Keep diagnostic reason precedence unchanged.
      and_(Size::i64Bit, TMP4, TMP2, LowMask);
      (void)cbnz(Size::i64Bit, TMP4, &Slow64);
    }
    umov<SubRegSize::i64Bit>(TMP1, Src, 1);
    and_(Size::i64Bit, TMP3, TMP1, 0x7fff);
    (void)tbz(TMP2, 63, &NotNormal64);
    LoadConstant(Size::i64Bit, TMP4, MinExp);
    // 0219: retain E-MinExp for packing; the unsigned interval is unchanged.
    sub(Size::i64Bit, TMP3, TMP3, TMP4);
    (void)tbnz(TMP3, 63, Stats ? &Range64 : &Slow64);
    sub(Size::i64Bit, TMP4, TMP3, MaxExp - MinExp + 1);
    (void)tbz(TMP4, 63, Stats ? &Range64 : &Slow64);
    if (Stats && !ProvenLowBits) {
      and_(Size::i64Bit, TMP4, TMP2, LowMask);
      (void)cbnz(Size::i64Bit, TMP4, Stats ? &Rounding64 : &Slow64);
    }
    lsr(Size::i64Bit, TMP2, TMP2, Shift);
    add(Size::i64Bit, TMP2, TMP2, TMP3, ShiftType::LSL, Fraction);
    (void)b(&Pack64);
    (void)Bind(&NotNormal64);
    orr(Size::i64Bit, TMP4, TMP3, TMP2);
    (void)cbnz(Size::i64Bit, TMP4, Stats ? &Domain64 : &Slow64);
    // TMP3 | TMP2 == 0 proves both already zero.
    (void)Bind(&Pack64);
    lsr(Size::i64Bit, TMP1, TMP1, 15);
    bfi(Size::i64Bit, TMP2, TMP1, D ? 63 : 31, 1);
    if (D) fmov(Size::i64Bit, Dst.D(), TMP2);
    else fmov(Size::i32Bit, Dst.S(), TMP2);
    HBStats(D ? FEXCore::HBX87::Stats::Store64Hit : FEXCore::HBX87::Stats::Store32Hit);
    (void)b(&Done64);
    if (Stats) {
      auto Reject64 = [&](ForwardLabel& Label, unsigned Reason) {
        (void)Bind(&Label); HBStats(Reason); (void)b(&Slow64);
      };
      Reject64(Domain64, FEXCore::HBX87::Stats::StoreDomain);
      Reject64(Range64, FEXCore::HBX87::Stats::StoreRange);
      Reject64(Rounding64, FEXCore::HBX87::Stats::StoreRounding);
    }
    (void)Bind(&Slow64);
    FallbackInfo Info {};
    LOGMAN_THROW_A_FMT(InterpreterOps::GetFallbackHandler(IROp, &Info), "Missing exact F80 store converter");
    str<IndexType::PRE>(XReg::lr, Reg::rsp, -16);
    mov(VTMP1.Q(), Src.Q());
    ldr(TMP1, FALLBACK_HANDLER_OFFSET(Info.HandlerIndex, ABIHandler));
    ldr(TMP4, FALLBACK_HANDLER_OFFSET(Info.HandlerIndex, Func));
    blr(TMP1);
    ldr<IndexType::POST>(XReg::lr, Reg::rsp, 16);
    if (D) fmov(Dst.D(), VTMP1.D());
    else fmov(Dst.S(), VTMP1.S());
    (void)Bind(&Done64);
    return;
  }
  ForwardLabel Slow, Input, Zero, Pack, Done;
  ForwardLabel PC64Slow, RCSlow, UnmaskedSlow, PCSlow, DomainSlow, RangeSlow, RoundingSlow;
  if (!HBGuest64Store) {
  ldrh(TMP1, STATE, offsetof(FEXCore::Core::CPUState, FCW));
  if (Stats) {
    and_(Size::i64Bit,TMP2,TMP1,0x300);
    eor(Size::i64Bit,TMP2,TMP2,0x300);
    (void)cbz(Size::i64Bit,TMP2,&PC64Slow);
    and_(Size::i64Bit,TMP2,TMP1,0xc00);
    (void)cbnz(Size::i64Bit,TMP2,&RCSlow);
    and_(Size::i64Bit,TMP2,TMP1,0x3f);
    sub(Size::i64Bit,TMP2,TMP2,0x3f);
    (void)cbnz(Size::i64Bit,TMP2,&UnmaskedSlow);
  }
  LoadConstant(Size::i64Bit, TMP4, 0xf3f);
  and_(Size::i64Bit, TMP1, TMP1, TMP4);
  sub(Size::i64Bit, TMP1, TMP1, 0x23f);
  (void)cbz(Size::i64Bit, TMP1, &Input);
  if (FEXCore::HBX87::PC24() || HBStaticStore) {
    add(Size::i64Bit, TMP1, TMP1, 0x200);
    (void)cbnz(Size::i64Bit, TMP1, Stats?&PCSlow:&Slow);
  } else {
    (void)b(Stats?&PCSlow:&Slow);
  }
  }
  (void)Bind(&Input);
  umov<SubRegSize::i64Bit>(TMP2, Src, 0);
  umov<SubRegSize::i64Bit>(TMP1, Src, 1);
  and_(Size::i64Bit, TMP3, TMP1, 0x7fff);
  orr(Size::i64Bit, TMP4, TMP3, TMP2);
  (void)cbz(Size::i64Bit, TMP4, &Zero);
  (void)tbz(TMP2, 63, Stats?&DomainSlow:&Slow); // no unnormal/denormal
  LoadConstant(Size::i64Bit, TMP4, MinExp);
  sub(Size::i64Bit, TMP4, TMP3, TMP4);
  (void)tbnz(TMP4, 63, Stats?&RangeSlow:&Slow);
  LoadConstant(Size::i64Bit, TMP4, MaxExp);
  sub(Size::i64Bit, TMP4, TMP4, TMP3);
  (void)tbnz(TMP4, 63, Stats?&RangeSlow:&Slow); // includes NaN, infinity, overflow
  and_(Size::i64Bit, TMP4, TMP2, LowMask);
  if (Round) {
    // Integer round-to-nearest/even of a finite normal F80 significand.
    // No host FP, FPSR or NZCV changes; no double rounding.
    ForwardLabel Rounded, Up, Normal;
    lsr(Size::i64Bit,TMP2,TMP2,Shift);
    (void)tbz(TMP4,Shift-1,&Rounded);
    and_(Size::i64Bit,TMP4,TMP4,(UINT64_C(1)<<(Shift-1))-1);
    (void)cbnz(Size::i64Bit,TMP4,&Up);
    (void)tbz(TMP2,0,&Rounded); // exact half: retain even result
    (void)Bind(&Up);
    add(Size::i64Bit,TMP2,TMP2,1);
    (void)Bind(&Rounded);
    (void)tbz(TMP2,Fraction+1,&Normal);
    lsr(Size::i64Bit,TMP2,TMP2,1);
    add(Size::i64Bit,TMP3,TMP3,1);
    LoadConstant(Size::i64Bit,TMP4,MaxExp);
    sub(Size::i64Bit,TMP4,TMP4,TMP3);
    (void)tbnz(TMP4,63,Stats?&RangeSlow:&Slow); // rounding overflow
    (void)Bind(&Normal);
  } else {
    (void)cbnz(Size::i64Bit,TMP4,Stats?&RoundingSlow:&Slow);
    lsr(Size::i64Bit,TMP2,TMP2,Shift);
  }
  and_(Size::i64Bit, TMP2, TMP2, (UINT64_C(1) << Fraction) - 1);
  LoadConstant(Size::i64Bit, TMP4, 16383 - (D ? 1023 : 127));
  sub(Size::i64Bit, TMP3, TMP3, TMP4);
  lsl(Size::i64Bit, TMP3, TMP3, Fraction);
  orr(Size::i64Bit, TMP2, TMP2, TMP3);
  (void)b(&Pack);
  (void)Bind(&Zero);
  LoadConstant(Size::i64Bit, TMP2, 0);
  (void)Bind(&Pack);
  and_(Size::i64Bit, TMP1, TMP1, 0x8000);
  lsl(Size::i64Bit, TMP1, TMP1, D ? 48 : 16);
  orr(Size::i64Bit, TMP2, TMP2, TMP1);
  if (D) fmov(Size::i64Bit, Dst.D(), TMP2);
  else fmov(Size::i32Bit, Dst.S(), TMP2);
  HBStats(D?FEXCore::HBX87::Stats::Store64Hit:FEXCore::HBX87::Stats::Store32Hit);
  (void)b(&Done);
  if (Stats) {
    auto Reject = [&](ForwardLabel& Label,unsigned Reason) {
      (void)Bind(&Label); HBStats(Reason); (void)b(&Slow);
    };
    Reject(PC64Slow,FEXCore::HBX87::Stats::StorePC64);
    Reject(RCSlow,FEXCore::HBX87::Stats::StoreRC);
    Reject(UnmaskedSlow,FEXCore::HBX87::Stats::StoreUnmasked);
    Reject(PCSlow,FEXCore::HBX87::Stats::StorePC);
    Reject(DomainSlow,FEXCore::HBX87::Stats::StoreDomain);
    Reject(RangeSlow,FEXCore::HBX87::Stats::StoreRange);
    Reject(RoundingSlow,FEXCore::HBX87::Stats::StoreRounding);
  }
  (void)Bind(&Slow);
  // Original ABI and original source, loaded once before admission.
  FallbackInfo Info {};
  LOGMAN_THROW_A_FMT(InterpreterOps::GetFallbackHandler(IROp, &Info), "Missing exact F80 store converter");
  str<IndexType::PRE>(XReg::lr, Reg::rsp, -16);
  mov(VTMP1.Q(), Src.Q());
  ldr(TMP1, FALLBACK_HANDLER_OFFSET(Info.HandlerIndex, ABIHandler));
  ldr(TMP4, FALLBACK_HANDLER_OFFSET(Info.HandlerIndex, Func));
  blr(TMP1);
  ldr<IndexType::POST>(XReg::lr, Reg::rsp, 16);
  if (D) fmov(Dst.D(), VTMP1.D());
  else fmov(Dst.S(), VTMP1.S());
  (void)Bind(&Done);
  return;
}
