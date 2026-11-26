// SPDX-License-Identifier: MIT
// Exact bounded FSCALE; the original FEX F80 helper remains the slow path.
if (FEXCore::HBX87::Enabled() && FEXCore::HBX87::Gate("MACRUNNER_HB_X87_FAST_SCALE") && IROp->Op == IR::OP_F80SCALE) {
  const auto Scale = IROp->C<IR::IROp_F80SCALE>();
  const auto A = GetVReg(Scale->X80Src1), D = GetVReg(Scale->X80Src2), Dst = GetVReg(Node);
  ForwardLabel Path53, Path24, PCSlow, PC64Slow, RCSlow, UnmaskedSlow, Disabled24Slow, DomainSlow, RangeSlow, Done;
  // Match the proved double/single guard: masked exceptions, RN, PC53/PC24.
  ldrh(TMP1, STATE, offsetof(FEXCore::Core::CPUState, FCW));
  and_(Size::i64Bit, TMP2, TMP1, 0x300);
  sub(Size::i64Bit, TMP3, TMP2, 0x300);
  (void)cbz(Size::i64Bit, TMP3, &PC64Slow);
  and_(Size::i64Bit, TMP2, TMP1, 0xc00);
  (void)cbnz(Size::i64Bit, TMP2, &RCSlow);
  and_(Size::i64Bit, TMP2, TMP1, 0x3f);
  sub(Size::i64Bit, TMP2, TMP2, 0x3f);
  (void)cbnz(Size::i64Bit, TMP2, &UnmaskedSlow);
  and_(Size::i64Bit, TMP2, TMP1, 0x300);
  sub(Size::i64Bit, TMP3, TMP2, 0x100);
  (void)cbz(Size::i64Bit, TMP3, &PCSlow);
  if (!FEXCore::HBX87::PC24()) (void)cbz(Size::i64Bit, TMP2, &Disabled24Slow);
  LoadConstant(Size::i64Bit, TMP2, 0x0f3f);
  and_(Size::i64Bit, TMP1, TMP1, TMP2);
  sub(Size::i64Bit, TMP2, TMP1, 0x023f);
  (void)cbz(Size::i64Bit, TMP2, &Path53);
  if (FEXCore::HBX87::PC24()) {
    sub(Size::i64Bit, TMP2, TMP1, 0x003f);
    (void)cbz(Size::i64Bit, TMP2, &Path24);
  }
  (void)b(&PCSlow);
  auto EmitExact = [&](unsigned precision) {
    ForwardLabel ScaleZero, HaveScale, ZeroX, Pack;
    // Truncate ST1 toward zero using only its full80 bits. In particular,
    // converting an almost-integer full80 value to double first is unsafe.
    umov<SubRegSize::i64Bit>(TMP1, D, 0);
    umov<SubRegSize::i64Bit>(TMP2, D, 1);
    and_(Size::i64Bit, TMP2, TMP2, 0x7fff);
    (void)cbnz(Size::i64Bit, TMP2, &HaveScale);
    (void)cbnz(Size::i64Bit, TMP1, &DomainSlow); // subnormal/pseudo-zero
    (void)b(&ScaleZero);
    (void)Bind(&HaveScale);
    (void)tbz(TMP1, 63, &DomainSlow); // explicit integer bit required
    LoadConstant(Size::i64Bit, TMP4, 0x7fff);
    sub(Size::i64Bit, TMP3, TMP2, TMP4);
    (void)cbz(Size::i64Bit, TMP3, &DomainSlow); // NaN/infinity
    LoadConstant(Size::i64Bit, TMP4, 0x3fff);
    sub(Size::i64Bit, TMP3, TMP2, TMP4);
    (void)tbnz(TMP3, 63, &ScaleZero); // |ST1|<1
    sub(Size::i64Bit, TMP4, TMP3, 15);
    (void)tbz(TMP4, 63, &DomainSlow); // |trunc(ST1)|>=32768
    LoadConstant(Size::i64Bit, TMP4, 63);
    sub(Size::i64Bit, TMP4, TMP4, TMP3);
    lsrv(Size::i64Bit, TMP1, TMP1, TMP4);
    umov<SubRegSize::i64Bit>(TMP2, D, 1);
    ForwardLabel PositiveScale, ScaleReady;
    (void)tbz(TMP2, 15, &PositiveScale);
    neg(Size::i64Bit, TMP1, TMP1);
    (void)Bind(&PositiveScale);
    (void)b(&ScaleReady);
    (void)Bind(&ScaleZero);
    LoadConstant(Size::i64Bit, TMP1, 0);
    (void)Bind(&ScaleReady);
    umov<SubRegSize::i64Bit>(TMP2, A, 1);
    and_(Size::i64Bit, TMP2, TMP2, 0x7fff);
    umov<SubRegSize::i64Bit>(TMP3, A, 0);
    (void)cbz(Size::i64Bit, TMP2, &ZeroX);
    (void)tbz(TMP3, 63, &DomainSlow);
    LoadConstant(Size::i64Bit, TMP4, (UINT64_C(1) << (64 - precision)) - 1);
    and_(Size::i64Bit, TMP4, TMP3, TMP4);
    (void)cbnz(Size::i64Bit, TMP4, &DomainSlow);
    // Both source and result are normal and exactly representable in the
    // guarded host format. The exponent change needs no FPCR/FPSR writes.
    const unsigned low = precision == 53 ? 16383 - 1022 : 16383 - 126;
    const unsigned high = precision == 53 ? 16383 + 1023 : 16383 + 127;
    auto CheckRange = [&] {
      LoadConstant(Size::i64Bit, TMP4, low);
      sub(Size::i64Bit, TMP4, TMP2, TMP4);
      (void)tbnz(TMP4, 63, &RangeSlow);
      LoadConstant(Size::i64Bit, TMP4, high + 1);
      sub(Size::i64Bit, TMP4, TMP2, TMP4);
      (void)tbz(TMP4, 63, &RangeSlow);
    };
    CheckRange();
    add(Size::i64Bit, TMP2, TMP2, TMP1);
    CheckRange();
    umov<SubRegSize::i64Bit>(TMP4, A, 1);
    and_(Size::i64Bit, TMP4, TMP4, 0x8000);
    orr(Size::i64Bit, TMP2, TMP2, TMP4);
    (void)b(&Pack);
    (void)Bind(&ZeroX);
    (void)cbnz(Size::i64Bit, TMP3, &DomainSlow);
    umov<SubRegSize::i64Bit>(TMP2, A, 1);
    and_(Size::i64Bit, TMP2, TMP2, 0x8000);
    (void)Bind(&Pack);
    fmov(Size::i64Bit, VTMP1.D(), TMP3);
    fmov(Size::i64Bit, VTMP1.D(), TMP2, true);
    mov(Dst.Q(), VTMP1.Q());
    HBObserve(precision == 53 ? FEXCore::HBX87::Coverage::Hit53 : FEXCore::HBX87::Coverage::Hit24);
    (void)b(&Done);
  };
  (void)Bind(&Path53); EmitExact(53);
  (void)Bind(&Path24); EmitExact(24);
  auto Original = [&](unsigned outcome) {
    HBObserve(outcome);
    FallbackInfo Info {};
    if (!InterpreterOps::GetFallbackHandler(IROp, &Info) || Info.ABI != FABI_F80_I16_F80_F80_PTR) std::abort();
    str<IndexType::PRE>(XReg::lr, Reg::rsp, -16);
    mov(VTMP1.Q(), A.Q()); mov(VTMP2.Q(), D.Q());
    ldr(TMP1, FALLBACK_HANDLER_OFFSET(Info.HandlerIndex, ABIHandler));
    ldr(TMP4, FALLBACK_HANDLER_OFFSET(Info.HandlerIndex, Func));
    blr(TMP1);
    ldr<IndexType::POST>(XReg::lr, Reg::rsp, 16);
    mov(Dst.Q(), VTMP1.Q());
    (void)b(&Done);
  };
  (void)Bind(&PCSlow); Original(FEXCore::HBX87::Coverage::RejectReservedPC);
  (void)Bind(&PC64Slow); Original(FEXCore::HBX87::Coverage::RejectPC64);
  (void)Bind(&RCSlow); Original(FEXCore::HBX87::Coverage::RejectRC);
  (void)Bind(&UnmaskedSlow); Original(FEXCore::HBX87::Coverage::RejectUnmasked);
  (void)Bind(&Disabled24Slow); Original(FEXCore::HBX87::Coverage::RejectDisabledPC24);
  (void)Bind(&DomainSlow); Original(FEXCore::HBX87::Coverage::RejectInputDomain);
  (void)Bind(&RangeSlow); Original(FEXCore::HBX87::Coverage::RejectRange);
  (void)Bind(&Done);
  return;
}
