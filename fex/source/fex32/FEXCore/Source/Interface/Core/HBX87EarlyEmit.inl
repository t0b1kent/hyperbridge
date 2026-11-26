// SPDX-License-Identifier: MIT
// Modifications (c) 2026 MacRunner contributors, MIT
// Included AFTER the existing HBCount lambda, before old HBX87Fast dispatch.
// Legacy FAST uses the accepted guard; 0162 admits only pre-certified exact FP.
if(IROp->Op==IR::OP_HBX87FASTCW) {
 const auto Op=IROp->C<IR::IROp_HBX87FastCW>();
 const auto A=GetVReg(Op->X80Src1),D=GetVReg(Op->X80Src2),Dst=GetVReg(Node);
 const bool InlineExact=(Op->Kind&FEXCore::HBX87::InlineExactKindBit)!=0;
 const auto kind=static_cast<FEXCore::HBX87::Kind>(Op->Kind&FEXCore::HBX87::ArithmeticKindMask);
 LOGMAN_THROW_A_FMT(kind<=FEXCore::HBX87::Sqrt,"Invalid HB x87 opcode");
 if(Op->Kind&FEXCore::HBX87::RegionOnlyKindBit) {
   // Whole-block qualification already declined this candidate. Preserve
   // the original RAW80 fallback, including FCW and sticky exception flags.
   if(kind==FEXCore::HBX87::Sqrt) {
     IR::IROp_F80SQRT Original; std::memset(&Original,0,sizeof(Original));
     Original.Header=*IROp;Original.Header.Op=IR::OP_F80SQRT;
     Original.X80Src=Op->X80Src1;
     Op_Unhandled(&Original.Header,Node);
   } else {
     IR::IROp_F80Add Original; std::memset(&Original,0,sizeof(Original));
     Original.Header=*IROp;
     Original.Header.Op=kind==FEXCore::HBX87::Add?IR::OP_F80ADD:kind==FEXCore::HBX87::Sub?IR::OP_F80SUB:kind==FEXCore::HBX87::Mul?IR::OP_F80MUL:IR::OP_F80DIV;
     Original.X80Src1=Op->X80Src1;Original.X80Src2=Op->X80Src2;
     Op_Unhandled(&Original.Header,Node);
   }
   return;
 }
 const auto CW=GetReg(Op->ControlWord);
 ForwardLabel PreSlow,FPCRSlow,RangeSlow,Path53,Path24,Done;
 ForwardLabel PC64Slow,RCSlow,UnmaskedSlow,ReservedSlow,Disabled24Slow;
 // Exact operations preserve sticky FSW, and C1 must already be clear.
 // This precursor never speculates a rounding/exception-producing FP op.
 if(InlineExact) {
   ldrb(TMP1,STATE,offsetof(FEXCore::Core::CPUState,flags)+FEXCore::X86State::X87FLAG_C1_LOC);
   (void)cbnz(Size::i64Bit,TMP1,&PreSlow);
 }
 // PC64 is rejected before ANY operand extraction/classification.
 and_(Size::i64Bit,TMP1,CW,0x300);
 eor(Size::i64Bit,TMP1,TMP1,0x300);
 const bool Reasons=FEXCore::HBX87::Coverage::Enabled()||FEXCore::HBX87::Stats::Enabled();
 (void)cbz(Size::i64Bit,TMP1,Reasons?&PC64Slow:&PreSlow);
 if(Reasons) {
   and_(Size::i64Bit,TMP1,CW,0xc00);
   (void)cbnz(Size::i64Bit,TMP1,&RCSlow);
   and_(Size::i64Bit,TMP1,CW,0x3f);
   sub(Size::i64Bit,TMP1,TMP1,0x3f);
   (void)cbnz(Size::i64Bit,TMP1,&UnmaskedSlow);
   and_(Size::i64Bit,TMP1,CW,0x300);
   sub(Size::i64Bit,TMP2,TMP1,0x100);
   (void)cbz(Size::i64Bit,TMP2,&ReservedSlow);
   if(!InlineExact&&!FEXCore::HBX87::PC24()) (void)cbz(Size::i64Bit,TMP1,&Disabled24Slow);
 }
 LoadConstant(Size::i64Bit,TMP2,0x0f3f);
 and_(Size::i64Bit,TMP1,CW,TMP2);
 sub(Size::i64Bit,TMP2,TMP1,0x023f);
 (void)cbz(Size::i64Bit,TMP2,&Path53);
 if(InlineExact||FEXCore::HBX87::PC24()) {
   sub(Size::i64Bit,TMP2,TMP1,0x003f);
   (void)cbz(Size::i64Bit,TMP2,&Path24);
 }
 (void)b(&PreSlow);
 auto EmitPrecision=[&](bool isDouble) {
   unsigned f=isDouble?52:23,shift=isDouble?11:40,bias=isDouble?1023:127;
   unsigned maxNormalExp=isDouble?2046:254;
   uint64_t absMask=isDouble?UINT64_C(0x7fffffffffffffff):UINT64_C(0x7fffffff);
   auto CheckInput=[&](auto Src) {
     ForwardLabel Valid;
     umov<SubRegSize::i64Bit>(TMP2,Src,0);
     umov<SubRegSize::i64Bit>(TMP3,Src,1);
     and_(Size::i64Bit,TMP3,TMP3,0x7fff);
     orr(Size::i64Bit,TMP4,TMP2,TMP3);
     (void)cbz(Size::i64Bit,TMP4,&Valid); // canonical signed zero
     (void)tbz(TMP2,63,&PreSlow); // explicit integer bit
     and_(Size::i64Bit,TMP4,TMP2,(UINT64_C(1)<<shift)-1);
     (void)cbnz(Size::i64Bit,TMP4,&PreSlow);
     LoadConstant(Size::i64Bit,TMP4,isDouble?15361:16257);
     sub(Size::i64Bit,TMP3,TMP3,TMP4);
     (void)tbnz(TMP3,63,&PreSlow);
     sub(Size::i64Bit,TMP4,TMP3,isDouble?2046:254);
     (void)tbz(TMP4,63,&PreSlow);
     (void)Bind(&Valid);
   };
   CheckInput(A);
   if(kind!=FEXCore::HBX87::Sqrt) CheckInput(D);
   if(kind==FEXCore::HBX87::Div) {
     umov<SubRegSize::i64Bit>(TMP3,D,1);
     and_(Size::i64Bit,TMP3,TMP3,0x7fff);
     (void)cbz(Size::i64Bit,TMP3,&PreSlow);
   }
   if(kind==FEXCore::HBX87::Sqrt) {
     ForwardLabel DomainOK;
     umov<SubRegSize::i64Bit>(TMP3,A,1);
     and_(Size::i64Bit,TMP4,TMP3,0x7fff);
     (void)cbz(Size::i64Bit,TMP4,&DomainOK);
     (void)tbnz(TMP3,15,&PreSlow);
     (void)Bind(&DomainOK);
   }
   mrs(TMP1,SystemRegister::FPCR);
   LoadConstant(Size::i64Bit,TMP2,InlineExact?UINT64_C(0x03c09f03):UINT64_C(0x00c09f03));
   and_(Size::i64Bit,TMP1,TMP1,TMP2);
   (void)cbnz(Size::i64Bit,TMP1,&FPCRSlow);
   if(InlineExact) {
     // Certify before floating-point execution: accepted instructions are
     // exact, normal (or signed zero), and cannot alter any FPSR bit.
     // All tests avoid NZCV: DEC/branch guest flags remain authoritative.
     ForwardLabel ExactReady;
     if(kind==FEXCore::HBX87::Add||kind==FEXCore::HBX87::Sub) {
       // A finite p-bit dyadic is coefficient * 2^quantum. Strip trailing
       // zero bits before aligning both magnitudes to a common quantum.
       // |a|+|b| <= 2^p on that grid proves either sum or difference exact,
       // independent of operand signs. Keep the grid in the normal host
       // range, so a nonzero result cannot be a host subnormal.
       auto DyadicMagnitude=[&](auto Src) {
         umov<SubRegSize::i64Bit>(TMP2,Src,0);
         (void)cbz(Size::i64Bit,TMP2,&ExactReady);
         rbit(Size::i64Bit,TMP4,TMP2);
         clz(Size::i64Bit,TMP4,TMP4);
         lsrv(Size::i64Bit,TMP1,TMP2,TMP4);
         umov<SubRegSize::i64Bit>(TMP3,Src,1);
         and_(Size::i64Bit,TMP3,TMP3,0x7fff);
         sub(Size::i64Bit,TMP3,TMP3,63);
         add(Size::i64Bit,TMP3,TMP3,TMP4);
         LoadConstant(Size::i64Bit,TMP4,16383-(isDouble?1022:126));
         sub(Size::i64Bit,TMP4,TMP3,TMP4);
         (void)tbnz(TMP4,63,&PreSlow);
       };
       DyadicMagnitude(A);
       fmov(Size::i64Bit,VTMP1.D(),TMP1);
       fmov(Size::i64Bit,VTMP2.D(),TMP3);
       DyadicMagnitude(D);
       mov(Size::i64Bit,TMP2,TMP1);
       fmov(Size::i64Bit,TMP4,VTMP2.D());
       sub(Size::i64Bit,TMP4,TMP4,TMP3);
       fmov(Size::i64Bit,TMP1,VTMP1.D());
       ForwardLabel ShiftB,Aligned;
       (void)tbnz(TMP4,63,&ShiftB);
       clz(Size::i64Bit,TMP3,TMP1);
       add(Size::i64Bit,TMP4,TMP4,isDouble?11:40);
       sub(Size::i64Bit,TMP3,TMP3,TMP4);
       (void)tbnz(TMP3,63,&PreSlow);
       sub(Size::i64Bit,TMP4,TMP4,isDouble?11:40);
       lslv(Size::i64Bit,TMP1,TMP1,TMP4);
       (void)b(&Aligned);
       (void)Bind(&ShiftB);
       sub(Size::i64Bit,TMP4,Reg::zr,TMP4);
       clz(Size::i64Bit,TMP3,TMP2);
       add(Size::i64Bit,TMP4,TMP4,isDouble?11:40);
       sub(Size::i64Bit,TMP3,TMP3,TMP4);
       (void)tbnz(TMP3,63,&PreSlow);
       sub(Size::i64Bit,TMP4,TMP4,isDouble?11:40);
       lslv(Size::i64Bit,TMP2,TMP2,TMP4);
       (void)Bind(&Aligned);
       add(Size::i64Bit,TMP1,TMP1,TMP2);
       LoadConstant(Size::i64Bit,TMP4,UINT64_C(1)<<(isDouble?53:24));
       sub(Size::i64Bit,TMP3,TMP4,TMP1);
       (void)tbnz(TMP3,63,&PreSlow);
       // All shifts were bounded before LSLV; the magnitude sum cannot wrap.
     } else if(kind==FEXCore::HBX87::Mul) {
       // 0168: strip each significand's trailing zeros. The exact product is
       // oddA*oddB * 2^(qA+qB); accept only a p-bit integer product and a
       // normal, bounded result exponent. This covers real fractional Miles
       // operands, unlike the old "one operand is a power of two" guard.
       auto ProductCoefficient=[&](auto Src) {
         umov<SubRegSize::i64Bit>(TMP2,Src,0);
         (void)cbz(Size::i64Bit,TMP2,&ExactReady);
         rbit(Size::i64Bit,TMP4,TMP2);
         clz(Size::i64Bit,TMP4,TMP4);
         lsrv(Size::i64Bit,TMP1,TMP2,TMP4);
         umov<SubRegSize::i64Bit>(TMP3,Src,1);
         and_(Size::i64Bit,TMP3,TMP3,0x7fff);
         add(Size::i64Bit,TMP3,TMP3,TMP4);
       };
       ProductCoefficient(A);
       fmov(Size::i64Bit,VTMP1.D(),TMP1);
       fmov(Size::i64Bit,VTMP2.D(),TMP3);
       ProductCoefficient(D);
       fmov(Size::i64Bit,TMP2,VTMP1.D());
       umulh(TMP4,TMP1,TMP2);
       (void)cbnz(Size::i64Bit,TMP4,&PreSlow);
       mul(Size::i64Bit,TMP1,TMP1,TMP2);
       // Product is odd: >=2^p is never an exact p-bit significand. A shift
       // also rejects the entire upper half, without signed-subtract wrap.
       lsr(Size::i64Bit,TMP4,TMP1,isDouble?53:24);
       (void)cbnz(Size::i64Bit,TMP4,&PreSlow);
       fmov(Size::i64Bit,TMP2,VTMP2.D());
       add(Size::i64Bit,TMP3,TMP3,TMP2);
       clz(Size::i64Bit,TMP4,TMP1);
       sub(Size::i64Bit,TMP3,TMP3,TMP4);
       LoadConstant(Size::i64Bit,TMP4,16383+63);
       sub(Size::i64Bit,TMP3,TMP3,TMP4);
       LoadConstant(Size::i64Bit,TMP4,isDouble?15362:16258);
       sub(Size::i64Bit,TMP2,TMP3,TMP4);
       (void)tbnz(TMP2,63,&PreSlow);
       LoadConstant(Size::i64Bit,TMP4,isDouble?17406:16510);
       sub(Size::i64Bit,TMP2,TMP3,TMP4);
       (void)tbz(TMP2,63,&PreSlow);
     } else if(kind==FEXCore::HBX87::Div) {
       umov<SubRegSize::i64Bit>(TMP2,A,0);
       (void)cbz(Size::i64Bit,TMP2,&ExactReady);
       umov<SubRegSize::i64Bit>(TMP3,D,0);
       LoadConstant(Size::i64Bit,TMP4,UINT64_C(1)<<63);
       eor(Size::i64Bit,TMP1,TMP3,TMP4);
       (void)cbnz(Size::i64Bit,TMP1,&PreSlow);
       umov<SubRegSize::i64Bit>(TMP2,A,1);
       umov<SubRegSize::i64Bit>(TMP3,D,1);
       and_(Size::i64Bit,TMP2,TMP2,0x7fff);
       and_(Size::i64Bit,TMP3,TMP3,0x7fff);
       LoadConstant(Size::i64Bit,TMP4,16383);
       sub(Size::i64Bit,TMP2,TMP2,TMP3);
       add(Size::i64Bit,TMP2,TMP2,TMP4);
       LoadConstant(Size::i64Bit,TMP4,isDouble?15362:16258);
       sub(Size::i64Bit,TMP3,TMP2,TMP4);
       (void)tbnz(TMP3,63,&PreSlow);
       LoadConstant(Size::i64Bit,TMP4,isDouble?17406:16510);
       sub(Size::i64Bit,TMP3,TMP2,TMP4);
       (void)tbz(TMP3,63,&PreSlow);
     } else {
       // sqrt(2^(2k)) and sqrt(+/-0) are exact in either admitted format.
       umov<SubRegSize::i64Bit>(TMP2,A,0);
       (void)cbz(Size::i64Bit,TMP2,&ExactReady);
       LoadConstant(Size::i64Bit,TMP4,UINT64_C(1)<<63);
       eor(Size::i64Bit,TMP1,TMP2,TMP4);
       (void)cbnz(Size::i64Bit,TMP1,&PreSlow);
       umov<SubRegSize::i64Bit>(TMP3,A,1);
       (void)tbz(TMP3,0,&PreSlow); // bias16383 is odd, actual exponent must be even
     }
     (void)Bind(&ExactReady);
   }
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
   if(!InlineExact) mrs(TMP1,SystemRegister::FPSR);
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
   if(!InlineExact) HBRestoreFPSR(); // exact-only operations never change FPSR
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
   // The original operands are still intact. Prove zero was exact, not underflow.
   ForwardLabel ExactZero;
   if(kind==FEXCore::HBX87::Add || kind==FEXCore::HBX87::Sub) {
     umov<SubRegSize::i64Bit>(TMP2,A,0);
     umov<SubRegSize::i64Bit>(TMP3,D,0);
     eor(Size::i64Bit,TMP2,TMP2,TMP3);
     (void)cbnz(Size::i64Bit,TMP2,&RangeSlow);
     umov<SubRegSize::i64Bit>(TMP3,A,1);
     umov<SubRegSize::i64Bit>(TMP4,D,1);
     and_(Size::i64Bit,TMP3,TMP3,0xffff);
     and_(Size::i64Bit,TMP4,TMP4,0xffff);
     orr(Size::i64Bit,TMP1,TMP3,TMP4);
     and_(Size::i64Bit,TMP1,TMP1,0x7fff);
     (void)cbz(Size::i64Bit,TMP1,&ExactZero);
     eor(Size::i64Bit,TMP1,TMP3,TMP4);
     if(kind==FEXCore::HBX87::Add) eor(Size::i64Bit,TMP1,TMP1,0x8000);
     (void)cbnz(Size::i64Bit,TMP1,&RangeSlow);
   } else {
     umov<SubRegSize::i64Bit>(TMP3,A,1);
     and_(Size::i64Bit,TMP3,TMP3,0x7fff);
     (void)cbz(Size::i64Bit,TMP3,&ExactZero);
     if(kind==FEXCore::HBX87::Mul) {
       umov<SubRegSize::i64Bit>(TMP3,D,1);
       and_(Size::i64Bit,TMP3,TMP3,0x7fff);
       (void)cbz(Size::i64Bit,TMP3,&ExactZero);
     }
     (void)b(&RangeSlow);
   }
   (void)Bind(&ExactZero);
   umov<SubRegSize::i64Bit>(TMP2,VTMP1,0);
   if(!isDouble)uxtw(Size::i64Bit,TMP2,TMP2);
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
 (void)Bind(&Path53);
 EmitPrecision(true);
 (void)Bind(&Path24);
 EmitPrecision(false);
 auto EmitOriginal=[&](unsigned reason,unsigned outcome) {
   HBCount(unsigned(kind)*5+reason,A);
   HBObserve(outcome);
   if(kind==FEXCore::HBX87::Sqrt) {
     IR::IROp_F80SQRT Original; std::memset(&Original,0,sizeof(Original));
     Original.Header=*IROp;Original.Header.Op=IR::OP_F80SQRT;
     Original.X80Src=Op->X80Src1;
     Op_Unhandled(&Original.Header,Node);
   } else {
     IR::IROp_F80Add Original; std::memset(&Original,0,sizeof(Original));
     Original.Header=*IROp;
     Original.Header.Op=kind==FEXCore::HBX87::Add?IR::OP_F80ADD:kind==FEXCore::HBX87::Sub?IR::OP_F80SUB:kind==FEXCore::HBX87::Mul?IR::OP_F80MUL:IR::OP_F80DIV;
     Original.X80Src1=Op->X80Src1;Original.X80Src2=Op->X80Src2;
     Op_Unhandled(&Original.Header,Node);
   }
   (void)b(&Done);
 };
 (void)Bind(&PreSlow); EmitOriginal(2,FEXCore::HBX87::Coverage::RejectInputDomain);
 (void)Bind(&FPCRSlow); EmitOriginal(3,FEXCore::HBX87::Coverage::RejectFPCR);
 (void)Bind(&RangeSlow); EmitOriginal(4,FEXCore::HBX87::Coverage::RejectRange);
 if(Reasons) {
   (void)Bind(&PC64Slow); EmitOriginal(2,FEXCore::HBX87::Coverage::RejectPC64);
   (void)Bind(&RCSlow); EmitOriginal(2,FEXCore::HBX87::Coverage::RejectRC);
   (void)Bind(&UnmaskedSlow); EmitOriginal(2,FEXCore::HBX87::Coverage::RejectUnmasked);
   (void)Bind(&ReservedSlow); EmitOriginal(2,FEXCore::HBX87::Coverage::RejectReservedPC);
   (void)Bind(&Disabled24Slow); EmitOriginal(2,FEXCore::HBX87::Coverage::RejectDisabledPC24);
 }
 (void)Bind(&Done);
 return;
}
