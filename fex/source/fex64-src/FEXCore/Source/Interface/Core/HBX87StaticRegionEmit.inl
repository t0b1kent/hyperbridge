// SPDX-License-Identifier: MIT
// Initial persistent-bank family: register ADD/SUB/MUL/DIV/SQRT + DEC32/JNZ.
// Physical slots have no permutation at block boundaries. PC24 uses scalar S
// bits in each reserved D register; all spills remain scalar 64-bit stores.
using Thread = FEXCore::Core::InternalThreadState;
constexpr size_t CacheOffset = offsetof(Thread, X87Cache);
ARMEmitter::BiDirectionalLabel StaticCold;
ARMEmitter::ForwardLabel Initialize, Ready, RejectStatic, HaveBank;
for (size_t i=0;i<MathIndex;++i) EmitIR(Ops[i].second,Ops[i].first);
sub(Size::i64Bit,ARMEmitter::Reg::rsp,ARMEmitter::Reg::rsp,64);
mrs(TMP4,ARMEmitter::SystemRegister::NZCV);str(TMP4,ARMEmitter::Reg::rsp,40);
str(Counter.W(),ARMEmitter::Reg::rsp,0);
mrs(TMP1,ARMEmitter::SystemRegister::FPCR);str(TMP1.W(),ARMEmitter::Reg::rsp,4);
LoadConstant(Size::i32Bit,TMP1,uint32_t(Math->Kind)|ASlot<<8|BSlot<<16|DSlot<<24);
str(TMP1.W(),ARMEmitter::Reg::rsp,8);
auto CacheAddress = [&]() {
  ldr(TMP1,STATE,offsetof(FEXCore::Core::CpuStateFrame,Thread));
  LoadConstant(Size::i64Bit,TMP2,CacheOffset);add(Size::i64Bit,TMP1,TMP1,TMP2);
};
CacheAddress();ldrb(TMP2,TMP1,offsetof(Thread::X87StaticCache,Live));
(void)cbz(Size::i64Bit,TMP2,&Initialize);
(void)b(&Ready);
(void)Bind(&Initialize);
const auto Pushed=PushDynamicRegs(TMP1);SpillStaticRegs(TMP1);
mov(Size::i64Bit,ARMEmitter::Reg::r0,STATE);
add(Size::i64Bit,ARMEmitter::Reg::r1,ARMEmitter::Reg::rsp,Pushed);
add(Size::i64Bit,ARMEmitter::Reg::r2,ARMEmitter::Reg::rsp,Pushed+16);
ARMEmitter::BiDirectionalLabel StaticGuardLiteral;
ARMEmitter::ForwardLabel StaticCall;
ldr(TMP4,&StaticGuardLiteral);(void)b(&StaticCall);Align(8);BindOrRestart(&StaticGuardLiteral);
PlaceNamedSymbolLiteral(InsertNamedSymbolLiteral(RelocNamedSymbolLiteral::NamedSymbol::SYMBOL_LITERAL_X87_REGION_GUARD));
(void)Bind(&StaticCall);
if(!CTX->Config.DisableVixlIndirectCalls) GenerateIndirectRuntimeCall<bool,const FEXCore::Core::CpuStateFrame*,const GuardRequest*,GuardValues*>(TMP4);
else blr(TMP4);
str(ARMEmitter::XReg::x0,ARMEmitter::Reg::rsp,Pushed+48);
FillStaticRegs();PopDynamicRegs();ldr(TMP1,ARMEmitter::Reg::rsp,48);
(void)cbz(Size::i64Bit,TMP1,&RejectStatic);
CacheAddress();
for (unsigned Slot=0;Slot<8;++Slot) ldr(ARMEmitter::VRegister(24+Slot).D(),TMP1,Slot*8);
mrs(TMP2,ARMEmitter::SystemRegister::FPSR);str(TMP2.W(),TMP1,offsetof(Thread::X87StaticCache,SavedFPSR));
mov(Size::i64Bit,TMP2,1);strb(TMP2,TMP1,offsetof(Thread::X87StaticCache,Live));
msr(ARMEmitter::SystemRegister::FPSR,ARMEmitter::XReg::zr);
(void)Bind(&Ready);
// A live bank may contain slots outside its representable input subset.
// Only the three slots needed by this region must carry the format bit.
(void)cbz(Size::i32Bit,Counter,&RejectStatic);
CacheAddress();ldrb(TMP2,TMP1,offsetof(Thread::X87StaticCache,Precision));
ldrh(TMP3,STATE,offsetof(FEXCore::Core::CPUState,FCW));
LoadConstant(Size::i64Bit,TMP4,0x0f3f);and_(Size::i64Bit,TMP3,TMP3,TMP4);
ARMEmitter::ForwardLabel Expected24, CWChecked;
cmp(Size::i64Bit,TMP2,1);(void)b(ARMEmitter::Condition::CC_NE,&Expected24);
cmp(Size::i64Bit,TMP3,0x023f);(void)b(ARMEmitter::Condition::CC_NE,&RejectStatic);(void)b(&CWChecked);
(void)Bind(&Expected24);cmp(Size::i64Bit,TMP3,0x003f);(void)b(ARMEmitter::Condition::CC_NE,&RejectStatic);
(void)Bind(&CWChecked);
ldrb(TMP3,STATE,offsetof(FEXCore::Core::CPUState,flags)+X86State::X87FLAG_TOP_LOC);
std::array<ARMEmitter::ForwardLabel,8> TopTargets;
for (unsigned Top=0;Top<7;++Top) {cmp(Size::i64Bit,TMP3,Top);(void)b(ARMEmitter::Condition::CC_EQ,&TopTargets[Top]);}
cmp(Size::i64Bit,TMP3,7);(void)b(ARMEmitter::Condition::CC_NE,&RejectStatic);(void)b(&TopTargets[7]);
for (unsigned Top=0;Top<8;++Top) {
  (void)Bind(&TopTargets[Top]);CacheAddress();
  const unsigned A=(Top+ASlot)&7,B=(Top+BSlot)&7,D=(Top+DSlot)&7;
  const unsigned Required=(1U<<A)|(1U<<B)|(1U<<D);
  ldrb(TMP2,TMP1,offsetof(Thread::X87StaticCache,FormatMask));
  LoadConstant(Size::i64Bit,TMP4,Required);and_(Size::i64Bit,TMP2,TMP2,TMP4);cmp(Size::i64Bit,TMP2,Required);
  (void)b(ARMEmitter::Condition::CC_NE,&RejectStatic);
  ldrb(TMP2,TMP1,offsetof(Thread::X87StaticCache,DirtyMask));
  orr(Size::i64Bit,TMP2,TMP2,1U<<D);strb(TMP2,TMP1,offsetof(Thread::X87StaticCache,DirtyMask));
  ldrb(TMP2,TMP1,offsetof(Thread::X87StaticCache,Precision));
  ldr(TMP4,ARMEmitter::Reg::rsp,40);msr(ARMEmitter::SystemRegister::NZCV,TMP4);
  add(Size::i64Bit,ARMEmitter::Reg::rsp,ARMEmitter::Reg::rsp,64);
  mov(Size::i32Bit,TMP3,Counter);cset(Size::i64Bit,TMP4,MapCC(IR::CondClass::UGE));
  ARMEmitter::ForwardLabel Body24;
  sub(Size::i64Bit,TMP1,TMP2,2);(void)cbz(Size::i64Bit,TMP1,&Body24);
  auto Body = [&](bool Narrow) {
    ARMEmitter::BiDirectionalLabel Hot;BindOrRestart(&Hot);
    const uint32_t Start=GetCursorAddress<uint8_t*>()-CodeData.BlockBegin;
    auto Fault=[&](unsigned Phase) {if(FaultPhase==Phase) brk(0xcafd);};
    auto LaterFault=[&](unsigned Phase) {
      if(FaultPhase!=Phase) return;
      ARMEmitter::ForwardLabel First;sub(Size::i32Bit,TMP1,TMP3,Counter);
      (void)cbz(Size::i32Bit,TMP1,&First);brk(0xcafd);(void)Bind(&First);
    };
    Fault(1);LaterFault(7);
    const auto VA=ARMEmitter::VRegister(24+A),VB=ARMEmitter::VRegister(24+B),VD=ARMEmitter::VRegister(24+D);
    const auto Op=Arithmetic(Math->Kind&FEXCore::HBX87::ArithmeticKindMask);
    if (Narrow) {
      switch (Op) {
      case Arithmetic::Add:fadd(VD.S(),VA.S(),VB.S());break;
      case Arithmetic::Sub:fsub(VD.S(),VA.S(),VB.S());break;
      case Arithmetic::Mul:fmul(VD.S(),VA.S(),VB.S());break;
      case Arithmetic::Div:fdiv(VD.S(),VA.S(),VB.S());break;
      case Arithmetic::Sqrt:fsqrt(VD.S(),VA.S());break;
      }
    } else {
      switch (Op) {
      case Arithmetic::Add:fadd(VD.D(),VA.D(),VB.D());break;
      case Arithmetic::Sub:fsub(VD.D(),VA.D(),VB.D());break;
      case Arithmetic::Mul:fmul(VD.D(),VA.D(),VB.D());break;
      case Arithmetic::Div:fdiv(VD.D(),VA.D(),VB.D());break;
      case Arithmetic::Sqrt:fsqrt(VD.D(),VA.D());break;
      }
    }
    const uint32_t AfterFP=GetCursorAddress<uint8_t*>()-CodeData.BlockBegin;
    Fault(2);LaterFault(6);subs(Size::i32Bit,Counter,Counter,1);
    const uint32_t AfterDEC=GetCursorAddress<uint8_t*>()-CodeData.BlockBegin;
    Fault(3);EmitSuspendInterruptCheck();b_OrRestart(MapCC(IR::CondClass::NEQ),&Hot);
    const uint32_t Flush=GetCursorAddress<uint8_t*>()-CodeData.BlockBegin;
    auto RecipeFor=[&](uint32_t Begin,uint32_t End,uint64_t RIP,uint8_t Controls) {
      Recipe R{};R.HostBegin=Begin;R.HostEnd=End;R.GuestRIP=RIP;R.LogicalSlotMask=1U<<DSlot;
      R.Precision=Narrow?Format::IEEE24:Format::IEEE53;R.HostQForSlot[DSlot]=VD.Idx();
      R.CounterGuest=CounterGuest;R.CounterHost=Counter.Idx();R.CarryHost=TMP4.Idx();
      R.InitialCounterHost=TMP3.Idx();R.Controls=Controls;X87Recipes.push_back(R);
    };
    RecipeFor(Start,AfterFP,MathPC,CompleteDec32|CounterCommitted|KeepEntryFlagsIfInitial);
    RecipeFor(AfterFP,AfterDEC,DecPC,CompleteDec32|CounterCommitted|KeepEntryFlagsIfInitial);
    RecipeFor(AfterDEC,Flush,BranchPC,CompleteDec32|CounterCommitted);
    Fault(4);
    if (FEXCore::HBX87::Stats::Enabled()) {
      LOGMAN_THROW_A_FMT(CTX->HostFeatures.SupportsAtomics,"x87 static stats require LSE");
      ARMEmitter::BiDirectionalLabel StatsLiteral;ARMEmitter::ForwardLabel HaveStats;
      ldr(TMP1,&StatsLiteral);(void)b(&HaveStats);Align(8);BindOrRestart(&StatsLiteral);
      PlaceNamedSymbolLiteral(InsertNamedSymbolLiteral(RelocNamedSymbolLiteral::NamedSymbol::SYMBOL_LITERAL_X87_REGION_STATS));
      (void)Bind(&HaveStats);ldr(TMP1,TMP1,0);
      add(Size::i64Bit,TMP1,TMP1,sizeof(uint64_t)*(Narrow?FEXCore::HBX87::Stats::StaticRetired24:FEXCore::HBX87::Stats::StaticRetired53));
      ldaddal(ARMEmitter::SubRegSize::i64Bit,TMP3,TMP2,TMP1);
    }
    mov(Size::i32Bit,REG_PF,Counter);add(Size::i32Bit,REG_AF,Counter,1);
    mrs(TMP1,ARMEmitter::SystemRegister::NZCV);bfi(Size::i64Bit,TMP1,TMP4,29,1);msr(ARMEmitter::SystemRegister::NZCV,TMP1);
    const uint32_t FlagsDone=GetCursorAddress<uint8_t*>()-CodeData.BlockBegin;
    RecipeFor(Flush,FlagsDone,FalsePC,CompleteDec32|CounterCommitted);
    Fault(5);const uint32_t BranchEnd=GetCursorAddress<uint8_t*>()-CodeData.BlockBegin+4;
    RecipeFor(FlagsDone,BranchEnd,FalsePC,0);b_OrRestart(JumpTarget(Branch->FalseBlock));
  };
  Body(false);(void)Bind(&Body24);Body(true);
}
(void)Bind(&RejectStatic);
if (FaultPhase==1) brk(0xcafd); // Diagnostic only: entry guard failure snapshot.
ldr(TMP4,ARMEmitter::Reg::rsp,40);msr(ARMEmitter::SystemRegister::NZCV,TMP4);
add(Size::i64Bit,ARMEmitter::Reg::rsp,ARMEmitter::Reg::rsp,64);
SpillX87StaticBank();BindOrRestart(&StaticCold);
for (const auto& [Node,Op]:Ops) {
  if(Op->Op==IR::OP_CONDJUMP) {b_OrRestart(MapCC(IR::CondClass::NEQ),&StaticCold);PendingTargetLabel=JumpTarget(Branch->FalseBlock);}
  else EmitIR(Op,Node);
}
return true;
