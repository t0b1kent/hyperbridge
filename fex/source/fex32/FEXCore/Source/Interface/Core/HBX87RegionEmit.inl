// SPDX-License-Identifier: MIT
// One x87 register operation and DEC32/JNZ: qualify semantic IR, never a title.
// The entry proof certifies every remaining iteration before any native FP.
auto EmitX87Region = [&](IR::Ref BlockNode, const IR::IROp_CodeBlock* Block) {
  using namespace FEXCore::Core::X87Region;
  using Size = ARMEmitter::Size;
  const bool StaticMode = FEXCore::HBX87::StaticRegsEnabled() && !CTX->Config.Is64BitMode();
  if ((!FEXCore::HBX87::RegionEnabled(!CTX->Config.Is64BitMode()) && !StaticMode) || SingleInst ||
      X87Recipes.size()+(StaticMode ? 80 : 10)>MaxRecipes) return false;
  const char* FaultSetting=std::getenv("MACRUNNER_HB_X87_REGION_FAULT_PHASE");
  const unsigned FaultPhase=FaultSetting && FaultSetting[0]>='1' && FaultSetting[0]<='7' && !FaultSetting[1] ? FaultSetting[0]-'0' : 0;
  struct Expr {enum Type {Unknown,Top,Index,Address,Constant,CS,CW} T {}; uint64_t Value {};};
  Expr G[32] {};
  struct FP {bool Known {}; bool Result {}; unsigned Slot {};};
  FP V[32] {};
  std::vector<std::pair<IR::Ref,const IR::IROp_Header*>> Ops;
  size_t MathIndex {};
  unsigned ASlot {}, BSlot {}, DSlot {}, CounterGuest {};
  ARMEmitter::Register Counter = ARMEmitter::Reg::r0, DecResult = ARMEmitter::Reg::r0, Carry = ARMEmitter::Reg::r0;
  const IR::IROp_HBX87FastCW* Math {};
  const IR::IROp_CondJump* Branch {};
  uint64_t MathPC {}, DecPC {}, BranchPC {}, CurrentPC=Entry+Block->GuestEntryOffset, FalsePC {};
  bool HaveMarker {}, HaveDec {}, HaveCarry {}, HaveRMIF {}, HaveAF {}, HavePF {}, HaveCounter {}, HaveStore {};
  bool Counter64 {};
  auto Inline = [&](IR::OrderedNodeWrapper W,uint64_t N) {uint64_t C;return IsInlineConstant(W,&C)&&C==N;};
  auto ExprFor = [&](IR::OrderedNodeWrapper W) {return G[GetReg(W).Idx()];};
  for (auto [Node,Op] : IR->GetCode(BlockNode)) {
    Ops.emplace_back(Node,Op);
    switch(Op->Op) {
    case IR::OP_BEGINBLOCK:
    case IR::OP_ENDBLOCK: break;
    case IR::OP_GUESTOPCODE:
      CurrentPC=Entry+Op->C<IR::IROp_GuestOpcode>()->GuestEntryOffset; HaveMarker=true; break;
    case IR::OP_INLINECONSTANT: break;
    case IR::OP_X87FAULTSTATE: break; // X87-CTX P5 metadata, no code; region recipes cover these blocks
    case IR::OP_CONSTANT:
      if(Math) return false;
      G[GetReg(Node).Idx()]={Expr::Constant,uint64_t(Op->C<IR::IROp_Constant>()->Constant)}; break;
    case IR::OP_LOADCONTEXT: {
      if(Math) return false;
      const auto L=Op->C<IR::IROp_LoadContext>();
      if(L->Class!=IR::RegClass::GPR) return false;
      Expr E;
      if(L->Offset==offsetof(FEXCore::Core::CPUState,flags)+X86State::X87FLAG_TOP_LOC && Op->Size==IR::OpSize::i8Bit) E.T=Expr::Top;
      else if(L->Offset==offsetof(FEXCore::Core::CPUState,FCW) && Op->Size==IR::OpSize::i16Bit) E.T=Expr::CW;
      else if(L->Offset==offsetof(FEXCore::Core::CPUState,cs_idx) && Op->Size==IR::OpSize::i16Bit) E.T=Expr::CS;
      else return false;
      G[GetReg(Node).Idx()]=E; break;
    }
    case IR::OP_STORECONTEXT: {
      if(Math) return false;
      const auto S=Op->C<IR::IROp_StoreContext>(); const auto E=ExprFor(S->Value);
      if(S->Class!=IR::RegClass::GPR ||
          !((S->Offset==offsetof(FEXCore::Core::CPUState,X87LastInstruction32.IP) && Op->Size==IR::OpSize::i32Bit && E.T==Expr::Constant && E.Value==CurrentPC) ||
            (S->Offset==offsetof(FEXCore::Core::CPUState,X87LastInstruction32.CS) && Op->Size==IR::OpSize::i16Bit && E.T==Expr::CS))) return false;
      break;
    }
    case IR::OP_ADD: {
      if(Math) return false;
      const auto O=Op->C<IR::IROp_Add>(); const auto E=ExprFor(O->Src1); uint64_t C;
      if((E.T!=Expr::Top && E.T!=Expr::Index) || !IsInlineConstant(O->Src2,&C) || C>=8) return false;
      G[GetReg(Node).Idx()]={Expr::Index,(E.Value+C)&7}; break;
    }
    case IR::OP_AND: {
      if(Math) return false;
      const auto O=Op->C<IR::IROp_And>(); const auto E=ExprFor(O->Src1);
      if((E.T!=Expr::Top && E.T!=Expr::Index) || !Inline(O->Src2,7)) return false;
      G[GetReg(Node).Idx()]={Expr::Index,E.Value}; break;
    }
    case IR::OP_FORMCONTEXTADDRESS: {
      if(Math) return false;
      const auto O=Op->C<IR::IROp_FormContextAddress>(); const auto E=ExprFor(O->Index);
      if((E.T!=Expr::Top && E.T!=Expr::Index) || O->Stride!=16) return false;
      G[GetReg(Node).Idx()]={Expr::Address,E.Value}; break;
    }
    case IR::OP_LOADMEM: {
      if(Math) return false;
      const auto O=Op->C<IR::IROp_LoadMem>(); const auto E=ExprFor(O->Addr);
      if(E.T!=Expr::Address || O->Class!=IR::RegClass::FPR || Op->Size!=IR::OpSize::i128Bit ||
          O->OffsetScale!=1 || !Inline(O->Offset,offsetof(FEXCore::Core::CPUState,mm))) return false;
      V[GetVReg(Node).Idx()]={true,false,unsigned(E.Value)}; break;
    }
    case IR::OP_HBX87FASTCW: {
      if(Math || !HaveMarker) return false;
      Math=Op->C<IR::IROp_HBX87FastCW>();
      const bool ControlMarker=(Math->Kind&FEXCore::HBX87::RegionOnlyKindBit)
        ? Inline(Math->ControlWord,0) : ExprFor(Math->ControlWord).T==Expr::CW;
      if(!(Math->Kind&FEXCore::HBX87::InlineExactKindBit) ||
          (Math->Kind&FEXCore::HBX87::ArithmeticKindMask)>unsigned(Arithmetic::Sqrt) || !ControlMarker) return false;
      const auto A=V[GetVReg(Math->X80Src1).Idx()];
      const auto B=(Math->Kind&FEXCore::HBX87::ArithmeticKindMask)==unsigned(Arithmetic::Sqrt)?A:V[GetVReg(Math->X80Src2).Idx()];
      if(!A.Known || A.Result || !B.Known || B.Result) return false;
      ASlot=A.Slot; BSlot=B.Slot; MathPC=CurrentPC; MathIndex=Ops.size()-1;
      V[GetVReg(Node).Idx()]={true,true,0}; break;
    }
    case IR::OP_NZCVSELECT: {
      const auto O=Op->C<IR::IROp_NZCVSelect>();
      if(!Math || HaveCarry || HaveDec || O->Cond!=IR::CondClass::UGE || !Inline(O->TrueVal,1) || !Inline(O->FalseVal,0)) return false;
      Carry=GetReg(Node);HaveCarry=true;break;
    }
    case IR::OP_SUBWITHFLAGS: {
      const auto O=Op->C<IR::IROp_SubWithFlags>(); const IR::PhysicalRegister R(O->Src1);
      const bool Wide = Op->Size==IR::OpSize::i64Bit && CTX->Config.Is64BitMode() && FEXCore::HBX87::Guest64Enabled();
      if(!Math || !HaveCarry || HaveDec || (Op->Size!=IR::OpSize::i32Bit && !Wide) || !Inline(O->Src2,1) ||
          R.AsRegClass()!=IR::RegClass::GPRFixed || R.Reg>=(CTX->Config.Is64BitMode()?16:8) || CurrentPC<=MathPC) return false;
      Counter64=Wide;
      Counter=GetReg(O->Src1);CounterGuest=R.Reg;DecResult=GetReg(Node);DecPC=CurrentPC;HaveDec=true;break;
    }
    case IR::OP_RMIFNZCV: {
      const auto O=Op->C<IR::IROp_RmifNZCV>();
      if(!HaveDec || HaveRMIF || GetReg(O->Src)!=Carry || O->Rotate!=63 || O->Mask!=2) return false;
      HaveRMIF=true;break;
    }
    case IR::OP_STOREAF:
      if(!HaveDec || HaveAF || HaveCounter || GetReg(Op->C<IR::IROp_StoreAF>()->Value)!=Counter) return false;
      HaveAF=true;break;
    case IR::OP_STOREPF:
      if(!HaveDec || HavePF || GetReg(Op->C<IR::IROp_StorePF>()->Value)!=DecResult) return false;
      HavePF=true;break;
    case IR::OP_STOREREGISTER:
      if(!HaveAF || !HavePF || HaveCounter || GetReg(Op->C<IR::IROp_StoreRegister>()->Value)!=DecResult || GetReg(Node)!=Counter) return false;
      HaveCounter=true;break;
    case IR::OP_STOREMEM: {
      const auto O=Op->C<IR::IROp_StoreMem>();const auto E=ExprFor(O->Addr);const auto F=V[GetVReg(O->Value).Idx()];
      if(!(HaveCounter || (StaticMode && HaveDec && DecResult==Counter)) || HaveStore || E.T!=Expr::Address || !F.Known || !F.Result ||
          O->Class!=IR::RegClass::FPR || Op->Size!=IR::OpSize::i128Bit || O->OffsetScale!=1 ||
          !Inline(O->Offset,offsetof(FEXCore::Core::CPUState,mm))) return false;
      DSlot=E.Value;HaveStore=true;break;
    }
    case IR::OP_CONDJUMP:
      if(!HaveStore || !HaveRMIF || Branch || CurrentPC<=DecPC) return false;
      Branch=Op->C<IR::IROp_CondJump>();BranchPC=CurrentPC;
      if(!Branch->FromNZCV || Branch->Cond!=IR::CondClass::NEQ || IR->GetOp<IR::IROp_CodeBlock>(Branch->TrueBlock)->ID!=Block->ID) return false;
      break;
    default: return false;
    }
  }
  if(!Branch || (!StaticMode && ASlot==BSlot && (Math->Kind&FEXCore::HBX87::ArithmeticKindMask)!=unsigned(Arithmetic::Sqrt)) ||
      (DSlot!=ASlot && DSlot!=BSlot)) return false;
  const auto FalseID=IR->GetOp<IR::IROp_CodeBlock>(Branch->FalseBlock)->ID;
  for(auto [OtherNode,OtherHeader]:IR->GetBlocks()) {
    const auto Other=OtherHeader->C<IR::IROp_CodeBlock>();
    if(Other->ID!=FalseID) continue;
    if(Other->EntryPoint) FalsePC=Entry+Other->GuestEntryOffset;
    for(auto [Node,Op]:IR->GetCode(OtherNode)) if(Op->Op==IR::OP_GUESTOPCODE) {FalsePC=Entry+Op->C<IR::IROp_GuestOpcode>()->GuestEntryOffset;break;}
  }
  if(FalsePC<=BranchPC) return false;
  if (StaticMode) {
#include "Interface/Core/HBX87StaticRegionEmit.inl"
  }
  // Original bookkeeping (FIP/CS) is emitted once before the entry-only call.
  for(size_t i=0;i<MathIndex;++i) EmitIR(Ops[i].second,Ops[i].first);
  ARMEmitter::BiDirectionalLabel Cold;
  ARMEmitter::ForwardLabel Reject,PC24;
  sub(Size::i64Bit,ARMEmitter::Reg::rsp,ARMEmitter::Reg::rsp,64);
  mrs(TMP4,ARMEmitter::SystemRegister::NZCV);
  str(TMP4,ARMEmitter::Reg::rsp,40);
  // 0211: DEC64 may use the accepted DEC32 body only for a positive signed
  // 31-bit entry count. Every intermediate counter then has zero high bits;
  // DEC32/DEC64 result, PF/AF/ZF/SF/OF agree and CF remains the entry CF.
  // The bound also makes CompleteDec32 recovery exact for the Guest64 GPR.
  if (Counter64) {
    lsr(Size::i64Bit,TMP1,Counter,31);
    (void)cbnz(Size::i64Bit,TMP1,&Reject);
  }
  str(Counter.W(),ARMEmitter::Reg::rsp,0);
  mrs(TMP1,ARMEmitter::SystemRegister::FPCR);str(TMP1.W(),ARMEmitter::Reg::rsp,4);
  LoadConstant(Size::i32Bit,TMP1,uint32_t(Math->Kind&FEXCore::HBX87::ArithmeticKindMask)|(ASlot<<8)|(BSlot<<16)|(DSlot<<24));
  str(TMP1.W(),ARMEmitter::Reg::rsp,8);
  const auto Pushed=PushDynamicRegs(TMP1);
  SpillStaticRegs(TMP1);
  mov(Size::i64Bit,ARMEmitter::Reg::r0,STATE);
  add(Size::i64Bit,ARMEmitter::Reg::r1,ARMEmitter::Reg::rsp,Pushed);
  add(Size::i64Bit,ARMEmitter::Reg::r2,ARMEmitter::Reg::rsp,Pushed+16);
  ARMEmitter::BiDirectionalLabel GuardLiteral;
  ARMEmitter::ForwardLabel CallGuard;
  ldr(TMP4,&GuardLiteral);(void)b(&CallGuard);
  Align(8);BindOrRestart(&GuardLiteral);
  PlaceNamedSymbolLiteral(InsertNamedSymbolLiteral(RelocNamedSymbolLiteral::NamedSymbol::SYMBOL_LITERAL_X87_REGION_GUARD));
  (void)Bind(&CallGuard);
  if(!CTX->Config.DisableVixlIndirectCalls) GenerateIndirectRuntimeCall<bool,const FEXCore::Core::CpuStateFrame*,const GuardRequest*,GuardValues*>(TMP4);
  else blr(TMP4);
  str(ARMEmitter::XReg::x0,ARMEmitter::Reg::rsp,Pushed+48);
  FillStaticRegs();PopDynamicRegs();
  ldr(TMP1,ARMEmitter::Reg::rsp,48);
  ldr(TMP2,ARMEmitter::Reg::rsp,40);msr(ARMEmitter::SystemRegister::NZCV,TMP2);
  (void)cbz(Size::i64Bit,TMP1,&Reject);
  ldr(VTMP1.D(),ARMEmitter::Reg::rsp,16);ldr(VTMP2.D(),ARMEmitter::Reg::rsp,24);
  ldrb(TMP1,ARMEmitter::Reg::rsp,32);
  add(Size::i64Bit,ARMEmitter::Reg::rsp,ARMEmitter::Reg::rsp,64);
  mov(Size::i32Bit,TMP3,Counter); // Initial count survives every hot iteration.
  cset(Size::i64Bit,TMP4,MapCC(IR::CondClass::UGE));
  sub(Size::i64Bit,TMP1,TMP1,unsigned(Format::Binary24));
  (void)cbz(Size::i64Bit,TMP1,&PC24);
  auto EmitBody=[&](Format Precision) {
    ARMEmitter::BiDirectionalLabel Hot;
    BindOrRestart(&Hot);
    const uint32_t Start=GetCursorAddress<uint8_t*>()-CodeData.BlockBegin;
    auto Fault=[&](unsigned Phase) {if(FaultPhase==Phase) brk(0xcafd);};
    auto LaterFault=[&](unsigned Phase) {
      if(FaultPhase!=Phase) return;
      ARMEmitter::ForwardLabel First;
      sub(Size::i32Bit,TMP1,TMP3,Counter);
      (void)cbz(Size::i32Bit,TMP1,&First);brk(0xcafd);(void)Bind(&First);
    };
    Fault(1);LaterFault(7);
    const auto D=DSlot==ASlot?VTMP1:VTMP2;
    const auto Op=Arithmetic(Math->Kind&FEXCore::HBX87::ArithmeticKindMask);
    if(Precision==Format::Binary53) {
      switch(Op) {
      case Arithmetic::Add: fadd(D.D(),VTMP1.D(),VTMP2.D());break;
      case Arithmetic::Sub: fsub(D.D(),VTMP1.D(),VTMP2.D());break;
      case Arithmetic::Mul: fmul(D.D(),VTMP1.D(),VTMP2.D());break;
      case Arithmetic::Div: fdiv(D.D(),VTMP1.D(),VTMP2.D());break;
      case Arithmetic::Sqrt: fsqrt(D.D(),VTMP1.D());break;
      }
    } else {
      switch(Op) {
      case Arithmetic::Add: fadd(D.S(),VTMP1.S(),VTMP2.S());break;
      case Arithmetic::Sub: fsub(D.S(),VTMP1.S(),VTMP2.S());break;
      case Arithmetic::Mul: fmul(D.S(),VTMP1.S(),VTMP2.S());break;
      case Arithmetic::Div: fdiv(D.S(),VTMP1.S(),VTMP2.S());break;
      case Arithmetic::Sqrt: fsqrt(D.S(),VTMP1.S());break;
      }
    }
    const uint32_t AfterFP=GetCursorAddress<uint8_t*>()-CodeData.BlockBegin;
    Fault(2);LaterFault(6);
    subs(Size::i32Bit,Counter,Counter,1);
    const uint32_t AfterDEC=GetCursorAddress<uint8_t*>()-CodeData.BlockBegin;
    Fault(3);
    EmitSuspendInterruptCheck();
    b_OrRestart(MapCC(IR::CondClass::NEQ),&Hot);
    const uint32_t Flush=GetCursorAddress<uint8_t*>()-CodeData.BlockBegin;
    auto AddRecipe=[&](uint32_t Begin,uint32_t End,uint64_t RIP,uint8_t Controls) {
      Recipe R {};R.HostBegin=Begin;R.HostEnd=End;R.GuestRIP=RIP;R.LogicalSlotMask=1U<<DSlot;R.Precision=Precision;
      R.HostQForSlot[DSlot]=D.Idx();R.CounterGuest=CounterGuest;R.CounterHost=Counter.Idx();R.CarryHost=TMP4.Idx();R.Controls=Controls;
      R.InitialCounterHost=TMP3.Idx();
      X87Recipes.push_back(R);
    };
    AddRecipe(Start,AfterFP,MathPC,CompleteDec32|CounterCommitted|KeepEntryFlagsIfInitial);
    AddRecipe(AfterFP,AfterDEC,DecPC,CompleteDec32|CounterCommitted|KeepEntryFlagsIfInitial);
    AddRecipe(AfterDEC,Flush,BranchPC,CompleteDec32|CounterCommitted);
    Fault(4);
    if(FEXCore::HBX87::Stats::Enabled()) {
      // Retired only after a completed region, never certified iterations on entry.
      LOGMAN_THROW_A_FMT(CTX->HostFeatures.SupportsAtomics,"x87 region statistics require LSE");
      ARMEmitter::BiDirectionalLabel StatsLiteral;
      ARMEmitter::ForwardLabel HaveStats;
      ldr(TMP1,&StatsLiteral);(void)b(&HaveStats);Align(8);BindOrRestart(&StatsLiteral);
      PlaceNamedSymbolLiteral(InsertNamedSymbolLiteral(RelocNamedSymbolLiteral::NamedSymbol::SYMBOL_LITERAL_X87_REGION_STATS));
      (void)Bind(&HaveStats);ldr(TMP1,TMP1,0);
      add(Size::i64Bit,TMP1,TMP1,sizeof(uint64_t)*(Precision==Format::Binary53?FEXCore::HBX87::Stats::RegionRetired53:FEXCore::HBX87::Stats::RegionRetired24));
      ldaddal(ARMEmitter::SubRegSize::i64Bit,TMP3,TMP2,TMP1);
    }
    mov(Size::i32Bit,REG_PF,Counter);add(Size::i32Bit,REG_AF,Counter,1);
    mrs(TMP1,ARMEmitter::SystemRegister::NZCV);bfi(Size::i64Bit,TMP1,TMP4,29,1);msr(ARMEmitter::SystemRegister::NZCV,TMP1);
    const uint32_t FlagsDone=GetCursorAddress<uint8_t*>()-CodeData.BlockBegin;
    AddRecipe(Flush,FlagsDone,FalsePC,CompleteDec32|CounterCommitted);
    Fault(5);
    const unsigned Fraction=Precision==Format::Binary53?52:23,ExpBits=Precision==Format::Binary53?11:8;
    fmov(Size::i64Bit,TMP1,D,false);
    ubfx(Size::i64Bit,TMP2,TMP1,Fraction,ExpBits);
    lsr(Size::i64Bit,TMP3,TMP1,Fraction+ExpBits);lsl(Size::i64Bit,TMP3,TMP3,15);
    ARMEmitter::ForwardLabel Zero,Packed;
    (void)cbz(Size::i64Bit,TMP2,&Zero);
    LoadConstant(Size::i64Bit,TMP4,Precision==Format::Binary53?15360:16256);
    add(Size::i64Bit,TMP2,TMP2,TMP4);orr(Size::i64Bit,TMP2,TMP2,TMP3);
    ubfx(Size::i64Bit,TMP1,TMP1,0,Fraction);orr(Size::i64Bit,TMP1,TMP1,uint64_t{1}<<Fraction);
    lsl(Size::i64Bit,TMP1,TMP1,63-Fraction);(void)b(&Packed);
    (void)Bind(&Zero);mov(Size::i64Bit,TMP1,ARMEmitter::Reg::zr);mov(Size::i64Bit,TMP2,TMP3);
    (void)Bind(&Packed);
    ldrb(TMP3,STATE,offsetof(FEXCore::Core::CPUState,flags)+X86State::X87FLAG_TOP_LOC);
    add(Size::i64Bit,TMP3,TMP3,DSlot);and_(Size::i64Bit,TMP3,TMP3,7);lsl(Size::i64Bit,TMP3,TMP3,4);
    add(Size::i64Bit,TMP4,STATE,offsetof(FEXCore::Core::CPUState,mm));add(Size::i64Bit,TMP4,TMP4,TMP3);
    stp<ARMEmitter::IndexType::OFFSET>(TMP1,TMP2,TMP4,0);
    AddRecipe(FlagsDone,GetCursorAddress<uint8_t*>()-CodeData.BlockBegin,FalsePC,0);
    b_OrRestart(JumpTarget(Branch->FalseBlock));
  };
  // Binary alias forms remain on the original path; unary sqrt owns one bank.
  EmitBody(Format::Binary53);(void)Bind(&PC24);EmitBody(Format::Binary24);
  (void)Bind(&Reject);add(Size::i64Bit,ARMEmitter::Reg::rsp,ARMEmitter::Reg::rsp,64);
  BindOrRestart(&Cold);
  for(const auto& [Node,Op]:Ops) {
    if(Op->Op==IR::OP_CONDJUMP) {b_OrRestart(MapCC(IR::CondClass::NEQ),&Cold);PendingTargetLabel=JumpTarget(Branch->FalseBlock);}
    else EmitIR(Op,Node);
  }
  return true;
};
