// SPDX-License-Identifier: MIT
// Recovery tests use SoftFloat widening and explicit DEC flag edge witnesses.
#include <FEXCore/Core/CoreState.h>
#include <FEXCore/Core/X86Enums.h>
#include <FEXCore/Core/X87Region.h>
#include <FEXCore/Core/X87Static.h>
#include "Interface/Core/CPUBackend.h"
#include "Interface/Core/LookupCache.h"
#include "Interface/Core/Frontend.h"
#include "Interface/Core/OpcodeDispatcher.h"
#include "Interface/IR/PassManager.h"
#include "Interface/GDBJIT/GDBJIT.h"
extern "C" {
#include <SoftFloat-3e/platform.h>
#include <SoftFloat-3e/softfloat.h>
}
#include <array>
#include <cstdio>
#include <cstring>
#include <span>
static_assert(offsetof(extFloat80_t, signif) == 0 && offsetof(extFloat80_t, signExp) == 8);

using namespace FEXCore::Core;
using namespace FEXCore::Core::X87Region;
using Backend = FEXCore::CPU::CPUBackend;
unsigned Failures {}, WidenCases {}, RecoveryCases {}, NegativeCases {};
unsigned GuardCases {}, GuardAccepted {}, GuardOperations {}, GuardRejected {};
void Check(bool Equal, const char* Name) {
  if (!Equal) { if (Failures < 8) std::fprintf(stderr,"FAILED %s\n",Name); ++Failures; }
}
uint64_t Random(uint64_t& State) {
  State ^= State << 13; State ^= State >> 7; State ^= State << 17; return State;
}
void WidenTest(uint64_t Bits, Format Precision) {
  const bool Wide = Precision == Format::Binary53;
  const unsigned F = Wide ? 52 : 23, E = Wide ? 11 : 8;
  const bool Finite = ((Bits >> F) & ((uint64_t {1} << E)-1)) != ((uint64_t {1} << E)-1);
  Raw80 Out {0x1234,0x5678};
  const bool Accepted = Widen(Bits,Precision,Out);
  Check(Accepted == Finite,"finite admission");
  if (Finite) {
    softfloat_state State {};
    const auto Ref = Wide ? f64_to_extF80(&State,float64_t{Bits}) : f32_to_extF80(&State,float32_t{uint32_t(Bits)});
    Check(Out.Significand == Ref.signif && Out.SignExponent == Ref.signExp,"SoftFloat exact widening");
  } else {
    Check(Out.Significand == 0x1234 && Out.SignExponent == 0x5678,"rejected widening unchanged");
  }
  ++WidenCases;
}
struct Fixture {
  alignas(64) std::array<uint8_t,4096> Block {};
  CpuStateFrame Frame {};
  uint64_t GPR[32] {};
  __uint128_t Q[32] {};
  Backend::JITCodeTail* Tail {};
  Header* Extension {};
  Recipe* Recipes {};
  Fixture() {
    const auto Begin = reinterpret_cast<uintptr_t>(Block.data());
    auto* H = reinterpret_cast<Backend::JITCodeHeader*>(Block.data());
    H->OffsetToBlockTail = 512;
    Tail = reinterpret_cast<Backend::JITCodeTail*>(Block.data()+512);
    Tail->Size = 1024;
    Tail->RIP = 0x1000;
    Tail->GuestSize = 16;
    Tail->OffsetToRIPEntries = sizeof(*Tail);
    Tail->_Pad[0] = TailMarker; Tail->_Pad[1] = Version;
    const auto At = (Begin+512+sizeof(*Tail)+7)&~uintptr_t(7);
    Extension = reinterpret_cast<Header*>(At);
    *Extension = {Magic,Version,sizeof(Recipe),3,sizeof(Header)+3*sizeof(Recipe)};
    Recipes = reinterpret_cast<Recipe*>(Extension+1);
    for (unsigned i=0;i<3;++i) {
      auto& R = Recipes[i]; R.HostBegin=16+i*16; R.HostEnd=32+i*16;
      R.GuestRIP=i?0x1008:0x1000; R.LogicalSlotMask=0xff; R.Precision=Format::Binary53;
      for(unsigned s=0;s<8;++s) R.HostQForSlot[s]=16+s;
      R.CounterGuest=1; R.CounterHost=6; R.CarryHost=5;
      R.Controls=i==1?CompleteDec32:i==2?(CompleteDec32|CounterCommitted):0;
    }
    Frame.State.InlineJITBlockHeader=Begin;
    Frame.State.FCW=0x027f; Frame.State.AbridgedFTW=0xff;
  }
  Recovery Recover(unsigned Offset) { return Materialize(&Frame,reinterpret_cast<uintptr_t>(Block.data())+Offset,GPR,Q); }
  template<class Mutation> void Negative(Mutation Mutate) {
    Mutate(*this);
    std::array<uint8_t,sizeof(Frame)> Before;
    std::memcpy(Before.data(),&Frame,sizeof(Frame));
    Check(Recover(20).State==Status::Failed,"invalid recipe/value rejected");
    Check(std::memcmp(Before.data(),&Frame,sizeof(Frame))==0,"failed recovery transactional");
    ++NegativeCases;
  }
};
template<class T> uint64_t HostArithmetic(Arithmetic Op, uint64_t A, uint64_t B) {
  T X, Y, Z;
  if constexpr (sizeof(T)==8) {X=std::bit_cast<double>(A); Y=std::bit_cast<double>(B);}
  else {X=std::bit_cast<float>(uint32_t(A)); Y=std::bit_cast<float>(uint32_t(B));}
  if constexpr (sizeof(T)==8) {
    switch(Op) {
    case Arithmetic::Add: asm("fadd %d0,%d1,%d2" : "=w"(Z) : "w"(X),"w"(Y)); break;
    case Arithmetic::Sub: asm("fsub %d0,%d1,%d2" : "=w"(Z) : "w"(X),"w"(Y)); break;
    case Arithmetic::Mul: asm("fmul %d0,%d1,%d2" : "=w"(Z) : "w"(X),"w"(Y)); break;
    case Arithmetic::Div: asm("fdiv %d0,%d1,%d2" : "=w"(Z) : "w"(X),"w"(Y)); break;
    case Arithmetic::Sqrt: asm("fsqrt %d0,%d1" : "=w"(Z) : "w"(X)); break;
    }
    return std::bit_cast<uint64_t>(Z);
  } else {
    switch(Op) {
    case Arithmetic::Add: asm("fadd %s0,%s1,%s2" : "=w"(Z) : "w"(X),"w"(Y)); break;
    case Arithmetic::Sub: asm("fsub %s0,%s1,%s2" : "=w"(Z) : "w"(X),"w"(Y)); break;
    case Arithmetic::Mul: asm("fmul %s0,%s1,%s2" : "=w"(Z) : "w"(X),"w"(Y)); break;
    case Arithmetic::Div: asm("fdiv %s0,%s1,%s2" : "=w"(Z) : "w"(X),"w"(Y)); break;
    case Arithmetic::Sqrt: asm("fsqrt %s0,%s1" : "=w"(Z) : "w"(X)); break;
    }
    return std::bit_cast<uint32_t>(Z);
  }
}
void GuardTest(Format P, Arithmetic Op, unsigned Top, uint64_t A, uint64_t B,
               unsigned N, unsigned Layout, unsigned Invalid) {
  CpuStateFrame Frame {};
  Frame.State.FCW=P==Format::Binary53?0x027f:0x007f;
  Frame.State.flags[FEXCore::X86State::X87FLAG_TOP_LOC]=Top;
  Frame.State.flags[FEXCore::X86State::RFLAG_TF_RAW_LOC]=2; // TF clear, FEX block bit set.
  Frame.State.AbridgedFTW=(1U<<Top)|(1U<<((Top+1)&7));
  const unsigned SourceB=Layout==2?0:1, Destination=Layout==1?1:0;
  Raw80 RA {}, RB {}; Widen(A,P,RA); Widen(B,P,RB);
  Frame.State.mm[Top][0]=RA.Significand;Frame.State.mm[Top][1]=RA.SignExponent;
  Frame.State.mm[(Top+1)&7][0]=RB.Significand;Frame.State.mm[(Top+1)&7][1]=RB.SignExponent;
  GuardRequest Request {N,0,Op,0,uint8_t(SourceB),uint8_t(Destination)};
  switch(Invalid) {
  case 1: Frame.State.FCW=0x037f; break;
  case 2: Frame.State.FCW|=0x400; break;
  case 3: Frame.State.FCW&=~1U; break;
  case 4: Request.FPCR=1U<<24; break;
  case 5: Frame.State.flags[FEXCore::X86State::X87FLAG_C1_LOC]=1; break;
  case 6: Frame.State.AbridgedFTW=0; break;
  case 7: Frame.State.flags[FEXCore::X86State::RFLAG_TF_RAW_LOC]=3; break;
  }
  GuardValues Out, Before;
  std::memset(&Out,0xa5,sizeof(Out));std::memcpy(&Before,&Out,sizeof(Out));
  std::array<uint8_t,sizeof(Frame)> FrameBefore;
  std::memcpy(FrameBefore.data(),&Frame,sizeof(Frame));
  const bool Accepted=Guard(&Frame,&Request,&Out);
  ++GuardCases;
  Check(std::memcmp(FrameBefore.data(),&Frame,sizeof(Frame))==0,"guard canonical state unchanged");
  if(!Accepted) {++GuardRejected; Check(std::memcmp(&Before,&Out,sizeof(Out))==0,"failed guard output unchanged"); return;}
  Check(!Invalid,"invalid controls rejected");
  Check(Out.Precision==P && Out.BitsA==A && Out.BitsB==((Op==Arithmetic::Sqrt || !SourceB)?A:B),"guard decoded exact binary inputs");
  ++GuardAccepted;
  uint64_t Bits[2]={A,B};
  extFloat80_t Exact[2] {};
  Exact[0].signif=RA.Significand;Exact[0].signExp=RA.SignExponent;
  Exact[1].signif=RB.Significand;Exact[1].signExp=RB.SignExponent;
  for(unsigned i=0;i<N;++i) {
    softfloat_state State {}; State.roundingPrecision=P==Format::Binary53?64:32;
    extFloat80_t Result {};
    switch(Op) {
    case Arithmetic::Add: Result=extF80_add(&State,Exact[0],Exact[SourceB]); break;
    case Arithmetic::Sub: Result=extF80_sub(&State,Exact[0],Exact[SourceB]); break;
    case Arithmetic::Mul: Result=extF80_mul(&State,Exact[0],Exact[SourceB]); break;
    case Arithmetic::Div: Result=extF80_div(&State,Exact[0],Exact[SourceB]); break;
    case Arithmetic::Sqrt: Result=extF80_sqrt(&State,Exact[0]); break;
    }
    uint64_t FPSRBefore,FPSRAfter;
    asm volatile("mrs %0,fpsr" : "=r"(FPSRBefore));
    const auto Value=P==Format::Binary53?HostArithmetic<double>(Op,Bits[0],Bits[SourceB]):HostArithmetic<float>(Op,Bits[0],Bits[SourceB]);
    asm volatile("mrs %0,fpsr" : "=r"(FPSRAfter));
    Raw80 Host {}; Check(Widen(Value,P,Host),"guard result finite");
    Check(Host.Significand==Result.signif && Host.SignExponent==Result.signExp,"whole-loop exact SoftFloat result");
    Check(State.exceptionFlags==0 && FPSRBefore==FPSRAfter,"no software/host exception side effect");
    Exact[Destination]=Result; Bits[Destination]=Value;
    ++GuardOperations;
  }
}
int main() {
  uint64_t Seed=0xd86f792423519b01ULL;
  for(unsigned i=0;i<100000;++i) { WidenTest(Random(Seed),Format::Binary53); WidenTest(uint32_t(Random(Seed)),Format::Binary24); }
  for(uint64_t v : {0ULL,0x8000000000000000ULL,1ULL,0x000fffffffffffffULL,0x0010000000000000ULL,
      0x3ff0000000000000ULL,0x7fefffffffffffffULL,0x7ff0000000000000ULL,0x7ff8000000000001ULL}) WidenTest(v,Format::Binary53);
  for(uint64_t v : {0ULL,0x80000000ULL,1ULL,0x007fffffULL,0x00800000ULL,
      0x3f800000ULL,0x7f7fffffULL,0x7f800000ULL,0x7fc00001ULL}) WidenTest(v,Format::Binary24);
  struct DecEdge {uint32_t Before,Flags;};
  constexpr DecEdge Edges[]={{0,0x94},{1,0x44},{2,0},{0x10,0x14},{0x100,0x14},{0x80000000,0x814},{0xffffffff,0x80}};
  for(auto P : {Format::Binary53,Format::Binary24}) for(unsigned Top=0;Top<8;++Top) {
    for(auto Edge : Edges) for(unsigned CF=0;CF<2;++CF) for(unsigned Committed=0;Committed<2;++Committed) {
      Fixture F; F.Frame.State.FCW=P==Format::Binary53?0x027f:0x007f;
      F.Frame.State.flags[FEXCore::X86State::X87FLAG_TOP_LOC]=Top;
      for(auto& R : std::span(F.Recipes,3)) R.Precision=P;
      F.GPR[5]=CF^1; F.GPR[6]=Committed?Edge.Before-1:Edge.Before;
      for(unsigned s=0;s<8;++s) F.Q[16+s]=P==Format::Binary53?(0x3ff0000000000000ULL+s):(0x3f800000ULL+s);
      const auto FTW=F.Frame.State.AbridgedFTW;
      const auto R=F.Recover(Committed?52:36);
      Check(R.State==Status::Present && R.CanonicalResume && R.GuestRIP==0x1008,"phase recovery");
      Check(F.Frame.State.gregs[1]==uint32_t(Edge.Before-1),"DEC partial commit completed once");
      Check(R.EFlagsMask==0x8d5 && R.EFlagsValue==(Edge.Flags|CF),"explicit DEC flags");
      Check(F.Frame.State.AbridgedFTW==FTW && F.Frame.State.flags[FEXCore::X86State::X87FLAG_TOP_LOC]==Top,"TOP/tags stable");
      for(unsigned s=0;s<8;++s) {
        softfloat_state State{};
        const auto Ref=P==Format::Binary53?f64_to_extF80(&State,float64_t{uint64_t(F.Q[16+s])}):
            f32_to_extF80(&State,float32_t{uint32_t(F.Q[16+s])});
        Check(F.Frame.State.mm[(Top+s)&7][0]==Ref.signif && F.Frame.State.mm[(Top+s)&7][1]==Ref.signExp,"slot rotation/materialization");
      }
      ++RecoveryCases;
    }
  }
  { Fixture F; F.Negative([](auto& f){f.Extension->Count=MaxRecipes+1;}); }
  { Fixture F; F.Negative([](auto& f){f.Extension->VersionValue=Version+1;}); }
  { Fixture F; F.Negative([](auto& f){f.Recipes[1].HostBegin=20;}); }
  { Fixture F; F.Negative([](auto& f){f.Recipes[0].HostQForSlot[0]=32;}); }
  { Fixture F; F.Negative([](auto& f){f.Recipes[0].Controls=0x80;}); }
  { Fixture F; F.Negative([](auto& f){f.Q[16]=0x7ff0000000000000ULL;}); }
  { Fixture F; F.Negative([](auto& f){f.Frame.State.FCW=0x037f;}); }
  { Fixture F; F.Negative([](auto& f){f.Frame.State.AbridgedFTW=0xfe;}); }
  { Fixture F; F.Negative([](auto& f){f.Tail->Size=513;}); }
  { Fixture F; F.Negative([](auto& f){f.Recipes[0].GuestRIP=0xfff;}); }
  { Fixture F; F.Negative([](auto& f){f.Recipes[0].GuestRIP=0x1010;}); }
  { Fixture F; F.Negative([](auto& f){f.Tail->GuestSize=0;}); }
  { Fixture F; F.Negative([](auto& f){f.Tail->RIP=UINT64_MAX-1; f.Tail->GuestSize=16;}); }
  { Fixture F; F.Negative([](auto& f){f.Recipes[0].Controls=CompleteDec32;f.Recipes[0].CounterHost=31;}); }
  { Fixture F; F.Negative([](auto& f){f.Recipes[0].Controls=CompleteDec32;f.Recipes[0].CarryHost=31;}); }
  { Fixture F; F.Negative([](auto& f){f.Recipes[0].Controls=CompleteDec32|CounterCommitted|KeepEntryFlagsIfInitial;f.Recipes[0].InitialCounterHost=31;}); }
  for(auto P : {Format::Binary53,Format::Binary24}) for(unsigned Top=0;Top<8;++Top)
      for(unsigned CF=0;CF<2;++CF) for(unsigned First=0;First<2;++First) {
    Fixture F;
    F.Frame.State.FCW=P==Format::Binary53?0x027f:0x007f;
    F.Frame.State.flags[FEXCore::X86State::X87FLAG_TOP_LOC]=Top;
    auto& R=F.Recipes[0];R.Precision=P;R.Controls=CompleteDec32|CounterCommitted|KeepEntryFlagsIfInitial;
    R.InitialCounterHost=4;
    F.GPR[4]=17;F.GPR[5]=CF^1;F.GPR[6]=First?((uint64_t{1}<<40)|17):15;
    F.Frame.State.gregs[1]=F.GPR[6];F.Frame.State.pf_raw=0x71;F.Frame.State.af_raw=0x42;
    for(unsigned s=0;s<8;++s)F.Q[16+s]=P==Format::Binary53?0x3ff0000000000000ULL:0x3f800000ULL;
    const auto BeforePF=F.Frame.State.pf_raw,BeforeAF=F.Frame.State.af_raw;
    const auto Got=F.Recover(20);
    Check(Got.State==Status::Present && Got.GuestRIP==0x1000,"previous DEC/first phase recovery");
    if(First) {
      Check(Got.EFlagsMask==0 && F.Frame.State.gregs[1]==F.GPR[6] &&
          F.Frame.State.pf_raw==BeforePF && F.Frame.State.af_raw==BeforeAF,"first iteration retains original flags/high counter");
    } else {
      Check(Got.EFlagsMask==0x8d5 && Got.EFlagsValue==(0x14|CF) && F.Frame.State.gregs[1]==15 &&
          F.Frame.State.pf_raw==15 && F.Frame.State.af_raw==16,"previous iteration DEC flags/counter");
    }
    ++RecoveryCases;
  }
  { Fixture F; F.Tail->_Pad[0]=0; Check(F.Recover(20).State==Status::Empty,"legacy tail empty"); }
  { Fixture F; Check(F.Recover(80).State==Status::Empty,"outside live interval empty"); }
  for(auto P : {Format::Binary53,Format::Binary24}) for(unsigned i=0;i<2500;++i) {
    const unsigned Fraction=P==Format::Binary53?52:23, Bias=P==Format::Binary53?1023:127;
    const uint64_t Sign=Random(Seed)&1U, MantissaMask=(uint64_t{1}<<Fraction)-1;
    const int E=int(Random(Seed)%41)-20;
    uint64_t A=(Sign<<(Fraction+(P==Format::Binary53?11:8)))|(uint64_t(int(Bias)+E)<<Fraction);
    uint64_t B=(uint64_t(Bias)<<Fraction);
    if(i%4==0) A|=Random(Seed)&MantissaMask;
    if(i%4==1) {
      const int32_t V=int32_t(Random(Seed)%1000)-500;
      const uint32_t Magnitude=V<0?-V:V;
      A=uint64_t(V<0)<<(Fraction+(P==Format::Binary53?11:8));
      if(Magnitude) {
        const unsigned Leading=31-std::countl_zero(Magnitude);
        A|=(uint64_t(Bias+Leading)<<Fraction)|((uint64_t(Magnitude)<<(Fraction-Leading))&MantissaMask);
      }
    }
    if(i%4==2) B=uint64_t(int(Bias)+int(Random(Seed)%9)-4)<<Fraction;
    if(i%4==3) A=Sign<<(Fraction+(P==Format::Binary53?11:8));
    const unsigned Counts[]={1,2,3,17,64};
    for(unsigned Op=0;Op<5;++Op) for(unsigned Layout=0;Layout<3;++Layout)
      GuardTest(P,Arithmetic(Op),i%8,A,B,Counts[i%5],Layout,i%13<7?i%13+1:0);
  }
  unsigned StaticRoundtrip {}, StaticRecovery {}, StaticReject {};
  for (auto P : {Format::Binary53,Format::Binary24}) for(unsigned i=0;i<100000;++i) {
    const uint64_t Bits = P==Format::Binary53 ? Random(Seed) : uint32_t(Random(Seed));
    Raw80 R {}; Check(X87Static::WidenIEEE(Bits,P,R),"IEEE export always valid");
    const unsigned F=P==Format::Binary53?52:23,E=P==Format::Binary53?11:8;
    if(((Bits>>F)&((1U<<E)-1))!=((1U<<E)-1)) {
      uint64_t Back=~Bits;Check(X87Static::Narrow(R,P,Back)&&Back==Bits,"exact binary roundtrip incl subnormal");
    }
    ++StaticRoundtrip;
  }
  for(auto P : {Format::Binary53,Format::Binary24}) for(unsigned Top=0;Top<8;++Top) {
    InternalThreadState T{};auto& F=T.BaseFrameState;F.Thread=&T;
    F.State.FCW=P==Format::Binary53?0x027f:0x007f;F.State.AbridgedFTW=255;
    F.State.flags[FEXCore::X86State::X87FLAG_TOP_LOC]=Top;
    for(unsigned Slot=0;Slot<8;++Slot) {Raw80 R{};X87Static::WidenIEEE(P==Format::Binary53?0x3ff0000000000000ULL:0x3f800000ULL,P,R);
      F.State.mm[Slot][0]=R.Significand;F.State.mm[Slot][1]=R.SignExponent;}
    GuardRequest Req{17,0,Arithmetic(0x80),0,1,0};GuardValues V{};
    Check(X87Static::Prepare(&F,&Req,&V),"static entry finite full bank");
    Check(T.X87Cache.FormatMask==255&&T.X87Cache.Live==0&&T.X87Cache.DirtyMask==0,"bank not published before scalar fill");
    __uint128_t Q[32]{};
    const uint64_t Edges[]={0,1,P==Format::Binary53?0x7ff0000000000000ULL:0x7f800000ULL,
      P==Format::Binary53?0x7ff8000000001234ULL:0x7fc00123ULL};
    for(auto Bits:Edges) {
      for(unsigned Slot=0;Slot<8;++Slot)Q[24+Slot]=Bits;
      T.X87Cache.Live=1;T.X87Cache.DirtyMask=255;
      Check(X87Static::MaterializeHost(&F,Q),"bank snapshot export incl zero subnormal inf nan");
      Raw80 R{};X87Static::WidenIEEE(Bits,P,R);
      for(unsigned Slot=0;Slot<8;++Slot)Check(F.State.mm[Slot][0]==R.Significand&&F.State.mm[Slot][1]==R.SignExponent,"all physical slots widened");
      ++StaticRecovery;
    }
    std::array<uint8_t,sizeof(CPUState)> Before{};memcpy(Before.data(),&F.State,sizeof(CPUState));T.X87Cache.Live=1;T.X87Cache.DirtyMask=255;T.X87Cache.FormatMask=254;
    Check(!X87Static::MaterializeHost(&F,Q)&&!memcmp(Before.data(),&F.State,sizeof(CPUState)),"corrupt format mask fails transactionally");++StaticReject;
    T.X87Cache.Live=0;F.State.FCW=0x037f;
    const auto CacheBefore=T.X87Cache;
    Check(!X87Static::Prepare(&F,&Req,&V)&&!memcmp(&CacheBefore,&T.X87Cache,sizeof(CacheBefore)),"PC64 admission leaves cache unchanged");++StaticReject;
  }
  Raw80 WideInteger{0x8000000000000001ULL,0x403e};uint64_t Bits{};
  Check(!X87Static::Narrow(WideInteger,Format::Binary53,Bits),"FILD int64 beyond 53 bits rejects");++StaticReject;
  std::printf("x87-static-unit roundtrip=%u recovery=%u negative=%u failures=%u\n",StaticRoundtrip,StaticRecovery,StaticReject,Failures);
  std::printf("x87-region-unit widening=%u recovery=%u negative=%u guard_cases=%u guard_accepted=%u guard_rejected=%u guard_operations=%u failures=%u\n",
      WidenCases,RecoveryCases,NegativeCases,GuardCases,GuardAccepted,GuardRejected,GuardOperations,Failures);
  std::printf("x87-layout-baseline cpu=%zu frame=%zu thread=%zu frame_start=%zu interrupt=%zu frame_tail_padding=%zu mm=%zu pointers=%zu\n",
      sizeof(FEXCore::Core::CPUState),sizeof(FEXCore::Core::CpuStateFrame),sizeof(FEXCore::Core::InternalThreadState),
      offsetof(FEXCore::Core::InternalThreadState,BaseFrameState),offsetof(FEXCore::Core::InternalThreadState,InterruptFaultPage),
      offsetof(FEXCore::Core::InternalThreadState,InterruptFaultPage)-offsetof(FEXCore::Core::InternalThreadState,BaseFrameState)-sizeof(FEXCore::Core::CpuStateFrame),
      offsetof(FEXCore::Core::CPUState,mm),offsetof(FEXCore::Core::CpuStateFrame,Pointers));
  return Failures?1:0;
}
