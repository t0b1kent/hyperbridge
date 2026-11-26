// SPDX-License-Identifier: MIT
// Native validation of the production guard against FEX's explicit-state SoftFloat.
// This is arithmetic coverage, not a substitute for executing emitted guest code.
#include "Interface/Core/HBX87Guard.h"
extern "C" {
#include "SoftFloat-3e/platform.h"
#include "SoftFloat-3e/softfloat.h"
}
#include <bit>
#include <cmath>
#include <cstdio>
#include <cinttypes>
#include <cstdlib>
#include <initializer_list>
using namespace FEXCore::HBX87;
static uint64_t seed=0x87305320260930ULL;
static uint64_t random64() { seed^=seed<<13; seed^=seed>>7; seed^=seed<<17; return seed; }
static uint64_t fpsr() { uint64_t v; asm volatile("mrs %0, fpsr":"=r"(v)); return v; }
static void fpsr(uint64_t v) { asm volatile("msr fpsr, %0"::"r"(v):"memory"); }
static F80 reference(F80 a,F80 b,unsigned op,unsigned cw,unsigned& flags) {
  softfloat_state st{};
  st.roundingPrecision=((cw>>8)&3)==0?32:((cw>>8)&3)==2?64:80;
  static const unsigned modes[]={softfloat_round_near_even,softfloat_round_min,
                                 softfloat_round_max,softfloat_round_minMag};
  st.roundingMode=modes[(cw>>10)&3]; st.detectTininess=softfloat_tininess_afterRounding;
  extFloat80_t x{},y{},z{}; x.signif=a.sig;x.signExp=a.se;y.signif=b.sig;y.signExp=b.se;
  switch(op) {
    case Add:z=extF80_add(&st,x,y);break;case Sub:z=extF80_sub(&st,x,y);break;
    case Mul:z=extF80_mul(&st,x,y);break;case Div:z=extF80_div(&st,x,y);break;
    default:z=extF80_sqrt(&st,x);break;
  }
  flags=st.exceptionFlags; F80 r{};r.sig=z.signif;r.se=z.signExp;return r;
}
// Volatile operands prevent folding, contraction, or speculative arithmetic before guards.
template<class T> static T operation(T a,T b,unsigned op) {
  volatile T x=a,y=b; switch(op) {
    case Add:return x+y;case Sub:return x-y;case Mul:return x*y;
    case Div:return x/y;default:return std::sqrt(T(x));
  }
}
static uint64_t accepted[2][5]{},input_reject[5]{},range_reject[5]{},bad=0,flags_bad=0;
// Rejected control modes must actually reject: comparing only accepted arithmetic
// would miss an accidental admission of directed rounding or unmasked exceptions.
static uint64_t control_contract() {
  uint64_t failures=0;
  const F80 one{UINT64_C(1)<<63,0x3fff};
  for(unsigned cw=0;cw<65536;++cw) for(unsigned op=0;op<5;++op)
    for(bool pc24: {false,true}) {
      Numeric n;
      uint64_t cls=Guard(n,uint64_t(cw),one.sig,uint64_t(one.se),
                        one.sig,uint64_t(one.se),Kind(op),pc24);
      unsigned env=cw&0x0f3f;
      unsigned expected=env==0x023f?1:pc24&&env==0x003f?2:0;
      if((cls&3)!=expected) {
        if(failures<8) std::printf("CONTROL_FAIL cw=%04x op=%u pc24=%u cls=%" PRIu64 " expected=%u\n",
                                  cw,op,unsigned(pc24),cls,expected);
        ++failures;
      }
    }
  return failures;
}
static void check(F80 a,F80 b,unsigned op,unsigned cw,bool pc24) {
  Numeric n;uint64_t cls=Guard(n,uint64_t(cw),a.sig,uint64_t(a.se),b.sig,uint64_t(b.se),Kind(op),pc24);
  if(!(cls&3)) {++input_reject[op];return;}
  unsigned p=(cls&3)==1?53:24; uint64_t old=fpsr();fpsr(0);
  uint64_t bits=p==53 ? std::bit_cast<uint64_t>(operation(std::bit_cast<double>(Pack(a,53)),std::bit_cast<double>(Pack(b,53)),op))
                     : std::bit_cast<uint32_t>(operation(std::bit_cast<float>(uint32_t(Pack(a,24))),std::bit_cast<float>(uint32_t(Pack(b,24))),op));
  uint64_t raised=fpsr();fpsr(old);
  if(!ResultOK(bits,p,cls&4)){++range_reject[op];return;}
  ++accepted[p==53?0:1][op];unsigned flags=0;F80 expected=reference(a,b,op,cw,flags),got=Unpack(bits,p);
  bool mismatch=expected.sig!=got.sig || expected.se!=got.se;
  // All accepted operations exclude invalid/divzero/overflow/underflow. Inexact remains.
  unsigned host_flags=(raised&16)?softfloat_flag_inexact:0;
  bool fm=flags!=host_flags || (raised&~uint64_t(16))!=0;
  if(mismatch || fm) {
    if(bad+flags_bad<16) std::printf("FAIL cw=%04x op=%u a=%04x:%016" PRIx64 " b=%04x:%016" PRIx64
      " got=%04x:%016" PRIx64 " expected=%04x:%016" PRIx64 " soft_flags=%x fpsr=%" PRIx64 "\n",
      cw,op,a.se,a.sig,b.se,b.sig,got.se,got.sig,expected.se,expected.sig,flags,raised);
    bad+=mismatch;flags_bad+=fm;
  }
}
int main(int argc,char**argv) {
  uint64_t fpcr;asm volatile("mrs %0, fpcr":"=r"(fpcr));
  if(!FPCR_OK(fpcr)){std::printf("FPCR_REJECT=%" PRIx64 "\n",fpcr);return 2;}
  uint64_t control_bad=control_contract();
  unsigned count=argc>1?std::strtoul(argv[1],nullptr,10):2000000;
  // Boundaries, zeros, NaN, unsupported encodings, denormals and extra precision bits.
  F80 edges[]={{0,0},{0,0x8000},{1,0},{UINT64_C(1)<<63,0},
    {UINT64_C(1)<<63,0x3fff},{UINT64_C(1)<<63,0xbfff},
    {UINT64_C(1)<<63,0x7fff},{0xc000000000000001ULL,0x7fff},
    {0x8000000000000001ULL,0x3fff},{0xffffffffffffffffULL,0x3fff},
    {UINT64_C(1)<<63,15361},{UINT64_C(1)<<63,17406},
    {UINT64_C(1)<<63,16257},{UINT64_C(1)<<63,16510}};
  uint64_t matrix=0;
  for(unsigned pc: {0u,2u,3u}) for(unsigned rc=0;rc<4;++rc) for(unsigned masks: {0u,1u,31u,62u,63u})
    for(unsigned op=0;op<5;++op) for(auto a:edges) for(auto b:edges) {
      check(a,b,op,0x40|(pc<<8)|(rc<<10)|masks,true);++matrix;
    }
  for(unsigned i=0;i<count;++i) {
    unsigned pc=i&1,p=pc?24:53;int emin=pc?-126:-1022,emax=pc?127:1023;
    auto value=[&](){F80 v{};v.sig=((random64()>>(64-p))<<(64-p))|(UINT64_C(1)<<63);
      v.se=uint16_t(16383+emin+random64()%unsigned(emax-emin+1))|uint16_t((random64()&1)<<15);return v;};
    F80 a=value(),b=value();unsigned op=i%5;
    if(i%7==0)b=a;if(i%11==0)b.se^=0x8000;if(i%13==0)a={};if(i%17==0)b={};
    check(a,b,op,pc?0x007f:0x027f,true);
  }
  std::printf("seed=87305320260930 random_cases=%u matrix_cases=%" PRIu64 " fpcr=%" PRIx64 "\n",count,matrix,fpcr);
  for(unsigned op=0;op<5;++op)std::printf("op=%u pc53=%" PRIu64 " pc24=%" PRIu64 " input_reject=%" PRIu64 " range_reject=%" PRIu64 "\n",
    op,accepted[0][op],accepted[1][op],input_reject[op],range_reject[op]);
  std::printf("value_mismatches=%" PRIu64 " softfloat_flag_mismatches=%" PRIu64 "\n",bad,flags_bad);
  std::printf("control_cases=655360 control_mismatches=%" PRIu64 "\n",control_bad);
  return bad||flags_bad||control_bad?1:0;
}
