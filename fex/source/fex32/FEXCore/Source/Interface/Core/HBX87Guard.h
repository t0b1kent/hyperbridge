// SPDX-License-Identifier: MIT
// Modifications (c) 2026 MacRunner contributors, MIT
#pragma once
#include <cstdint>
namespace FEXCore::HBX87 {
enum Kind : uint8_t { Add, Sub, Mul, Div, Sqrt };
// E exposes only integer operations, no flags and no speculative floating-point.
// All values are uint64 quantities or i64 FEX SSA references. Result bits:
// 0..1 = 0 reject, 1 binary64, 2 binary32; bit 2 = exact zero is possible.
template<class E, class V>
V Guard(E& b, V cw, V as, V ae, V ds, V de, Kind op, bool pc24) {
  auto c=[&](uint64_t x){return b.C(x);};
  auto eq0=[&](V x){return b.Shr(b.Clz(x),c(6));};
  auto eq=[&](V x,V y){return eq0(b.Xor(x,y));};
  auto nz=[&](V x){return b.Xor(eq0(x),c(1));};
  ae=b.And(ae,c(0xffff)); de=b.And(de,c(0xffff));
  V ax=b.And(ae,c(0x7fff)), dx=b.And(de,c(0x7fff));
  V az=eq0(b.Or(as,ax)), dz=eq0(b.Or(ds,dx));
  auto operand=[&](V sig,V exp,V zero,unsigned p,int lo,int hi) {
    V lower=b.Xor(b.Shr(b.Sub(exp,c(16383+lo)),c(63)),c(1));
    V upper=b.Xor(b.Shr(b.Sub(c(16383+hi),exp),c(63)),c(1));
    V exact=eq0(b.And(sig,c((UINT64_C(1)<<(64-p))-1)));
    V normal=b.And(b.Shr(sig,c(63)),b.And(exact,b.And(lower,upper)));
    return b.Or(zero,normal);
  };
  V env=b.And(cw,c(0x0f3f)); // PC, RC, six exception masks. IC ignored.
  V a53=operand(as,ax,az,53,-1022,1023);
  V d53=op==Sqrt ? c(1):operand(ds,dx,dz,53,-1022,1023);
  V ok53=b.And(eq(env,c(0x023f)),b.And(a53,d53));
  V ok24=c(0);
  if(pc24) {
    V a24=operand(as,ax,az,24,-126,127);
    V d24=op==Sqrt?c(1):operand(ds,dx,dz,24,-126,127);
    ok24=b.And(eq(env,c(0x003f)),b.And(a24,d24));
  }
  V domain=c(1), zero=c(0);
  switch(op) {
  case Add: case Sub: {
    V same=b.And(eq(as,ds),eq(ax,dx));
    V signs=b.Shr(b.Xor(ae,de),c(15));
    V cancel=b.And(same,op==Add?signs:b.Xor(signs,c(1)));
    zero=b.Or(b.And(az,dz),cancel); break;
  }
  case Mul: zero=b.Or(az,dz); break;
  case Div: domain=b.Xor(dz,c(1)); zero=az; break;
  case Sqrt:
    domain=b.Xor(b.And(b.Shr(ae,c(15)),nz(b.Or(as,ax))),c(1));
    zero=az; break;
  }
  V cls=b.And(b.Or(ok53,b.Shl(ok24,c(1))),b.Sub(c(0),domain));
  return b.Or(cls,b.Shl(b.And(zero,nz(cls)),c(2)));
}
struct Numeric {
  using V=uint64_t;
  V C(V x){return x;} V And(V a,V b){return a&b;} V Or(V a,V b){return a|b;}
  V Xor(V a,V b){return a^b;} V Sub(V a,V b){return a-b;}
  V Shl(V a,V n){return a<<(n&63);} V Shr(V a,V n){return a>>(n&63);}
  V Clz(V a){return a?__builtin_clzll(a):64;}
};
struct F80 { uint64_t sig=0; uint16_t se=0; uint16_t pad[3]={}; };
static_assert(sizeof(F80)==16);
inline uint64_t Pack(const F80& x,unsigned p) {
  const unsigned f=p-1, bias=p==53?1023:127;
  const uint64_t sign=uint64_t(x.se>>15)<<(p==53?63:31);
  if(!(x.se&0x7fff)) return sign; // only called after canonical input guard
  return sign | (uint64_t((x.se&0x7fff)-16383+bias)<<f)
       | ((x.sig>>(64-p))&((UINT64_C(1)<<f)-1));
}
inline F80 Unpack(uint64_t bits,unsigned p) {
  const unsigned f=p-1, bias=p==53?1023:127, eb=p==53?11:8;
  const uint64_t frac=bits&((UINT64_C(1)<<f)-1);
  const unsigned ex=(bits>>f)&((1u<<eb)-1);
  F80 r; r.se=uint16_t(((bits>>(p==53?63:31))&1)<<15);
  if(ex) { r.se|=ex+16383-bias; r.sig=(UINT64_C(1)<<63)|(frac<<(64-p)); }
  return r;
}
inline bool ResultOK(uint64_t bits,unsigned p,bool exact_zero) {
  const unsigned f=p-1,eb=p==53?11:8;
  const uint64_t abs=bits&((UINT64_C(1)<<(p==53?63:31))-1);
  const unsigned ex=(abs>>f)&((1u<<eb)-1);
  return (exact_zero && !abs) || (ex>=2 && ex<((1u<<eb)-2));
}
inline bool FPCR_OK(uint64_t fpcr) { return !(fpcr&UINT64_C(0x00c09f03)); }
}
