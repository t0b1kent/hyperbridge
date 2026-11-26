// SPDX-License-Identifier: MIT
#pragma once
#include "Interface/Core/HBX87Coverage.h"
#include "Interface/IR/IREmitter.h"
#include <FEXCore/Utils/LogManager.h>

namespace FEXCore::HBX87::Coverage {
// Emit AFTER the x87 instruction's effects: a faulting guest memory access
// cannot inflate the completed-instruction denominator on a retry. CW was
// loaded before dispatch, so control-word-changing instructions classify
// against their actual incoming state.
template<class Builder>
void Emit(Builder& B, unsigned opcode, FEXCore::IR::Ref cw, bool pc24) {
 if (!Enabled()) return;
 LOGMAN_THROW_A_FMT(Shared != nullptr, "HB x87 coverage storage unavailable");
 using namespace FEXCore::IR;
 auto C = [&](uint64_t n) { return B._Constant(static_cast<int64_t>(n)); };
 auto pc = B._And(OpSize::i64Bit, cw, C(0x300));
 auto select = [&](Ref value, uint64_t equal, unsigned yes, Ref no) {
  return B._Select(OpSize::i64Bit, OpSize::i64Bit, CondClass::EQ, value, C(equal), C(yes), no);
 };
 auto cls = select(pc, 0, pc24 ? PC24 : DisabledPC24, C(PC53));
 cls = select(pc, 0x100, ReservedPC, cls);
 auto masked = B._And(OpSize::i64Bit, cw, C(0x3f));
 cls = B._Select(OpSize::i64Bit, OpSize::i64Bit, CondClass::NEQ, masked, C(0x3f), C(Unmasked), cls);
 auto rc = B._And(OpSize::i64Bit, cw, C(0xc00));
 cls = B._Select(OpSize::i64Bit, OpSize::i64Bit, CondClass::NEQ, rc, C(0), C(RC), cls);
 cls = select(pc, 0x300, PC64, cls);
 auto offset = B._Lshl(OpSize::i64Bit, cls, C(3));
 auto base = C(reinterpret_cast<uintptr_t>(&Shared->instructions[opcode][0]));
 B._AtomicFetchAdd(OpSize::i64Bit, C(1), B._Add(OpSize::i64Bit, base, offset));
}
}
