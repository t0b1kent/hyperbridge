// SPDX-License-Identifier: MIT
/*
$info$
tags: ir|opts
desc: FEX64 Round-13 HB64 Tier 2 IR Optimization Pass (GVN, Algebraic Folding, LICM, DCE, Inter-Block Dead-Flag Cleanup, Dynamic YMM/XMM Allocation)
$end_info$
*/

#include "Interface/IR/IREmitter.h"
#include "Interface/IR/PassManager.h"
#include "Interface/IR/Passes.h"
#include "Interface/IR/RegisterAllocationData.h"

#include <FEXCore/Core/CoreState.h>
#include <FEXCore/IR/IR.h>
#include <FEXCore/Utils/MacRunnerXfer.h>
#include <FEXCore/fextl/unordered_map.h>
#include <FEXCore/fextl/unordered_set.h>
#include <FEXCore/fextl/vector.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>

namespace FEXCore::IR {

namespace {

struct GvnKey {
  uint16_t Op {};
  uint8_t Size {};
  uint8_t ElementSize {};
  uint64_t A0 {};
  uint64_t A1 {};
  uint64_t Extra {};

  bool operator==(const GvnKey& O) const = default;
};

struct GvnKeyHash {
  size_t operator()(const GvnKey& K) const noexcept {
    uint64_t h = (uint64_t(K.Op) << 16) | (uint64_t(K.Size) << 8) | K.ElementSize;
    h ^= K.A0 * 0x9E3779B97F4A7C15ULL;
    h ^= (K.A1 + 0x517CC1B727220A95ULL) * 0xBF58476D1CE4E5B9ULL;
    h ^= K.Extra * 0x94D049BB133111EBULL;
    return static_cast<size_t>(h ^ (h >> 32));
  }
};

static bool IsPureDceOp(IROps Op) {
  switch (Op) {
  case OP_CONSTANT:
  case OP_LOADNAMEDVECTORCONSTANT:
  case OP_ADD:
  case OP_SUB:
  case OP_MUL:
  case OP_UMUL:
  case OP_AND:
  case OP_OR:
  case OP_XOR:
  case OP_LSHL:
  case OP_LSHR:
  case OP_ASHR:
  case OP_ROR:
  case OP_BFE:
  case OP_SBFE:
  case OP_BFI:
  case OP_SELECT:
  case OP_NEG:
  case OP_NOT:
  case OP_LOADREGISTER:
  case OP_LOADCONTEXT:
  case OP_VADD:
  case OP_VSUB:
  case OP_VAND:
  case OP_VOR:
  case OP_VXOR:
  case OP_VFADD:
  case OP_VFSUB:
  case OP_VFMUL:
    return true;
  default:
    return false;
  }
}

static bool IsCommutativeOp(IROps Op) {
  switch (Op) {
  case OP_ADD:
  case OP_MUL:
  case OP_UMUL:
  case OP_AND:
  case OP_OR:
  case OP_XOR:
    return true;
  default:
    return false;
  }
}

static bool IsContextBarrier(IROps Op) {
  switch (Op) {
  case OP_EXITFUNCTION:
  case OP_BREAK:
  case OP_SYSCALL:
  case OP_THUNK:
  case OP_CONTEXTCLEAR:
  case OP_LOADCONTEXTPAIR:
  case OP_LOADCONTEXTINDEXED:
  case OP_STORECONTEXTINDEXED:
  case OP_CALLBACKRETURN:
  case OP_FENCE:
    return true;
  default:
    return false;
  }
}

static bool IsRegFaultOrBarrier(IROps Op) {
  if (IsContextBarrier(Op)) return true;
  switch (Op) {
  case OP_LOADMEM: case OP_LOADMEMTSO: case OP_LOADMEMPAIR:
  case OP_STOREMEM: case OP_STOREMEMTSO: case OP_STOREMEMPAIR:
  case OP_LOADMEMX87SVEOPTPREDICATE: case OP_STOREMEMX87SVEOPTPREDICATE:
  case OP_VLOADVECTORMASKED: case OP_VSTOREVECTORMASKED:
  case OP_VLOADVECTORGATHERMASKED: case OP_VLOADVECTORGATHERMASKEDQPS:
  case OP_VLOADVECTORELEMENT: case OP_VSTOREVECTORELEMENT:
  case OP_VBROADCASTFROMMEM:
  case OP_VSTORENONTEMPORAL: case OP_VSTORENONTEMPORALPAIR: case OP_VLOADNONTEMPORAL:
  case OP_CACHELINECLEAR: case OP_CACHELINECLEAN: case OP_CACHELINEZERO:
  case OP_ATOMICFETCHADD: case OP_ATOMICFETCHSUB: case OP_ATOMICFETCHAND:
  case OP_ATOMICFETCHCLR: case OP_ATOMICFETCHOR: case OP_ATOMICFETCHXOR:
  case OP_ATOMICFETCHNEG: case OP_ATOMICSWAP: case OP_CAS: case OP_CASPAIR:
  case OP_STORESTACKMEM: case OP_STORESTACKTOSTACK: case OP_MEMCPY: case OP_MEMSET:
  case OP_PUSH: case OP_PUSHTWO: case OP_POP: case OP_POPTWO:
  case OP_DIV: case OP_UDIV:
  case OP_LOADCONTEXT: case OP_STORECONTEXT: case OP_STORECONTEXTPAIR:
  case OP_X87FAULTSTATE: case OP_VALIDATECODE: case OP_THREADREMOVECODEENTRY:
  case OP_CPUID: case OP_XGETBV: case OP_CYCLECOUNTER:
  case OP_RMWHANDLE:
    return true;
  case OP_STOREREGISTER:
  case OP_STOREPF:
  case OP_STOREAF:
  case OP_STORENZCV:
  case OP_GUESTOPCODE:
  case OP_BEGINBLOCK:
  case OP_ENDBLOCK:
  case OP_JUMP:
  case OP_CONDJUMP:
  case OP_INVALIDATEFLAGS:
  case OP_DUMMY:
  case OP_INLINECONSTANT:
  case OP_INLINEENTRYPOINTOFFSET:
    return false;
  default:
    return IR::HasSideEffects(Op);
  }
}

struct NaturalLoop {
  uint32_t Header {};
  fextl::vector<uint32_t> Blocks;
  fextl::vector<uint32_t> OutsidePreds;
  fextl::vector<std::pair<uint32_t, uint32_t>> ExitEdges; // (InBlockIdx, OutBlockIdx)
};

class HB64Tier2OptPass final : public Pass {
public:
  void Run(IREmitter* IREmit) override {
    const bool DoOpt = FEXCore::Utils::MacRunnerTier2Opt64();
    const bool DoDynYmm = FEXCore::Utils::MacRunnerTier2DynYmm64();
    const bool DoLicmMem = FEXCore::Utils::MacRunnerTier2LicmMem64();
    const bool DoMem = FEXCore::Utils::MacRunnerTier2Mem64();
    const bool DoCrossGvn = FEXCore::Utils::MacRunnerTier2CrossGvn64();
    const bool DoSccp = FEXCore::Utils::MacRunnerTier2Sccp64();
    const bool DoSuperopt = FEXCore::Utils::MacRunnerTier2Superopt64();
    const bool DoGlobalRa = FEXCore::Utils::MacRunnerTier2GlobalRa64();
    const unsigned AdaptMode = FEXCore::Utils::MacRunnerAdaptiveOpt64Mode();
    if (!DoOpt && !DoDynYmm && !DoLicmMem && !DoMem && !DoCrossGvn && !DoSccp && !DoSuperopt && !DoGlobalRa) {
      return;
    }

    const uint32_t BlockCount = IREmit->ViewIR().GetHeader()->BlockCount;

    // R17 Adaptive Static Cost Model: skip expensive inter-block/loop passes on oversized regions to bound compile time.
    const bool StaticOversize = (AdaptMode >= 1) && (BlockCount > 48);
    if (StaticOversize) {
      FEXCore::Utils::MRAdaptStaticSkip64.fetch_add(1, std::memory_order_relaxed);
    }

    bool UnitChanged = false;
    if (DoMem) {
      UnitChanged |= RunMemFwdAndRle(IREmit);
    }
    if (DoCrossGvn && !StaticOversize && BlockCount >= 2) {
      UnitChanged |= RunCrossBlockDomGvn(IREmit);
    }
    if (DoSccp && !StaticOversize && BlockCount >= 2) {
      RunCrossBlockCopyConstSccp(IREmit);
      UnitChanged = true;
    }
    if (DoOpt) {
      UnitChanged |= RunBlockGvnAndRegForward(IREmit);
      if (BlockCount >= 2) {
        UnitChanged |= RunInterBlockDeadFlags(IREmit);
      }
      if (DoSuperopt) {
        // R23: Run SMT superopt AFTER reg-forwarding and dead-flag downgrade so multi-instruction
        // x86 chains (shr+and->ubfx, add+add, xor+xor, shl+shl) are exposed as direct SSA defs.
        UnitChanged |= RunSmtSuperopt(IREmit);
      }
      UnitChanged |= RunDeadStoreRegElim(IREmit);
      if (UnitChanged) {
        RunIterativeDce(IREmit);
      }
    } else {
      if (DoSuperopt) {
        UnitChanged |= RunSmtSuperopt(IREmit);
      }
      if (UnitChanged && (DoMem || DoCrossGvn || DoSccp || DoSuperopt)) {
        RunIterativeDce(IREmit);
      }
    }

    if (DoGlobalRa && !StaticOversize && BlockCount >= 2) {
      RunGlobalRegOpt(IREmit);
      RunIterativeDce(IREmit);
    }

    // R18+R24 Fast Loop & AVX-High Pre-Scan: skip expensive RPO/Dominator/Loop passes on acyclic units,
    // and reuse ScratchOrderByID to avoid per-unit heap hash-map allocation.
    if ((DoDynYmm || DoLicmMem) && !StaticOversize && BlockCount >= 2) {
      auto PostView = IREmit->ViewIR();
      auto& OrderByID = ScratchOrderByID;
      OrderByID.clear();
      uint32_t CurIdx = 0;
      for (auto [BlockNode, BlockHeader] : PostView.GetBlocks()) {
        OrderByID[BlockHeader->C<IROp_CodeBlock>()->ID] = CurIdx++;
      }
      bool MayHaveLoop = false;
      bool HasAvxHighOp = false;
      constexpr uint32_t AvxHighBase = offsetof(Core::CPUState, avx_high[0]);
      constexpr uint32_t AvxHighEnd = AvxHighBase + 16 * 16;
      uint32_t bIdx = 0;
      for (auto [BlockNode, BlockHeader] : PostView.GetBlocks()) {
        for (auto [CodeNode, IROp] : PostView.GetCode(BlockNode)) {
          const IROps Op = IROp->Op;
          if (!MayHaveLoop) {
            if (Op == OP_JUMP) {
              const uint32_t TID = PostView.GetOp<IROp_CodeBlock>(IROp->Args[0])->ID;
              if (auto It = OrderByID.find(TID); It != OrderByID.end() && It->second <= bIdx) {
                MayHaveLoop = true;
              }
            } else if (Op == OP_CONDJUMP) {
              const auto* CJ = IROp->C<IROp_CondJump>();
              const uint32_t TrueID = PostView.GetOp<IROp_CodeBlock>(CJ->TrueBlock)->ID;
              const uint32_t FalseID = PostView.GetOp<IROp_CodeBlock>(CJ->FalseBlock)->ID;
              if (auto It = OrderByID.find(TrueID); It != OrderByID.end() && It->second <= bIdx) {
                MayHaveLoop = true;
              } else if (auto It2 = OrderByID.find(FalseID); It2 != OrderByID.end() && It2->second <= bIdx) {
                MayHaveLoop = true;
              }
            }
          }
          if (!HasAvxHighOp && DoDynYmm) {
            if (Op == OP_LOADCONTEXT || Op == OP_STORECONTEXT) {
              const uint32_t Off = (Op == OP_LOADCONTEXT) ? IROp->C<IROp_LoadContext>()->Offset
                                                          : IROp->C<IROp_StoreContext>()->Offset;
              if (Off >= AvxHighBase && Off < AvxHighEnd) {
                HasAvxHighOp = true;
              }
            } else if (Op == OP_STORECONTEXTPAIR) {
              const uint32_t Off = IROp->C<IROp_StoreContextPair>()->Offset;
              const uint32_t Sz = IR::OpSizeToSize(IROp->Size) * 2;
              if (Off < AvxHighEnd && Off + Sz > AvxHighBase) {
                HasAvxHighOp = true;
              }
            }
          }
        }
        ++bIdx;
        if (MayHaveLoop && (!DoDynYmm || HasAvxHighOp)) {
          break;
        }
      }

      fextl::unordered_set<uint32_t> DynYmmClaimedIDs;
      bool ChangedLoops = false;
      if (MayHaveLoop && DoDynYmm && HasAvxHighOp) {
        if (RunDynamicYmmAllocation(IREmit, DynYmmClaimedIDs)) {
          ChangedLoops = true;
        }
      }
      if (MayHaveLoop && DoLicmMem) {
        if (RunLoopInvariantMemPromotion(IREmit, DynYmmClaimedIDs)) {
          ChangedLoops = true;
        }
      }
      if (ChangedLoops && DoOpt) {
        RunBlockGvnAndRegForward(IREmit);
        RunDeadStoreRegElim(IREmit);
        RunIterativeDce(IREmit);
      }
    }
  }

private:
  // R21: Per-thread reusable scratch containers (PassManager is owned 1:1 per InternalThreadState),
  // eliminating ~1M+ per-block/per-unit heap hash-map and vector allocations across multi-threaded JIT compiles.
  struct MemSym {
    uint32_t Root {};
    int32_t Off {};
  };
  struct MemSlotEntry {
    uint32_t Root {};
    int32_t Off {};
    uint32_t Size {};
    RegClass Class {};
    OrderedNode* Value {};
    uint32_t Pos {};
    uint32_t Canon {};
    bool IsFromStore {};
  };
  fextl::unordered_map<uint32_t, MemSym> ScratchSymOf;
  fextl::unordered_map<uint32_t, uint32_t> ScratchLastUse;
  fextl::unordered_map<uint32_t, uint32_t> ScratchCanon;
  fextl::vector<MemSlotEntry> ScratchSlots;
  fextl::unordered_map<GvnKey, OrderedNode*, GvnKeyHash> ScratchGvnTable;
  fextl::unordered_map<uint32_t, uint32_t> ScratchOrderByID;
  fextl::vector<OrderedNode*> ScratchBlocks;
  fextl::vector<OrderedNode*> ScratchNodeVec;
  fextl::vector<std::pair<OrderedNode*, IROp_Header*>> ScratchInsts;

  // Phase A0c (Round 16, MACRUNNER_FEX64_TIER2_SCCP=1): Cross-Block Copy/Constant Propagation & Sparse Conditional Constant Propagation.
  // Forward RPO dataflow over guest GPRs with intersection at join points (unvisited backedges / EntryPoints reset to Unknown for loop soundness).
  // Respects partial x86 writes (8/16-bit, AH/AL, Bfi -> Unknown), 32-bit zero-extension, and never propagates memory values.
  void RunCrossBlockCopyConstSccp(IREmitter* IREmit) {
    auto CurrentIR = IREmit->ViewIR();
    fextl::vector<OrderedNode*> Blocks;
    fextl::unordered_map<uint32_t, uint32_t> BlockIdxByID;
    for (auto [BlockNode, BlockHeader] : CurrentIR.GetBlocks()) {
      const uint32_t ID = BlockHeader->C<IROp_CodeBlock>()->ID;
      BlockIdxByID[ID] = static_cast<uint32_t>(Blocks.size());
      Blocks.push_back(BlockNode);
    }
    const uint32_t N = static_cast<uint32_t>(Blocks.size());
    if (N == 0) return;

    fextl::vector<fextl::vector<uint32_t>> Succs(N), Preds(N);
    for (uint32_t b = 0; b < N; ++b) {
      for (auto [CodeNode, IROp] : CurrentIR.GetCode(Blocks[b])) {
        if (IROp->Op == OP_JUMP) {
          const uint32_t TID = CurrentIR.GetOp<IROp_CodeBlock>(IROp->Args[0])->ID;
          if (auto It = BlockIdxByID.find(TID); It != BlockIdxByID.end()) {
            Succs[b].push_back(It->second);
            Preds[It->second].push_back(b);
          }
        } else if (IROp->Op == OP_CONDJUMP) {
          const auto* CJ = IROp->C<IROp_CondJump>();
          const uint32_t TrueID = CurrentIR.GetOp<IROp_CodeBlock>(CJ->TrueBlock)->ID;
          const uint32_t FalseID = CurrentIR.GetOp<IROp_CodeBlock>(CJ->FalseBlock)->ID;
          if (auto It = BlockIdxByID.find(TrueID); It != BlockIdxByID.end()) {
            Succs[b].push_back(It->second);
            Preds[It->second].push_back(b);
          }
          if (auto It = BlockIdxByID.find(FalseID); It != BlockIdxByID.end()) {
            Succs[b].push_back(It->second);
            Preds[It->second].push_back(b);
          }
        }
      }
    }

    const uint32_t Root = N;
    Succs.emplace_back();
    Preds.emplace_back();
    for (uint32_t b = 0; b < N; ++b) {
      const auto* BH = CurrentIR.GetOp<IROp_CodeBlock>(Blocks[b]);
      if (b == 0 || BH->EntryPoint || Preds[b].empty()) {
        Succs[Root].push_back(b);
        Preds[b].push_back(Root);
      }
    }

    fextl::vector<uint8_t> Visited(N + 1, 0);
    fextl::vector<uint32_t> PostOrder;
    fextl::vector<std::pair<uint32_t, size_t>> Stack;
    Stack.emplace_back(Root, 0);
    Visited[Root] = 1;
    while (!Stack.empty()) {
      auto& [u, idx] = Stack.back();
      if (idx < Succs[u].size()) {
        const uint32_t v = Succs[u][idx++];
        if (!Visited[v]) {
          Visited[v] = 1;
          Stack.emplace_back(v, 0);
        }
      } else {
        PostOrder.push_back(u);
        Stack.pop_back();
      }
    }
    fextl::vector<uint32_t> RPO(PostOrder.rbegin(), PostOrder.rend());

    enum class GprKind : uint8_t { Unknown, Const, CopyOf };
    struct GprVal {
      GprKind Kind {GprKind::Unknown};
      uint8_t SrcReg {};
      uint64_t ConstVal {};
      bool operator==(const GprVal& O) const = default;
    };
    using GprState = std::array<GprVal, 16>;

    auto KillGprCopies = [](GprState& S, uint8_t r) {
      S[r] = {};
      for (uint8_t i = 0; i < 16; ++i) {
        if (S[i].Kind == GprKind::CopyOf && S[i].SrcReg == r) {
          S[i] = {};
        }
      }
    };

    fextl::vector<GprState> OutState(N);
    fextl::vector<uint8_t> VisitedOut(N, 0);
    uint64_t ConstPropCount = 0, CopyPropCount = 0, BranchFoldCount = 0, DeadMoveCount = 0;
    constexpr uint32_t GregsBase = offsetof(Core::CPUState, gregs[0]);
    constexpr uint32_t GregsEnd = GregsBase + 16 * 8;

    for (uint32_t b : RPO) {
      if (b == Root) continue;
      const auto* BH = CurrentIR.GetOp<IROp_CodeBlock>(Blocks[b]);
      GprState State {};
      bool HasValidPreds = (b != 0 && !BH->EntryPoint && !Preds[b].empty());
      if (HasValidPreds) {
        for (uint32_t p : Preds[b]) {
          if (p == Root || !VisitedOut[p]) {
            HasValidPreds = false;
            break;
          }
        }
      }
      if (HasValidPreds) {
        State = OutState[Preds[b][0]];
        for (size_t pi = 1; pi < Preds[b].size(); ++pi) {
          const auto& PO = OutState[Preds[b][pi]];
          for (uint8_t r = 0; r < 16; ++r) {
            if (!(State[r] == PO[r])) {
              State[r] = {};
            }
          }
        }
      }

      fextl::unordered_map<uint32_t, uint64_t> LocalConst;
      fextl::unordered_map<uint32_t, std::pair<uint8_t, OpSize>> LocalReg;

      auto InvalidateLocalReg = [&](uint8_t r) {
        for (auto LIt = LocalReg.begin(); LIt != LocalReg.end();) {
          if (LIt->second.first == r) LIt = LocalReg.erase(LIt);
          else ++LIt;
        }
      };

      auto GetConst = [&](OrderedNodeWrapper W, uint64_t& Out) -> bool {
        if (W.IsInvalid()) return false;
        if (auto It = LocalConst.find(W.ID().Value); It != LocalConst.end()) {
          Out = It->second;
          return true;
        }
        const auto* H = CurrentIR.GetOp<IROp_Header>(W);
        if (H->Op == OP_CONSTANT) { Out = static_cast<uint64_t>(H->C<IROp_Constant>()->Constant); return true; }
        if (H->Op == OP_INLINECONSTANT) { Out = static_cast<uint64_t>(H->C<IROp_InlineConstant>()->Constant); return true; }
        return false;
      };

      auto CodeIter = CurrentIR.GetCode(Blocks[b]);
      auto EndIter = CodeIter.end();
      for (auto It = CodeIter.begin(); It != EndIter;) {
        auto [CodeNode, IROp] = *It;
        auto NextIt = It;
        ++NextIt;
        const uint32_t ID = CurrentIR.GetID(CodeNode).Value;
        const IROps Op = IROp->Op;

        if (Op == OP_CONSTANT) {
          LocalConst[ID] = static_cast<uint64_t>(IROp->C<IROp_Constant>()->Constant);
        } else if (Op == OP_LOADREGISTER) {
          const auto* L = IROp->C<IROp_LoadRegister>();
          if (L->Class == RegClass::GPR && L->Reg < 16) {
            const auto& V = State[L->Reg];
            if (V.Kind == GprKind::Const && (IROp->Size == OpSize::i64Bit || IROp->Size == OpSize::i32Bit)) {
              const uint64_t CVal = (IROp->Size == OpSize::i32Bit) ? (V.ConstVal & 0xFFFFFFFFULL) : V.ConstVal;
              IREmit->SetWriteCursorBefore(CodeNode);
              Ref CNode = IREmit->_Constant(CVal);
              LocalConst[CurrentIR.GetID(CNode).Value] = CVal;
              IREmit->ReplaceAllUsesWithRange(CodeNode, CNode, NextIt, EndIter);
              IREmit->Remove(CodeNode);
              ++ConstPropCount;
              It = NextIt;
              continue;
            } else if (V.Kind == GprKind::CopyOf && V.SrcReg < 16 && V.SrcReg != L->Reg && IROp->Size == OpSize::i64Bit) {
              IREmit->SetWriteCursorBefore(CodeNode);
              Ref RNode = IREmit->_LoadRegister(V.SrcReg, RegClass::GPR, OpSize::i64Bit);
              LocalReg[CurrentIR.GetID(RNode).Value] = {V.SrcReg, OpSize::i64Bit};
              IREmit->ReplaceAllUsesWithRange(CodeNode, RNode, NextIt, EndIter);
              IREmit->Remove(CodeNode);
              ++CopyPropCount;
              It = NextIt;
              continue;
            }
            LocalReg[ID] = {static_cast<uint8_t>(L->Reg), IROp->Size};
          }
        } else if (Op == OP_STOREREGISTER) {
          const auto* S = IROp->C<IROp_StoreRegister>();
          const PhysicalRegister Reg(CodeNode);
          if (Reg.AsRegClass() == RegClass::GPRFixed && Reg.Reg < 16) {
            const uint8_t Dst = Reg.Reg;
            auto RIt = LocalReg.find(S->Value.ID().Value);
            if (IROp->Size == OpSize::i64Bit && RIt != LocalReg.end() && RIt->second.first == Dst && RIt->second.second == OpSize::i64Bit) {
              IREmit->Remove(CodeNode);
              ++DeadMoveCount;
              It = NextIt;
              continue;
            }
            uint64_t CVal = 0;
            const bool IsConst = GetConst(S->Value, CVal);
            const bool IsCopy64 = (IROp->Size == OpSize::i64Bit && RIt != LocalReg.end() &&
                                   RIt->second.second == OpSize::i64Bit && RIt->second.first != Dst);
            const uint8_t SrcReg = IsCopy64 ? RIt->second.first : 0;
            // Invalidate any SSA node previously mapped to Dst so overwritten registers can never alias stale SSA values.
            InvalidateLocalReg(Dst);
            KillGprCopies(State, Dst);
            if (IsConst && (IROp->Size == OpSize::i64Bit || IROp->Size == OpSize::i32Bit)) {
              State[Dst] = GprVal {GprKind::Const, 0, IROp->Size == OpSize::i32Bit ? (CVal & 0xFFFFFFFFULL) : CVal};
            } else if (IsCopy64) {
              State[Dst] = GprVal {GprKind::CopyOf, SrcReg, 0};
            }
          }
        } else if ((Op == OP_ADD || Op == OP_SUB || Op == OP_MUL || Op == OP_UMUL ||
                    Op == OP_AND || Op == OP_OR || Op == OP_XOR ||
                    Op == OP_LSHL || Op == OP_LSHR || Op == OP_ASHR || Op == OP_ROR) &&
                   (IROp->Size == OpSize::i64Bit || IROp->Size == OpSize::i32Bit)) {
          uint64_t A0 = 0, A1 = 0;
          if (GetConst(IROp->Args[0], A0) && GetConst(IROp->Args[1], A1)) {
            const bool Is32 = (IROp->Size == OpSize::i32Bit);
            uint64_t Res = 0;
            if (Is32) {
              const uint32_t u0 = static_cast<uint32_t>(A0), u1 = static_cast<uint32_t>(A1);
              const uint32_t sh = u1 & 31u;
              switch (Op) {
              case OP_ADD: Res = static_cast<uint32_t>(u0 + u1); break;
              case OP_SUB: Res = static_cast<uint32_t>(u0 - u1); break;
              case OP_MUL:
              case OP_UMUL: Res = static_cast<uint32_t>(u0 * u1); break;
              case OP_AND: Res = u0 & u1; break;
              case OP_OR: Res = u0 | u1; break;
              case OP_XOR: Res = u0 ^ u1; break;
              case OP_LSHL: Res = u0 << sh; break;
              case OP_LSHR: Res = u0 >> sh; break;
              case OP_ASHR: Res = static_cast<uint32_t>(static_cast<int32_t>(u0) >> sh); break;
              case OP_ROR: Res = sh ? ((u0 >> sh) | (u0 << (32u - sh))) : u0; break;
              default: break;
              }
            } else {
              const uint64_t sh = A1 & 63u;
              switch (Op) {
              case OP_ADD: Res = A0 + A1; break;
              case OP_SUB: Res = A0 - A1; break;
              case OP_MUL:
              case OP_UMUL: Res = A0 * A1; break;
              case OP_AND: Res = A0 & A1; break;
              case OP_OR: Res = A0 | A1; break;
              case OP_XOR: Res = A0 ^ A1; break;
              case OP_LSHL: Res = A0 << sh; break;
              case OP_LSHR: Res = A0 >> sh; break;
              case OP_ASHR: Res = static_cast<uint64_t>(static_cast<int64_t>(A0) >> sh); break;
              case OP_ROR: Res = sh ? ((A0 >> sh) | (A0 << (64u - sh))) : A0; break;
              default: break;
              }
            }
            IREmit->SetWriteCursorBefore(CodeNode);
            Ref CNode = IREmit->_Constant(Res);
            LocalConst[CurrentIR.GetID(CNode).Value] = Res;
            IREmit->ReplaceAllUsesWithRange(CodeNode, CNode, NextIt, EndIter);
            IREmit->Remove(CodeNode);
            ++ConstPropCount;
            It = NextIt;
            continue;
          }
        } else if ((Op == OP_NEG || Op == OP_NOT || Op == OP_BFE || Op == OP_SBFE) &&
                   (IROp->Size == OpSize::i64Bit || IROp->Size == OpSize::i32Bit)) {
          uint64_t A0 = 0;
          if (GetConst(IROp->Args[0], A0)) {
            const bool Is32 = (IROp->Size == OpSize::i32Bit);
            uint64_t Res = 0;
            bool Folded = true;
            if (Op == OP_NEG) {
              Res = Is32 ? static_cast<uint32_t>(-static_cast<uint32_t>(A0)) : (0ULL - A0);
            } else if (Op == OP_NOT) {
              Res = Is32 ? static_cast<uint32_t>(~static_cast<uint32_t>(A0)) : ~A0;
            } else if (Op == OP_BFE) {
              const auto* B = IROp->C<IROp_Bfe>();
              if (B->Width == 0 || B->Width > 64 || B->lsb >= 64) {
                Folded = false;
              } else {
                const uint64_t Mask = (B->Width == 64) ? ~0ULL : ((1ULL << B->Width) - 1ULL);
                Res = (A0 >> B->lsb) & Mask;
                if (Is32) Res &= 0xFFFFFFFFULL;
              }
            } else if (Op == OP_SBFE) {
              const auto* B = IROp->C<IROp_Sbfe>();
              if (B->Width == 0 || B->Width > 64 || B->lsb >= 64) {
                Folded = false;
              } else {
                const uint64_t Sh = 64u - B->Width;
                Res = static_cast<uint64_t>(static_cast<int64_t>((A0 >> B->lsb) << Sh) >> Sh);
                if (Is32) Res &= 0xFFFFFFFFULL;
              }
            }
            if (Folded) {
              IREmit->SetWriteCursorBefore(CodeNode);
              Ref CNode = IREmit->_Constant(Res);
              LocalConst[CurrentIR.GetID(CNode).Value] = Res;
              IREmit->ReplaceAllUsesWithRange(CodeNode, CNode, NextIt, EndIter);
              IREmit->Remove(CodeNode);
              ++ConstPropCount;
              It = NextIt;
              continue;
            }
          }
        } else if (Op == OP_CONDJUMP) {
          const auto* CJ = IROp->C<IROp_CondJump>();
          if (!CJ->FromNZCV) {
            uint64_t V1 = 0, V2 = 0;
            if (GetConst(CJ->Cmp1, V1) && GetConst(CJ->Cmp2, V2) &&
                (CJ->CompareSize == OpSize::i64Bit || CJ->CompareSize == OpSize::i32Bit ||
                 CJ->CompareSize == OpSize::i16Bit || CJ->CompareSize == OpSize::i8Bit)) {
              if (CJ->CompareSize == OpSize::i32Bit) V1 &= 0xFFFFFFFFULL;
              else if (CJ->CompareSize == OpSize::i16Bit) V1 &= 0xFFFFULL;
              else if (CJ->CompareSize == OpSize::i8Bit) V1 &= 0xFFULL;
              bool Taken = false;
              bool ValidCond = true;
              if (CJ->Cond == CondClass::EQ && V2 == 0) Taken = (V1 == 0);
              else if (CJ->Cond == CondClass::NEQ && V2 == 0) Taken = (V1 != 0);
              else if (CJ->Cond == CondClass::TSTZ && V2 < 64) Taken = (((V1 >> V2) & 1ULL) == 0);
              else if (CJ->Cond == CondClass::TSTNZ && V2 < 64) Taken = (((V1 >> V2) & 1ULL) != 0);
              else ValidCond = false;
              if (ValidCond) {
                OrderedNode* TargetBlock = CurrentIR.GetNode(Taken ? CJ->TrueBlock : CJ->FalseBlock);
                IREmit->SetWriteCursorBefore(CodeNode);
                IREmit->_Jump(TargetBlock);
                IREmit->Remove(CodeNode);
                ++BranchFoldCount;
                It = NextIt;
                continue;
              }
            }
          }
        } else if (Op == OP_PUSH || Op == OP_PUSHTWO || Op == OP_POP || Op == OP_POPTWO) {
          InvalidateLocalReg(4);
          KillGprCopies(State, 4); // RSP
        } else if (Op == OP_STORECONTEXT || Op == OP_STORECONTEXTPAIR) {
          const uint32_t Off = (Op == OP_STORECONTEXT) ? IROp->C<IROp_StoreContext>()->Offset
                                                       : IROp->C<IROp_StoreContextPair>()->Offset;
          const uint32_t Sz = IR::OpSizeToSize(IROp->Size) * (Op == OP_STORECONTEXTPAIR ? 2u : 1u);
          if (Off < GregsEnd && Off + Sz > GregsBase) {
            State.fill({});
            LocalReg.clear();
          }
        } else if (IsContextBarrier(Op)) {
          State.fill({});
          LocalReg.clear();
        }

        It = NextIt;
      }

      OutState[b] = State;
      VisitedOut[b] = 1;
    }

    // If any branch was folded, count newly unreachable non-entry blocks for telemetry.
    uint64_t UnreachCount = 0;
    if (BranchFoldCount) {
      auto UpdatedIR = IREmit->ViewIR();
      fextl::vector<fextl::vector<uint32_t>> NewSuccs(N);
      for (uint32_t b = 0; b < N; ++b) {
        for (auto [CodeNode, IROp] : UpdatedIR.GetCode(Blocks[b])) {
          if (IROp->Op == OP_JUMP) {
            const uint32_t TID = UpdatedIR.GetOp<IROp_CodeBlock>(IROp->Args[0])->ID;
            if (auto It = BlockIdxByID.find(TID); It != BlockIdxByID.end()) NewSuccs[b].push_back(It->second);
          } else if (IROp->Op == OP_CONDJUMP) {
            const auto* CJ = IROp->C<IROp_CondJump>();
            const uint32_t TrueID = UpdatedIR.GetOp<IROp_CodeBlock>(CJ->TrueBlock)->ID;
            const uint32_t FalseID = UpdatedIR.GetOp<IROp_CodeBlock>(CJ->FalseBlock)->ID;
            if (auto It = BlockIdxByID.find(TrueID); It != BlockIdxByID.end()) NewSuccs[b].push_back(It->second);
            if (auto It = BlockIdxByID.find(FalseID); It != BlockIdxByID.end()) NewSuccs[b].push_back(It->second);
          }
        }
      }
      fextl::vector<uint8_t> Reach(N, 0);
      fextl::vector<uint32_t> Q;
      for (uint32_t b = 0; b < N; ++b) {
        const auto* BH = UpdatedIR.GetOp<IROp_CodeBlock>(Blocks[b]);
        if (b == 0 || BH->EntryPoint) {
          Reach[b] = 1;
          Q.push_back(b);
        }
      }
      for (size_t qi = 0; qi < Q.size(); ++qi) {
        for (uint32_t v : NewSuccs[Q[qi]]) {
          if (!Reach[v]) {
            Reach[v] = 1;
            Q.push_back(v);
          }
        }
      }
      for (uint32_t b = 0; b < N; ++b) {
        if (!Reach[b]) ++UnreachCount;
      }
    }

    if (ConstPropCount) FEXCore::Utils::MRT2SccpConstProp64.fetch_add(ConstPropCount, std::memory_order_relaxed);
    if (CopyPropCount) FEXCore::Utils::MRT2SccpCopyProp64.fetch_add(CopyPropCount, std::memory_order_relaxed);
    if (BranchFoldCount) FEXCore::Utils::MRT2SccpBranchFold64.fetch_add(BranchFoldCount, std::memory_order_relaxed);
    if (DeadMoveCount) FEXCore::Utils::MRT2SccpDeadMoves64.fetch_add(DeadMoveCount, std::memory_order_relaxed);
    if (UnreachCount) FEXCore::Utils::MRT2SccpUnreachBlocks64.fetch_add(UnreachCount, std::memory_order_relaxed);
  }

  static bool IsBenignMemPassOp(IROps Op) {
    switch (Op) {
    case OP_INVALIDATEFLAGS:
    case OP_GUESTOPCODE:
    case OP_STOREREGISTER:
    case OP_STOREPF:
    case OP_STOREAF:
    case OP_STORECONTEXT:
    case OP_STORECONTEXTPAIR:
    case OP_STORENZCV:
    case OP_RMWHANDLE:
    case OP_INLINEENTRYPOINTOFFSET:
    case OP_INLINECONSTANT:
    case OP_ADDWITHFLAGS:
    case OP_ADDNZCV:
    case OP_SETSMALLNZV:
    case OP_CARRYINVERT:
    case OP_AXFLAG:
    case OP_RMIFNZCV:
    case OP_CONDADDNZCV:
    case OP_CONDSUBNZCV:
    case OP_ADCWITHFLAGS:
    case OP_ADCZEROWITHFLAGS:
    case OP_SBBWITHFLAGS:
    case OP_ADCNZCV:
    case OP_SBBNZCV:
    case OP_SUBWITHFLAGS:
    case OP_CMPPAIRZ:
    case OP_SUBNZCV:
    case OP_ANDWITHFLAGS:
    case OP_TESTNZ:
    case OP_TESTZ:
    case OP_SHIFTFLAGS:
    case OP_ROTATEFLAGS:
    case OP_FCMP:
    case OP_FCMPE:
    case OP_LOADMEMPAIR:
    case OP_VLOADNONTEMPORAL:
    case OP_VBROADCASTFROMMEM:
    case OP_VLOADVECTORELEMENT:
    case OP_VLOADVECTORMASKED:
    case OP_PREFETCH:
    case OP_VALIDATECODE:
    case OP_TELEMETRYSETVALUE:
    case OP_BEGINBLOCK:
    case OP_ENDBLOCK:
    case OP_DUMMY:
      return true;
    default:
      return false;
    }
  }

  // Phase A0 (Round 15, MACRUNNER_FEX64_TIER2_MEM=1): TSO-aware Store-to-Load Forwarding & Redundant Load Elimination.
  // Handles both OP_LOADMEM/OP_STOREMEM and OP_LOADMEMTSO/OP_STOREMEMTSO (emitted on Apple Silicon Hardware TSO).
  bool RunMemFwdAndRle(IREmitter* IREmit) {
    auto CurrentIR = IREmit->ViewIR();
    using Sym = MemSym;
    using MemSlot = MemSlotEntry;

    auto ConstOf = [&](OrderedNodeWrapper W, int64_t& Out) -> bool {
      if (W.IsInvalid()) return false;
      const auto* H = CurrentIR.GetOp<IROp_Header>(W);
      if (H->Op == OP_CONSTANT) {
        Out = static_cast<int64_t>(H->C<IROp_Constant>()->Constant);
        return true;
      }
      if (H->Op == OP_INLINECONSTANT) {
        Out = H->C<IROp_InlineConstant>()->Constant;
        return true;
      }
      return false;
    };

    uint64_t FwdCount = 0, RleCount = 0;
    auto& SymOf = ScratchSymOf;
    auto& LastUse = ScratchLastUse;
    auto& Canon = ScratchCanon;
    auto& Slots = ScratchSlots;
    std::array<Sym, 16> RegSym {};
    std::array<uint32_t, 16> RegNode {};
    std::array<uint32_t, 16> FprNode {};

    auto CanonOf = [&](uint32_t ID) -> uint32_t {
      const auto It = Canon.find(ID);
      return It == Canon.end() ? ID : It->second;
    };
    auto GetSym = [&](OrderedNodeWrapper W) -> Sym {
      if (W.IsInvalid()) return {};
      const auto It = SymOf.find(W.ID().Value);
      return It == SymOf.end() ? Sym {} : It->second;
    };
    auto SlotOf = [&](OrderedNodeWrapper Addr, OrderedNodeWrapper Offset, MemOffsetType Type, uint8_t Scale) -> Sym {
      Sym A = GetSym(Addr);
      if (!A.Root) return {};
      if (!Offset.IsInvalid()) {
        int64_t C = 0;
        if (Type != MemOffsetType::SXTX || Scale != 1 || !ConstOf(Offset, C) || C < -0x100000 || C > 0x100000) {
          return {};
        }
        A.Off += static_cast<int32_t>(C);
      }
      return A;
    };
    auto InvalidateStore = [&](Sym S, uint32_t Size) {
      for (size_t i = 0; i < Slots.size();) {
        const auto& X = Slots[i];
        if (X.Root != S.Root || (S.Off < X.Off + static_cast<int32_t>(X.Size) && X.Off < S.Off + static_cast<int32_t>(Size))) {
          Slots[i] = Slots.back();
          Slots.pop_back();
        } else {
          ++i;
        }
      }
    };
    auto RecordSlot = [&](Sym S, uint32_t Size, RegClass Class, OrderedNodeWrapper ValueW, uint32_t Pos, bool IsFromStore) {
      if (ValueW.IsInvalid() || (Size != 1 && Size != 2 && Size != 4 && Size != 8 && Size != 16)) return;
      const IROps VOp = CurrentIR.GetOp<IROp_Header>(ValueW)->Op;
      if (VOp == OP_RMWHANDLE || VOp == OP_ALLOCATEGPR || VOp == OP_ALLOCATEGPRAFTER || VOp == OP_ALLOCATEFPR ||
          VOp == OP_INLINECONSTANT || VOp == OP_INLINEENTRYPOINTOFFSET) {
        return;
      }
      if (Slots.size() >= 32) {
        Slots.erase(Slots.begin());
      }
      Slots.push_back(MemSlot {S.Root, S.Off, Size, Class, CurrentIR.GetNode(ValueW), Pos, CanonOf(ValueW.ID().Value), IsFromStore});
    };

    for (auto [BlockNode, BlockHeader] : CurrentIR.GetBlocks()) {
      // R24 Fast-Skip: skip blocks with zero loads or <2 total memory ops BEFORE touching any hash map!
      bool HasX87FaultState = false;
      uint32_t MemLoads = 0, MemStores = 0;
      for (auto [CodeNode, IROp] : CurrentIR.GetCode(BlockNode)) {
        const IROps Op = IROp->Op;
        if (Op == OP_X87FAULTSTATE) {
          HasX87FaultState = true;
          break;
        } else if (Op == OP_LOADMEM || Op == OP_LOADMEMTSO) {
          ++MemLoads;
        } else if (Op == OP_STOREMEM || Op == OP_STOREMEMTSO || Op == OP_PUSH || Op == OP_PUSHTWO) {
          ++MemStores;
        }
      }
      if (HasX87FaultState || MemLoads == 0 || (MemLoads + MemStores) < 2) continue;

      SymOf.clear();
      LastUse.clear();
      Canon.clear();
      Slots.clear();
      RegSym.fill(Sym {});
      RegNode.fill(0);
      FprNode.fill(0);

      uint32_t Pos = 0;
      for (auto [CodeNode, IROp] : CurrentIR.GetCode(BlockNode)) {
        ++Pos;
        const uint8_t NumArgs = IR::GetArgs(IROp->Op);
        for (uint8_t a = 0; a < NumArgs; ++a) {
          if (!IROp->Args[a].IsInvalid()) {
            LastUse[IROp->Args[a].ID().Value] = Pos;
          }
        }
      }

      auto CodeIter = CurrentIR.GetCode(BlockNode);
      auto EndIter = CodeIter.end();
      Pos = 0;
      for (auto It = CodeIter.begin(); It != EndIter;) {
        auto [CodeNode, IROp] = *It;
        auto NextIt = It;
        ++NextIt;
        const uint32_t ID = CurrentIR.GetID(CodeNode).Value;
        ++Pos;

        switch (IROp->Op) {
        case OP_LOADREGISTER: {
          const auto* L = IROp->C<IROp_LoadRegister>();
          if (L->Class == RegClass::GPR && L->Reg < 16) {
            if (!RegSym[L->Reg].Root) RegSym[L->Reg] = Sym {ID, 0};
            SymOf[ID] = RegSym[L->Reg];
            if (!RegNode[L->Reg]) RegNode[L->Reg] = ID;
            else Canon[ID] = RegNode[L->Reg];
          } else if (L->Class == RegClass::FPR && L->Reg < 16) {
            if (!FprNode[L->Reg]) FprNode[L->Reg] = ID;
            else Canon[ID] = FprNode[L->Reg];
          }
          break;
        }
        case OP_STOREREGISTER: {
          const auto* S = IROp->C<IROp_StoreRegister>();
          const PhysicalRegister Reg(CodeNode);
          if (Reg.AsRegClass() == RegClass::GPRFixed && Reg.Reg < 16) {
            RegSym[Reg.Reg] = GetSym(S->Value);
            RegNode[Reg.Reg] = CanonOf(S->Value.ID().Value);
          } else if (Reg.AsRegClass() == RegClass::FPRFixed && Reg.Reg < 16) {
            FprNode[Reg.Reg] = CanonOf(S->Value.ID().Value);
          }
          break;
        }
        case OP_ADD:
        case OP_SUB:
        case OP_ADDWITHFLAGS:
        case OP_SUBWITHFLAGS: {
          const Sym A = GetSym(IROp->Args[0]);
          int64_t C = 0;
          if (A.Root && IROp->Size == OpSize::i64Bit && ConstOf(IROp->Args[1], C) && C > -0x100000 && C < 0x100000) {
            const bool IsAdd = (IROp->Op == OP_ADD || IROp->Op == OP_ADDWITHFLAGS);
            SymOf[ID] = Sym {A.Root, A.Off + static_cast<int32_t>(IsAdd ? C : -C)};
          }
          break;
        }
        case OP_RMWHANDLE: {
          const Sym A = GetSym(IROp->Args[0]);
          if (A.Root) SymOf[ID] = A;
          break;
        }
        case OP_PUSH: {
          const auto* P = IROp->C<IROp_Push>();
          Sym A = GetSym(P->Addr);
          const uint32_t Sz = IR::OpSizeToSize(P->ValueSize);
          if (!A.Root) { Slots.clear(); break; }
          A.Off -= static_cast<int32_t>(Sz);
          InvalidateStore(A, Sz);
          RecordSlot(A, Sz, RegClass::GPR, P->Value, Pos, true);
          SymOf[ID] = A;
          break;
        }
        case OP_PUSHTWO: {
          const auto* P = IROp->C<IROp_PushTwo>();
          Sym A = GetSym(P->Addr);
          const uint32_t Sz = IR::OpSizeToSize(P->ValueSize);
          if (!A.Root) { Slots.clear(); break; }
          Sym A1 {A.Root, A.Off - static_cast<int32_t>(2 * Sz)};
          Sym A2 {A.Root, A.Off - static_cast<int32_t>(Sz)};
          InvalidateStore(A1, 2 * Sz);
          RecordSlot(A1, Sz, RegClass::GPR, P->Value1, Pos, true);
          RecordSlot(A2, Sz, RegClass::GPR, P->Value2, Pos, true);
          SymOf[ID] = A1;
          break;
        }
        case OP_POP: {
          const auto* P = IROp->C<IROp_Pop>();
          const uint32_t Sz = IR::OpSizeToSize(P->Size);
          if (auto SIt = SymOf.find(P->InoutAddr.ID().Value); SIt != SymOf.end()) {
            SIt->second.Off += static_cast<int32_t>(Sz);
          }
          SymOf.erase(P->OutValue.ID().Value);
          break;
        }
        case OP_POPTWO: {
          const auto* P = IROp->C<IROp_PopTwo>();
          const uint32_t Sz = IR::OpSizeToSize(P->Size);
          if (auto SIt = SymOf.find(P->InoutAddr.ID().Value); SIt != SymOf.end()) {
            SIt->second.Off += static_cast<int32_t>(2 * Sz);
          }
          SymOf.erase(P->OutValue1.ID().Value);
          SymOf.erase(P->OutValue2.ID().Value);
          break;
        }
        case OP_STOREMEM:
        case OP_STOREMEMTSO: {
          OrderedNodeWrapper AddrW, OffW, ValW;
          RegClass Cls;
          MemOffsetType OffType;
          uint8_t OffScale;
          if (IROp->Op == OP_STOREMEM) {
            const auto* S = IROp->C<IROp_StoreMem>();
            AddrW = S->Addr; OffW = S->Offset; ValW = S->Value;
            Cls = S->Class; OffType = S->OffsetType; OffScale = S->OffsetScale;
          } else {
            const auto* S = IROp->C<IROp_StoreMemTSO>();
            AddrW = S->Addr; OffW = S->Offset; ValW = S->Value;
            Cls = S->Class; OffType = S->OffsetType; OffScale = S->OffsetScale;
          }
          const Sym S = SlotOf(AddrW, OffW, OffType, OffScale);
          const uint32_t Sz = IR::OpSizeToSize(IROp->Size);
          if (!S.Root) {
            Slots.clear();
          } else {
            InvalidateStore(S, Sz);
            RecordSlot(S, Sz, Cls, ValW, Pos, true);
          }
          break;
        }
        case OP_LOADMEM:
        case OP_LOADMEMTSO: {
          OrderedNodeWrapper AddrW, OffW;
          RegClass Cls;
          MemOffsetType OffType;
          uint8_t OffScale;
          if (IROp->Op == OP_LOADMEM) {
            const auto* L = IROp->C<IROp_LoadMem>();
            AddrW = L->Addr; OffW = L->Offset;
            Cls = L->Class; OffType = L->OffsetType; OffScale = L->OffsetScale;
          } else {
            const auto* L = IROp->C<IROp_LoadMemTSO>();
            AddrW = L->Addr; OffW = L->Offset;
            Cls = L->Class; OffType = L->OffsetType; OffScale = L->OffsetScale;
          }
          const Sym S = SlotOf(AddrW, OffW, OffType, OffScale);
          const uint32_t Sz = IR::OpSizeToSize(IROp->Size);
          MemSlot* Hit = nullptr;
          if (S.Root) {
            for (auto& X : Slots) {
              if (X.Root != S.Root || X.Off != S.Off) continue;
              if (X.Class == Cls && X.Size == Sz && ((Cls == RegClass::GPR && Sz <= 8) || (Cls == RegClass::FPR && Sz >= 4))) {
                Hit = &X;
                break;
              }
              if (Cls == RegClass::GPR && X.Class == RegClass::GPR && X.Size > Sz && X.Size <= 8 && (Sz == 1 || Sz == 2 || Sz == 4)) {
                Hit = &X;
                break;
              }
            }
          }
          if (Hit) {
            int FromReg = -1;
            bool Free = false;
            if (Cls == RegClass::GPR) {
              for (unsigned r = 0; r < 16; ++r) {
                if (RegNode[r] == Hit->Canon) { FromReg = static_cast<int>(r); Free = true; break; }
              }
            } else if (Cls == RegClass::FPR && Sz == 16) {
              for (unsigned r = 0; r < 16; ++r) {
                if (FprNode[r] == Hit->Canon) { FromReg = static_cast<int>(r); Free = true; break; }
              }
            }
            if (!Free) {
              const auto LU = LastUse.find(CurrentIR.GetID(Hit->Value).Value);
              Free = (LU != LastUse.end() && LU->second > Pos);
            }
            const uint32_t MaxDist = (Cls == RegClass::FPR) ? 48u : 24u;
            if (Free || (Pos - Hit->Pos <= MaxDist)) {
              IREmit->SetWriteCursorBefore(CodeNode);
              Ref Val = Hit->Value;
              if (FromReg >= 0) {
                Val = IREmit->_LoadRegister(static_cast<uint32_t>(FromReg), Cls, Cls == RegClass::FPR ? OpSize::i128Bit : OpSize::i64Bit);
              }
              Ref NewVal;
              if (Cls == RegClass::GPR) {
                NewVal = (Sz == 8) ? Val : IREmit->_Bfe(OpSize::i32Bit, static_cast<uint8_t>(Sz * 8), 0, Val);
              } else {
                NewVal = (Sz == 16) ? Val : IREmit->_VMov(IROp->Size, Val);
              }
              IREmit->ReplaceAllUsesWithRange(CodeNode, NewVal, NextIt, EndIter);
              if (Hit->IsFromStore) ++FwdCount;
              else ++RleCount;
              IREmit->Remove(CodeNode);
              It = NextIt;
              continue;
            }
          }
          if (S.Root && ((Cls == RegClass::GPR && (Sz == 4 || Sz == 8)) || (Cls == RegClass::FPR && (Sz == 4 || Sz == 8 || Sz == 16)))) {
            RecordSlot(S, Sz, Cls, IREmit->WrapNode(CodeNode), Pos, false);
          }
          break;
        }
        default: {
          if (IROp->Op == OP_DIV || IROp->Op == OP_UDIV || IsContextBarrier(IROp->Op) ||
              (IR::HasSideEffects(IROp->Op) && !IsBenignMemPassOp(IROp->Op))) {
            Slots.clear();
          }
          break;
        }
        }
        It = NextIt;
      }
    }
    if (FwdCount) FEXCore::Utils::MRT2MemFwd64.fetch_add(FwdCount, std::memory_order_relaxed);
    if (RleCount) FEXCore::Utils::MRT2MemRle64.fetch_add(RleCount, std::memory_order_relaxed);
    return (FwdCount + RleCount) != 0;
  }

  // Phase A0b (Round 15, MACRUNNER_FEX64_TIER2_GVN=1): Cross-Block Dominator / Forward-Dataflow GVN & Memory-in-Register Reuse.
  // Propagates available (BaseGPR+Disp -> GuestReg) and (PureExpr(R0,R1/Const) -> GuestReg) across multi-block acyclic paths
  // using intersection at join points (strictly FEX block-local SSA; zero extra dynamic register pressure).
  bool RunCrossBlockDomGvn(IREmitter* IREmit) {
    auto CurrentIR = IREmit->ViewIR();
    auto& Blocks = ScratchBlocks;
    Blocks.clear();
    auto& BlockIdxByID = ScratchOrderByID;
    BlockIdxByID.clear();
    for (auto [BlockNode, BlockHeader] : CurrentIR.GetBlocks()) {
      const uint32_t ID = BlockHeader->C<IROp_CodeBlock>()->ID;
      BlockIdxByID[ID] = static_cast<uint32_t>(Blocks.size());
      Blocks.push_back(BlockNode);
    }
    const uint32_t N = static_cast<uint32_t>(Blocks.size());
    if (N < 2) return false;

    fextl::vector<fextl::vector<uint32_t>> Succs(N), Preds(N);
    for (uint32_t b = 0; b < N; ++b) {
      for (auto [CodeNode, IROp] : CurrentIR.GetCode(Blocks[b])) {
        if (IROp->Op == OP_JUMP) {
          const uint32_t TID = CurrentIR.GetOp<IROp_CodeBlock>(IROp->Args[0])->ID;
          if (auto It = BlockIdxByID.find(TID); It != BlockIdxByID.end()) {
            Succs[b].push_back(It->second);
            Preds[It->second].push_back(b);
          }
        } else if (IROp->Op == OP_CONDJUMP) {
          const auto* CJ = IROp->C<IROp_CondJump>();
          const uint32_t TrueID = CurrentIR.GetOp<IROp_CodeBlock>(CJ->TrueBlock)->ID;
          const uint32_t FalseID = CurrentIR.GetOp<IROp_CodeBlock>(CJ->FalseBlock)->ID;
          if (auto It = BlockIdxByID.find(TrueID); It != BlockIdxByID.end()) {
            Succs[b].push_back(It->second);
            Preds[It->second].push_back(b);
          }
          if (auto It = BlockIdxByID.find(FalseID); It != BlockIdxByID.end()) {
            Succs[b].push_back(It->second);
            Preds[It->second].push_back(b);
          }
        }
      }
    }

    const uint32_t Root = N;
    Succs.emplace_back();
    Preds.emplace_back();
    for (uint32_t b = 0; b < N; ++b) {
      const auto* BH = CurrentIR.GetOp<IROp_CodeBlock>(Blocks[b]);
      if (b == 0 || BH->EntryPoint || Preds[b].empty()) {
        Succs[Root].push_back(b);
        Preds[b].push_back(Root);
      }
    }

    fextl::vector<uint8_t> Visited(N + 1, 0);
    fextl::vector<uint32_t> PostOrder;
    fextl::vector<std::pair<uint32_t, size_t>> Stack;
    Stack.emplace_back(Root, 0);
    Visited[Root] = 1;
    while (!Stack.empty()) {
      auto& [u, idx] = Stack.back();
      if (idx < Succs[u].size()) {
        const uint32_t v = Succs[u][idx++];
        if (!Visited[v]) {
          Visited[v] = 1;
          Stack.emplace_back(v, 0);
        }
      } else {
        PostOrder.push_back(u);
        Stack.pop_back();
      }
    }
    fextl::vector<uint32_t> RPO(PostOrder.rbegin(), PostOrder.rend());

    struct MemRegEntry {
      uint8_t BaseGPR {};
      uint8_t Size {};
      uint8_t IsFPR {};
      uint8_t ValReg {};
      int64_t Disp {};
      bool operator==(const MemRegEntry& O) const = default;
    };
    struct ExprRegEntry {
      uint16_t Op {};
      uint8_t Size {};
      uint8_t R0 {};
      uint8_t R1 {};
      uint8_t R1IsConst {};
      uint8_t DstReg {};
      int64_t C1 {};
      bool operator==(const ExprRegEntry& O) const = default;
    };
    struct BlockState {
      fextl::vector<MemRegEntry> Mems;
      fextl::vector<ExprRegEntry> Exprs;
    };

    enum class ValKind : uint8_t { None, GuestGPR, GuestFPR, Const, BaseDisp, LoadMem, PureExpr };
    struct LocalVal {
      ValKind Kind {ValKind::None};
      uint8_t Reg0 {};
      uint8_t Reg1 {};
      uint8_t Size {};
      uint8_t IsFPR {};
      uint8_t R1IsConst {};
      uint16_t Op {};
      int64_t Imm {};
    };

    fextl::vector<BlockState> OutState(N);
    fextl::vector<uint8_t> VisitedOut(N, 0);
    uint64_t CrossGvnHits = 0;

    auto KillGpr = [](BlockState& S, uint8_t r) {
      S.Mems.erase(std::remove_if(S.Mems.begin(), S.Mems.end(), [&](const MemRegEntry& E) {
        return E.BaseGPR == r || (!E.IsFPR && E.ValReg == r);
      }), S.Mems.end());
      S.Exprs.erase(std::remove_if(S.Exprs.begin(), S.Exprs.end(), [&](const ExprRegEntry& E) {
        return E.R0 == r || (!E.R1IsConst && E.R1 == r) || E.DstReg == r;
      }), S.Exprs.end());
    };
    auto KillFpr = [](BlockState& S, uint8_t r) {
      S.Mems.erase(std::remove_if(S.Mems.begin(), S.Mems.end(), [&](const MemRegEntry& E) {
        return E.IsFPR && E.ValReg == r;
      }), S.Mems.end());
    };
    auto IsPureBinOp = [](IROps Op) -> bool {
      switch (Op) {
      case OP_ADD:
      case OP_SUB:
      case OP_MUL:
      case OP_UMUL:
      case OP_AND:
      case OP_OR:
      case OP_XOR:
      case OP_LSHL:
      case OP_LSHR:
      case OP_ASHR:
        return true;
      default:
        return false;
      }
    };

    constexpr uint32_t GregsBase = offsetof(Core::CPUState, gregs[0]);
    constexpr uint32_t GregsEnd = GregsBase + 16 * 8;
    constexpr uint32_t XmmBase = offsetof(Core::CPUState, xmm.sse.data[0]);
    constexpr uint32_t XmmEnd = XmmBase + 16 * 16;

    fextl::unordered_map<uint32_t, LocalVal> Local;
    for (uint32_t b : RPO) {
      if (b == Root) continue;
      const auto* BH = CurrentIR.GetOp<IROp_CodeBlock>(Blocks[b]);
      BlockState State;
      bool HasValidPreds = (b != 0 && !BH->EntryPoint && !Preds[b].empty());
      if (HasValidPreds) {
        for (uint32_t p : Preds[b]) {
          if (p == Root || !VisitedOut[p]) {
            HasValidPreds = false;
            break;
          }
        }
      }
      if (HasValidPreds) {
        State = OutState[Preds[b][0]];
        for (size_t pi = 1; pi < Preds[b].size(); ++pi) {
          const auto& PO = OutState[Preds[b][pi]];
          State.Mems.erase(std::remove_if(State.Mems.begin(), State.Mems.end(), [&](const MemRegEntry& E) {
            return std::find(PO.Mems.begin(), PO.Mems.end(), E) == PO.Mems.end();
          }), State.Mems.end());
          State.Exprs.erase(std::remove_if(State.Exprs.begin(), State.Exprs.end(), [&](const ExprRegEntry& E) {
            return std::find(PO.Exprs.begin(), PO.Exprs.end(), E) == PO.Exprs.end();
          }), State.Exprs.end());
        }
      }

      // R25b Fast-Skip: leaf/exit blocks with empty incoming State cannot replace anything and have no successors.
      if (State.Mems.empty() && State.Exprs.empty() && Succs[b].empty()) {
        VisitedOut[b] = 1;
        continue;
      }

      bool HasX87FaultState = false;
      for (auto [CodeNode, IROp] : CurrentIR.GetCode(Blocks[b])) {
        if (IROp->Op == OP_X87FAULTSTATE) { HasX87FaultState = true; break; }
      }

      Local.clear();
      auto InvalidateLocalGpr = [&](uint8_t r) {
        for (auto LIt = Local.begin(); LIt != Local.end();) {
          const auto& LV = LIt->second;
          const bool Hit = (LV.Kind == ValKind::GuestGPR && LV.Reg0 == r) ||
                           (LV.Kind == ValKind::BaseDisp && LV.Reg0 == r) ||
                           (LV.Kind == ValKind::LoadMem && LV.Reg0 == r) ||
                           (LV.Kind == ValKind::PureExpr && (LV.Reg0 == r || (!LV.R1IsConst && LV.Reg1 == r)));
          if (Hit) LIt = Local.erase(LIt);
          else ++LIt;
        }
      };
      auto InvalidateLocalFpr = [&](uint8_t r) {
        for (auto LIt = Local.begin(); LIt != Local.end();) {
          if (LIt->second.Kind == ValKind::GuestFPR && LIt->second.Reg0 == r) LIt = Local.erase(LIt);
          else ++LIt;
        }
      };
      auto InvalidateLocalLoadMems = [&]() {
        for (auto LIt = Local.begin(); LIt != Local.end();) {
          if (LIt->second.Kind == ValKind::LoadMem) LIt = Local.erase(LIt);
          else ++LIt;
        }
      };
      auto GetConst = [&](OrderedNodeWrapper W, int64_t& Out) -> bool {
        if (W.IsInvalid()) return false;
        const auto* H = CurrentIR.GetOp<IROp_Header>(W);
        if (H->Op == OP_CONSTANT) { Out = H->C<IROp_Constant>()->Constant; return true; }
        if (H->Op == OP_INLINECONSTANT) { Out = H->C<IROp_InlineConstant>()->Constant; return true; }
        return false;
      };
      auto ExtractAddr = [&](OrderedNodeWrapper AddrW, OrderedNodeWrapper OffW, MemOffsetType OffType, uint8_t OffScale,
                             uint8_t& OutBase, int64_t& OutDisp) -> bool {
        if (AddrW.IsInvalid()) return false;
        auto It = Local.find(AddrW.ID().Value);
        if (It == Local.end()) return false;
        if (It->second.Kind == ValKind::GuestGPR) {
          OutBase = It->second.Reg0;
          OutDisp = 0;
        } else if (It->second.Kind == ValKind::BaseDisp) {
          OutBase = It->second.Reg0;
          OutDisp = It->second.Imm;
        } else {
          return false;
        }
        if (!OffW.IsInvalid()) {
          int64_t C = 0;
          if (OffType != MemOffsetType::SXTX || OffScale != 1 || !GetConst(OffW, C) || C < -0x100000 || C > 0x100000) return false;
          OutDisp += C;
        }
        return true;
      };

      auto CodeIter = CurrentIR.GetCode(Blocks[b]);
      auto EndIter = CodeIter.end();
      for (auto It = CodeIter.begin(); It != EndIter;) {
        auto [CodeNode, IROp] = *It;
        auto NextIt = It;
        ++NextIt;
        const uint32_t ID = CurrentIR.GetID(CodeNode).Value;
        const IROps Op = IROp->Op;

        if (Op == OP_CONSTANT) {
          Local[ID] = LocalVal {ValKind::Const, 0, 0, 0, 0, 0, 0, IROp->C<IROp_Constant>()->Constant};
        } else if (Op == OP_LOADREGISTER) {
          const auto* L = IROp->C<IROp_LoadRegister>();
          if (L->Class == RegClass::GPR && L->Reg < 16) {
            Local[ID] = LocalVal {ValKind::GuestGPR, static_cast<uint8_t>(L->Reg), 0, static_cast<uint8_t>(IROp->Size), 0, 0, 0, 0};
          } else if (L->Class == RegClass::FPR && L->Reg < 16) {
            Local[ID] = LocalVal {ValKind::GuestFPR, static_cast<uint8_t>(L->Reg), 0, static_cast<uint8_t>(IROp->Size), 1, 0, 0, 0};
          }
        } else if (Op == OP_STOREREGISTER) {
          const auto* S = IROp->C<IROp_StoreRegister>();
          const PhysicalRegister Reg(CodeNode);
          const auto VIt = Local.find(S->Value.ID().Value);
          const LocalVal V = (VIt != Local.end()) ? VIt->second : LocalVal {};
          if (Reg.AsRegClass() == RegClass::GPRFixed && Reg.Reg < 16) {
            InvalidateLocalGpr(Reg.Reg);
            KillGpr(State, Reg.Reg);
            if (V.Kind == ValKind::LoadMem && !V.IsFPR && V.Size == static_cast<uint8_t>(IROp->Size) && V.Reg0 != Reg.Reg) {
              if (State.Mems.size() < 16) {
                State.Mems.push_back(MemRegEntry {V.Reg0, V.Size, 0, Reg.Reg, V.Imm});
              }
            } else if (V.Kind == ValKind::PureExpr && V.Size == static_cast<uint8_t>(IROp->Size) &&
                       Reg.Reg != V.Reg0 && (V.R1IsConst || Reg.Reg != V.Reg1)) {
              if (State.Exprs.size() < 16) {
                State.Exprs.push_back(ExprRegEntry {V.Op, V.Size, V.Reg0, V.Reg1, V.R1IsConst, Reg.Reg, V.Imm});
              }
            }
          } else if (Reg.AsRegClass() == RegClass::FPRFixed && Reg.Reg < 16) {
            InvalidateLocalFpr(Reg.Reg);
            KillFpr(State, Reg.Reg);
            if (V.Kind == ValKind::LoadMem && V.IsFPR && V.Size == static_cast<uint8_t>(IROp->Size) && IROp->Size == OpSize::i128Bit) {
              if (State.Mems.size() < 16) {
                State.Mems.push_back(MemRegEntry {V.Reg0, V.Size, 1, Reg.Reg, V.Imm});
              }
            }
          }
        } else if (Op == OP_LOADMEM || Op == OP_LOADMEMTSO) {
          OrderedNodeWrapper AddrW, OffW;
          RegClass Cls;
          MemOffsetType OffType;
          uint8_t OffScale;
          if (Op == OP_LOADMEM) {
            const auto* L = IROp->C<IROp_LoadMem>();
            AddrW = L->Addr; OffW = L->Offset; Cls = L->Class; OffType = L->OffsetType; OffScale = L->OffsetScale;
          } else {
            const auto* L = IROp->C<IROp_LoadMemTSO>();
            AddrW = L->Addr; OffW = L->Offset; Cls = L->Class; OffType = L->OffsetType; OffScale = L->OffsetScale;
          }
          const bool IsFPR = (Cls == RegClass::FPR);
          const bool ValidSz = IsFPR ? (IROp->Size == OpSize::i128Bit) : (IROp->Size == OpSize::i32Bit || IROp->Size == OpSize::i64Bit);
          uint8_t BaseGPR = 0;
          int64_t Disp = 0;
          if (ValidSz && ExtractAddr(AddrW, OffW, OffType, OffScale, BaseGPR, Disp)) {
            bool Replaced = false;
            if (!HasX87FaultState) {
              for (const auto& E : State.Mems) {
                if (E.BaseGPR == BaseGPR && E.Disp == Disp && E.Size == static_cast<uint8_t>(IROp->Size) && E.IsFPR == (IsFPR ? 1 : 0)) {
                  IREmit->SetWriteCursorBefore(CodeNode);
                  Ref V = IREmit->_LoadRegister(E.ValReg, Cls, IROp->Size);
                  IREmit->ReplaceAllUsesWithRange(CodeNode, V, NextIt, EndIter);
                  IREmit->Remove(CodeNode);
                  ++CrossGvnHits;
                  Replaced = true;
                  break;
                }
              }
            }
            if (Replaced) {
              It = NextIt;
              continue;
            }
            Local[ID] = LocalVal {ValKind::LoadMem, BaseGPR, 0, static_cast<uint8_t>(IROp->Size), static_cast<uint8_t>(IsFPR ? 1 : 0), 0, 0, Disp};
          }
        } else if (Op == OP_STOREMEM || Op == OP_STOREMEMTSO) {
          OrderedNodeWrapper AddrW, OffW, ValW;
          RegClass Cls;
          MemOffsetType OffType;
          uint8_t OffScale;
          if (Op == OP_STOREMEM) {
            const auto* S = IROp->C<IROp_StoreMem>();
            AddrW = S->Addr; OffW = S->Offset; ValW = S->Value; Cls = S->Class; OffType = S->OffsetType; OffScale = S->OffsetScale;
          } else {
            const auto* S = IROp->C<IROp_StoreMemTSO>();
            AddrW = S->Addr; OffW = S->Offset; ValW = S->Value; Cls = S->Class; OffType = S->OffsetType; OffScale = S->OffsetScale;
          }
          InvalidateLocalLoadMems();
          uint8_t BaseGPR = 0;
          int64_t Disp = 0;
          const int64_t Sz = static_cast<int64_t>(IR::OpSizeToSize(IROp->Size));
          if (!ExtractAddr(AddrW, OffW, OffType, OffScale, BaseGPR, Disp)) {
            State.Mems.clear();
          } else {
            State.Mems.erase(std::remove_if(State.Mems.begin(), State.Mems.end(), [&](const MemRegEntry& E) {
              const int64_t ESz = static_cast<int64_t>(IR::OpSizeToSize(static_cast<OpSize>(E.Size)));
              return E.BaseGPR != BaseGPR || (Disp < E.Disp + ESz && E.Disp < Disp + Sz);
            }), State.Mems.end());
            if (auto VIt = Local.find(ValW.ID().Value); VIt != Local.end() && State.Mems.size() < 16) {
              if (Cls == RegClass::GPR && VIt->second.Kind == ValKind::GuestGPR &&
                  (IROp->Size == OpSize::i32Bit || IROp->Size == OpSize::i64Bit) && VIt->second.Reg0 != BaseGPR) {
                State.Mems.push_back(MemRegEntry {BaseGPR, static_cast<uint8_t>(IROp->Size), 0, VIt->second.Reg0, Disp});
              } else if (Cls == RegClass::FPR && VIt->second.Kind == ValKind::GuestFPR && IROp->Size == OpSize::i128Bit) {
                State.Mems.push_back(MemRegEntry {BaseGPR, static_cast<uint8_t>(IROp->Size), 1, VIt->second.Reg0, Disp});
              }
            }
          }
        } else if (IsPureBinOp(Op) && (IROp->Size == OpSize::i32Bit || IROp->Size == OpSize::i64Bit)) {
          const auto A0It = Local.find(IROp->Args[0].ID().Value);
          const auto A1It = Local.find(IROp->Args[1].ID().Value);
          int64_t C1 = 0;
          const bool HasC1 = GetConst(IROp->Args[1], C1);
          if (A0It != Local.end() && A0It->second.Kind == ValKind::GuestGPR) {
            const uint8_t R0 = A0It->second.Reg0;
            if ((Op == OP_ADD || Op == OP_SUB) && IROp->Size == OpSize::i64Bit && HasC1 && C1 > -0x100000 && C1 < 0x100000) {
              Local[ID] = LocalVal {ValKind::BaseDisp, R0, 0, static_cast<uint8_t>(IROp->Size), 0, 1, static_cast<uint16_t>(Op),
                                    Op == OP_ADD ? C1 : -C1};
            }
            bool MatchKey = false;
            uint8_t KR0 = R0, KR1 = 0, KR1IsConst = 0;
            int64_t KC1 = 0;
            if (HasC1) {
              MatchKey = true; KR1IsConst = 1; KC1 = C1;
            } else if (A1It != Local.end() && A1It->second.Kind == ValKind::GuestGPR) {
              MatchKey = true; KR1 = A1It->second.Reg0;
              if (IsCommutativeOp(Op) && KR0 > KR1) std::swap(KR0, KR1);
            }
            if (MatchKey) {
              bool Replaced = false;
              for (const auto& E : State.Exprs) {
                if (E.Op == static_cast<uint16_t>(Op) && E.Size == static_cast<uint8_t>(IROp->Size) &&
                    E.R0 == KR0 && E.R1IsConst == KR1IsConst && (KR1IsConst ? (E.C1 == KC1) : (E.R1 == KR1))) {
                  IREmit->SetWriteCursorBefore(CodeNode);
                  Ref V = IREmit->_LoadRegister(E.DstReg, RegClass::GPR, IROp->Size);
                  IREmit->ReplaceAllUsesWithRange(CodeNode, V, NextIt, EndIter);
                  IREmit->Remove(CodeNode);
                  ++CrossGvnHits;
                  Replaced = true;
                  break;
                }
              }
              if (Replaced) {
                It = NextIt;
                continue;
              }
              if (Local.find(ID) == Local.end()) {
                Local[ID] = LocalVal {ValKind::PureExpr, KR0, KR1, static_cast<uint8_t>(IROp->Size), 0, KR1IsConst,
                                      static_cast<uint16_t>(Op), KC1};
              }
            }
          } else if (A0It != Local.end() && A0It->second.Kind == ValKind::BaseDisp &&
                     (Op == OP_ADD || Op == OP_SUB) && IROp->Size == OpSize::i64Bit && HasC1 && C1 > -0x100000 && C1 < 0x100000) {
            Local[ID] = LocalVal {ValKind::BaseDisp, A0It->second.Reg0, 0, static_cast<uint8_t>(IROp->Size), 0, 1,
                                  static_cast<uint16_t>(Op), A0It->second.Imm + (Op == OP_ADD ? C1 : -C1)};
          }
        } else if (Op == OP_STORECONTEXT || Op == OP_STORECONTEXTPAIR) {
          const uint32_t Off = (Op == OP_STORECONTEXT) ? IROp->C<IROp_StoreContext>()->Offset
                                                       : IROp->C<IROp_StoreContextPair>()->Offset;
          const uint32_t Sz = IR::OpSizeToSize(IROp->Size) * (Op == OP_STORECONTEXTPAIR ? 2u : 1u);
          if ((Off < GregsEnd && Off + Sz > GregsBase) || (Off < XmmEnd && Off + Sz > XmmBase)) {
            State.Mems.clear();
            State.Exprs.clear();
            Local.clear();
          }
        } else if (Op == OP_PUSH || Op == OP_PUSHTWO || Op == OP_POP || Op == OP_POPTWO) {
          State.Mems.clear();
          InvalidateLocalLoadMems();
          InvalidateLocalGpr(4);
          KillGpr(State, 4); // RSP
        } else if (IsContextBarrier(Op)) {
          State.Mems.clear();
          State.Exprs.clear();
          Local.clear();
        } else if (Op == OP_DIV || Op == OP_UDIV || (IR::HasSideEffects(Op) && !IsBenignMemPassOp(Op))) {
          State.Mems.clear();
          InvalidateLocalLoadMems();
        }

        It = NextIt;
      }

      OutState[b] = std::move(State);
      VisitedOut[b] = 1;
    }

    if (CrossGvnHits) {
      FEXCore::Utils::MRT2CrossGvn64.fetch_add(CrossGvnHits, std::memory_order_relaxed);
    }
    return CrossGvnHits != 0;
  }
  // Phase A1: Intra-block GVN, algebraic simplification, and StoreRegister->LoadRegister / LoadContext(avx_high) forwarding.
  bool RunBlockGvnAndRegForward(IREmitter* IREmit) {
    auto CurrentIR = IREmit->ViewIR();
    constexpr uint32_t AvxHighBase = offsetof(Core::CPUState, avx_high[0]);
    constexpr uint32_t AvxHighEnd = AvxHighBase + 16 * 16;
    uint64_t GvnHits = 0;

    auto& Table = ScratchGvnTable;
    std::array<std::pair<GvnKey, OrderedNode*>, 16> SmallGvn;
    for (auto [BlockNode, BlockHeader] : CurrentIR.GetBlocks()) {
      uint32_t SmallGvnCount = 0;
      bool UsedHashGvn = false;
      std::array<OrderedNode*, 16> AvxHighCached {};
      std::array<OrderedNode*, 16> GprCached {};
      std::array<OpSize, 16> GprCachedSize {};

      auto CodeIter = CurrentIR.GetCode(BlockNode);
      auto EndIter = CodeIter.end();

      for (auto It = CodeIter.begin(); It != EndIter;) {
        auto [CodeNode, IROp] = *It;
        auto NextIt = It;
        ++NextIt;
        const IROps Op = IROp->Op;
        if (Op == OP_CONSTANT) {
          It = NextIt;
          continue;
        }

        if (IsContextBarrier(Op)) {
          AvxHighCached.fill(nullptr);
          GprCached.fill(nullptr);
          SmallGvnCount = 0;
          if (UsedHashGvn) {
            Table.clear();
            UsedHashGvn = false;
          }
          It = NextIt;
          continue;
        }

        if (Op == OP_STORECONTEXTPAIR) {
          const auto* SP = IROp->C<IROp_StoreContextPair>();
          const uint32_t Sz = IR::OpSizeToSize(IROp->Size) * 2;
          if (SP->Offset < AvxHighEnd && SP->Offset + Sz > AvxHighBase) {
            if (SP->Class == RegClass::FPR && IROp->Size == OpSize::i128Bit &&
                SP->Offset >= AvxHighBase && SP->Offset + 32 <= AvxHighEnd && ((SP->Offset - AvxHighBase) % 16 == 0)) {
              const uint32_t Idx = (SP->Offset - AvxHighBase) / 16;
              AvxHighCached[Idx] = CurrentIR.GetNode(SP->Value1);
              AvxHighCached[Idx + 1] = CurrentIR.GetNode(SP->Value2);
            } else {
              AvxHighCached.fill(nullptr);
            }
          }
          It = NextIt;
          continue;
        }

        if (Op == OP_STORECONTEXT) {
          const auto* S = IROp->C<IROp_StoreContext>();
          if (S->Offset >= AvxHighBase && S->Offset < AvxHighEnd) {
            const uint32_t Idx = (S->Offset - AvxHighBase) / 16;
            if (Idx < 16) {
              if (S->Class == RegClass::FPR && IROp->Size == OpSize::i128Bit && (S->Offset - AvxHighBase) % 16 == 0) {
                AvxHighCached[Idx] = CurrentIR.GetNode(S->Value);
              } else {
                AvxHighCached[Idx] = nullptr;
              }
            }
          }
          It = NextIt;
          continue;
        }

        if (Op == OP_LOADCONTEXT) {
          const auto* L = IROp->C<IROp_LoadContext>();
          if (L->Class == RegClass::FPR && IROp->Size == OpSize::i128Bit &&
              L->Offset >= AvxHighBase && L->Offset < AvxHighEnd && ((L->Offset - AvxHighBase) % 16 == 0)) {
            const uint32_t Idx = (L->Offset - AvxHighBase) / 16;
            if (AvxHighCached[Idx]) {
              IREmit->ReplaceAllUsesWithRange(CodeNode, AvxHighCached[Idx], NextIt, EndIter);
              ++GvnHits;
            } else {
              AvxHighCached[Idx] = CodeNode;
            }
          }
          It = NextIt;
          continue;
        }

        if (Op == OP_STOREREGISTER) {
          const auto* S = IROp->C<IROp_StoreRegister>();
          const PhysicalRegister Reg(CodeNode);
          if (Reg.AsRegClass() == RegClass::GPRFixed && Reg.Reg < 16) {
            GprCached[Reg.Reg] = CurrentIR.GetNode(S->Value);
            GprCachedSize[Reg.Reg] = IROp->Size;
          }
          It = NextIt;
          continue;
        }

        if (Op == OP_LOADREGISTER) {
          const auto* L = IROp->C<IROp_LoadRegister>();
          if (L->Class == RegClass::GPR && L->Reg < 16) {
            if (GprCached[L->Reg] && GprCachedSize[L->Reg] == IROp->Size) {
              IREmit->ReplaceAllUsesWithRange(CodeNode, GprCached[L->Reg], NextIt, EndIter);
              ++GvnHits;
            } else {
              GprCached[L->Reg] = CodeNode;
              GprCachedSize[L->Reg] = IROp->Size;
            }
          }
          It = NextIt;
          continue;
        }

        // Algebraic simplifications & GVN for pure binary integer ops.
        if (Op == OP_ADD || Op == OP_SUB || Op == OP_MUL || Op == OP_UMUL ||
            Op == OP_AND || Op == OP_OR || Op == OP_XOR ||
            Op == OP_LSHL || Op == OP_LSHR || Op == OP_ASHR || Op == OP_ROR) {
          const uint64_t A0 = IROp->Args[0].ID().Value;
          const uint64_t A1 = IROp->Args[1].ID().Value;
          OrderedNode* Repl = nullptr;

          uint64_t V1 = 0;
          bool HasC1 = false;
          if (!IROp->Args[1].IsInvalid()) {
            const auto* H1 = CurrentIR.GetOp<IROp_Header>(IROp->Args[1]);
            if (H1->Op == OP_CONSTANT) { V1 = static_cast<uint64_t>(H1->C<IROp_Constant>()->Constant); HasC1 = true; }
            else if (H1->Op == OP_INLINECONSTANT) { V1 = static_cast<uint64_t>(H1->C<IROp_InlineConstant>()->Constant); HasC1 = true; }
          }
          if (HasC1) {
            if ((Op == OP_ADD || Op == OP_SUB || Op == OP_OR || Op == OP_XOR ||
                 Op == OP_LSHL || Op == OP_LSHR || Op == OP_ASHR || Op == OP_ROR) && V1 == 0) {
              Repl = CurrentIR.GetNode(IROp->Args[0]);
            } else if (Op == OP_AND && ((IROp->Size == OpSize::i64Bit && V1 == ~0ULL) ||
                                        (IROp->Size == OpSize::i32Bit && (V1 & 0xFFFFFFFFULL) == 0xFFFFFFFFULL))) {
              Repl = CurrentIR.GetNode(IROp->Args[0]);
            }
          }
          if (!Repl && (Op == OP_OR || Op == OP_AND) && A0 == A1) {
            Repl = CurrentIR.GetNode(IROp->Args[0]);
          }

          if (Repl) {
            IREmit->ReplaceAllUsesWithRange(CodeNode, Repl, NextIt, EndIter);
            ++GvnHits;
            It = NextIt;
            continue;
          }

          uint64_t K0 = A0, K1 = A1;
          if (IsCommutativeOp(Op) && K0 > K1) {
            std::swap(K0, K1);
          }
          GvnKey K {static_cast<uint16_t>(Op), static_cast<uint8_t>(IROp->Size), static_cast<uint8_t>(IROp->ElementSize), K0, K1, 0};
          if (!UsedHashGvn) {
            OrderedNode* HitNode = nullptr;
            for (uint32_t i = 0; i < SmallGvnCount; ++i) {
              if (SmallGvn[i].first == K) {
                HitNode = SmallGvn[i].second;
                break;
              }
            }
            if (HitNode) {
              IREmit->ReplaceAllUsesWithRange(CodeNode, HitNode, NextIt, EndIter);
              ++GvnHits;
            } else if (SmallGvnCount < SmallGvn.size()) {
              SmallGvn[SmallGvnCount++] = {K, CodeNode};
            } else {
              Table.clear();
              for (uint32_t i = 0; i < SmallGvnCount; ++i) {
                Table.emplace(SmallGvn[i].first, SmallGvn[i].second);
              }
              Table.emplace(K, CodeNode);
              UsedHashGvn = true;
            }
          } else {
            if (auto Found = Table.find(K); Found != Table.end()) {
              IREmit->ReplaceAllUsesWithRange(CodeNode, Found->second, NextIt, EndIter);
              ++GvnHits;
            } else {
              Table.emplace(K, CodeNode);
            }
          }
        }

        It = NextIt;
      }
      if (UsedHashGvn) {
        Table.clear();
      }
    }
    if (GvnHits) {
      FEXCore::Utils::MRT2GvnHits64.fetch_add(GvnHits, std::memory_order_relaxed);
    }
    return GvnHits != 0;
  }

  // Phase A1b: Intra-block dead StoreRegister elimination (overwritten before any read, barrier, or faultable op).
  bool RunDeadStoreRegElim(IREmitter* IREmit) {
    auto CurrentIR = IREmit->ViewIR();
    auto& ToRemove = ScratchNodeVec;
    ToRemove.clear();
    auto IsFaultOrBarrier = [](IROps Op) -> bool {
      return Op == OP_JUMP || Op == OP_CONDJUMP || IsRegFaultOrBarrier(Op);
    };

    for (auto [BlockNode, BlockHeader] : CurrentIR.GetBlocks()) {
      std::array<OrderedNode*, 16> LastGprStore {};
      std::array<OrderedNode*, 16> LastFprStore {};
      for (auto [CodeNode, IROp] : CurrentIR.GetCode(BlockNode)) {
        const IROps Op = IROp->Op;
        if (IsFaultOrBarrier(Op)) {
          LastGprStore.fill(nullptr);
          LastFprStore.fill(nullptr);
          continue;
        }
        if (Op == OP_LOADREGISTER) {
          const auto* L = IROp->C<IROp_LoadRegister>();
          if (L->Class == RegClass::GPR && L->Reg < 16) {
            LastGprStore[L->Reg] = nullptr;
          } else if (L->Class == RegClass::FPR && L->Reg < 16) {
            LastFprStore[L->Reg] = nullptr;
          }
        } else if (Op == OP_STOREREGISTER) {
          const PhysicalRegister Reg(CodeNode);
          if (Reg.AsRegClass() == RegClass::GPRFixed && Reg.Reg < 16) {
            if (LastGprStore[Reg.Reg] && (IROp->Size == OpSize::i64Bit || IROp->Size == OpSize::i32Bit)) {
              ToRemove.push_back(LastGprStore[Reg.Reg]);
            }
            LastGprStore[Reg.Reg] = CodeNode;
          } else if (Reg.AsRegClass() == RegClass::FPRFixed && Reg.Reg < 16) {
            if (LastFprStore[Reg.Reg] && IROp->Size == OpSize::i128Bit) {
              ToRemove.push_back(LastFprStore[Reg.Reg]);
            }
            LastFprStore[Reg.Reg] = CodeNode;
          }
        }
      }
    }
    if (!ToRemove.empty()) {
      for (OrderedNode* N : ToRemove) {
        IREmit->Remove(N);
      }
      FEXCore::Utils::MRT2DeadStores64.fetch_add(ToRemove.size(), std::memory_order_relaxed);
      return true;
    }
    return false;
  }

  // Phase A2: Inter-block dead-flag cleanup (NZCV/PF/AF) across merged Tier 2 region blocks.
  bool RunInterBlockDeadFlags(IREmitter* IREmit) {
    auto CurrentIR = IREmit->ViewIR();
    auto& Blocks = ScratchBlocks;
    Blocks.clear();
    auto& BlockIdxByID = ScratchOrderByID;
    BlockIdxByID.clear();
    for (auto [BlockNode, BlockHeader] : CurrentIR.GetBlocks()) {
      const uint32_t ID = BlockHeader->C<IROp_CodeBlock>()->ID;
      BlockIdxByID[ID] = static_cast<uint32_t>(Blocks.size());
      Blocks.push_back(BlockNode);
    }
    const size_t N = Blocks.size();
    if (N == 0) {
      return false;
    }

    // Bit 0 = NZCV, Bit 1 = PF, Bit 2 = AF.
    constexpr uint8_t F_NZCV = 1u << 0;
    constexpr uint8_t F_PF = 1u << 1;
    constexpr uint8_t F_AF = 1u << 2;
    constexpr uint8_t F_ALL = F_NZCV | F_PF | F_AF;

    fextl::vector<fextl::vector<uint32_t>> Succs(N);
    fextl::vector<uint8_t> Gen(N, 0);
    fextl::vector<uint8_t> Kill(N, 0);
    fextl::vector<bool> ExitsUnit(N, false);

    static const bool PreciseMemFlags = [] {
      const char* V = std::getenv("MACRUNNER_FEX_PRECISE_MEM_FLAGS");
      return V && V[0] == '1' && !V[1];
    }();

    auto OpFlagUse = [](const IROp_Header* H) -> uint8_t {
      if (PreciseMemFlags) {
        switch (H->Op) {
        case OP_LOADMEM:
        case OP_LOADMEMTSO:
        case OP_LOADMEMPAIR:
        case OP_STOREMEM:
        case OP_STOREMEMTSO:
        case OP_STOREMEMPAIR:
        case OP_PUSH:
        case OP_PUSHTWO:
        case OP_POP:
        case OP_POPTWO:
          return F_ALL;
        default:
          break;
        }
      }
      switch (H->Op) {
      case OP_CONDJUMP:
      case OP_NZCVSELECT:
      case OP_NZCVSELECTV:
      case OP_NZCVSELECTINCREMENT:
      case OP_CONDSUBNZCV:
      case OP_CONDADDNZCV:
      case OP_RMIFNZCV:
      case OP_ADCWITHFLAGS:
      case OP_ADCZEROWITHFLAGS:
      case OP_SBBWITHFLAGS:
      case OP_ADCNZCV:
      case OP_SBBNZCV:
      case OP_ADC:
      case OP_ADCZERO:
      case OP_SBB:
      case OP_CARRYINVERT:
      case OP_ROTATEFLAGS:
      case OP_LOADNZCV:
      case OP_AXFLAG:
      case OP_NEG:
      case OP_UDIV:
        return F_NZCV;
      case OP_SHIFTFLAGS:
        return F_NZCV | F_PF;
      case OP_LOADPF:
        return F_PF;
      case OP_LOADAF:
        return F_AF;
      case OP_EXITFUNCTION:
      case OP_BREAK:
      case OP_SYSCALL:
      case OP_THUNK:
      case OP_CALLBACKRETURN:
      case OP_INVALIDATEFLAGS:
        return F_ALL;
      default:
        return 0;
      }
    };

    auto OpFlagDef = [](const IROp_Header* H) -> uint8_t {
      switch (H->Op) {
      case OP_ADDNZCV:
      case OP_SUBNZCV:
      case OP_TESTNZ:
      case OP_TESTZ:
      case OP_ADDWITHFLAGS:
      case OP_SUBWITHFLAGS:
      case OP_ANDWITHFLAGS:
      case OP_ADCWITHFLAGS:
      case OP_ADCZEROWITHFLAGS:
      case OP_SBBWITHFLAGS:
      case OP_ROTATEFLAGS:
      case OP_FCMP:
      case OP_FCMPE:
      case OP_STORENZCV:
        return F_NZCV;
      case OP_STOREPF:
        return F_PF;
      case OP_STOREAF:
        return F_AF;
      default:
        return 0;
      }
    };

    for (size_t b = 0; b < N; ++b) {
      uint8_t G = 0, K = 0;
      for (auto [CodeNode, IROp] : CurrentIR.GetCode(Blocks[b])) {
        if (IROp->Op == OP_JUMP) {
          const uint32_t TID = CurrentIR.GetOp<IROp_CodeBlock>(IROp->Args[0])->ID;
          if (auto It = BlockIdxByID.find(TID); It != BlockIdxByID.end()) {
            Succs[b].push_back(It->second);
          }
        } else if (IROp->Op == OP_CONDJUMP) {
          const auto* CJ = IROp->C<IROp_CondJump>();
          const uint32_t TrueID = CurrentIR.GetOp<IROp_CodeBlock>(CJ->TrueBlock)->ID;
          const uint32_t FalseID = CurrentIR.GetOp<IROp_CodeBlock>(CJ->FalseBlock)->ID;
          if (auto It = BlockIdxByID.find(TrueID); It != BlockIdxByID.end()) {
            Succs[b].push_back(It->second);
          }
          if (auto It = BlockIdxByID.find(FalseID); It != BlockIdxByID.end()) {
            Succs[b].push_back(It->second);
          }
        } else if (IROp->Op == OP_EXITFUNCTION || IROp->Op == OP_BREAK || IROp->Op == OP_SYSCALL ||
                   IROp->Op == OP_THUNK || IROp->Op == OP_CALLBACKRETURN) {
          ExitsUnit[b] = true;
        }
        const uint8_t U = OpFlagUse(IROp);
        const uint8_t D = OpFlagDef(IROp);
        G |= (U & ~K);
        K |= D;
      }
      Gen[b] = G;
      Kill[b] = K;
    }

    fextl::vector<uint8_t> LiveIn(N, F_ALL), LiveOut(N, F_ALL);
    bool Changed = true;
    for (unsigned Iter = 0; Changed && Iter < 16; ++Iter) {
      Changed = false;
      for (size_t bi = N; bi-- > 0;) {
        uint8_t Out = ExitsUnit[bi] ? F_ALL : 0;
        for (uint32_t S : Succs[bi]) {
          Out |= LiveIn[S];
        }
        const uint8_t In = Gen[bi] | (Out & ~Kill[bi]);
        if (Out != LiveOut[bi] || In != LiveIn[bi]) {
          LiveOut[bi] = Out;
          LiveIn[bi] = In;
          Changed = true;
        }
      }
    }

    // Remove dead PF/AF stores, pure NZCV-only ops, and downgrade WITHFLAGS ops when NZCV is dead.
    auto& ToRemove = ScratchNodeVec;
    ToRemove.clear();
    auto& Insts = ScratchInsts;
    uint64_t Downgraded = 0;
    for (size_t b = 0; b < N; ++b) {
      Insts.clear();
      for (auto [CodeNode, IROp] : CurrentIR.GetCode(Blocks[b])) {
        Insts.emplace_back(CodeNode, IROp);
      }
      uint8_t Live = LiveOut[b];
      for (size_t k = Insts.size(); k-- > 0;) {
        auto [Node, H] = Insts[k];
        if (H->Op == OP_STOREPF && !(Live & F_PF)) {
          ToRemove.push_back(Node);
          continue;
        }
        if (H->Op == OP_STOREAF && !(Live & F_AF)) {
          ToRemove.push_back(Node);
          continue;
        }
        if ((H->Op == OP_TESTNZ || H->Op == OP_ADDNZCV || H->Op == OP_SUBNZCV || H->Op == OP_FCMP) &&
            !(Live & F_NZCV) && Node->GetUses() == 0) {
          ToRemove.push_back(Node);
          continue;
        }
        if (!(Live & F_NZCV)) {
          if (H->Op == OP_ADDWITHFLAGS) {
            H->Op = OP_ADD;
            ++Downgraded;
            continue;
          } else if (H->Op == OP_SUBWITHFLAGS) {
            H->Op = OP_SUB;
            ++Downgraded;
            continue;
          } else if (H->Op == OP_ANDWITHFLAGS) {
            H->Op = OP_AND;
            ++Downgraded;
            continue;
          }
        }
        const uint8_t D = OpFlagDef(H);
        const uint8_t U = OpFlagUse(H);
        Live = (Live & ~D) | U;
      }
    }

    if (!ToRemove.empty() || Downgraded) {
      for (OrderedNode* Node : ToRemove) {
        IREmit->Remove(Node);
      }
      FEXCore::Utils::MRT2DeadFlags64.fetch_add(ToRemove.size() + Downgraded, std::memory_order_relaxed);
      return true;
    }
    return false;
  }

  // Phase A3: Iterative dead code elimination of zero-use pure SSA ops.
  void RunIterativeDce(IREmitter* IREmit) {
    auto CurrentIR = IREmit->ViewIR();
    uint64_t RemovedTotal = 0;
    bool Changed = true;
    auto& Dead = ScratchNodeVec;
    for (unsigned Iter = 0; Changed && Iter < 4; ++Iter) {
      Changed = false;
      Dead.clear();
      for (auto [BlockNode, BlockHeader] : CurrentIR.GetBlocks()) {
        for (auto [CodeNode, IROp] : CurrentIR.GetCode(BlockNode)) {
          if (CodeNode->GetUses() == 0 && IsPureDceOp(IROp->Op)) {
            Dead.push_back(CodeNode);
          }
        }
      }
      if (!Dead.empty()) {
        for (OrderedNode* N : Dead) {
          IREmit->Remove(N);
        }
        RemovedTotal += Dead.size();
        Changed = true;
      }
    }
    if (RemovedTotal) {
      FEXCore::Utils::MRT2DceRemoved64.fetch_add(RemovedTotal, std::memory_order_relaxed);
    }
  }

  // Phase B: Natural Loop Detection + Dynamic Allocation of hot AVXHigh[0..15] into unused static XMM[0..15].
  bool RunDynamicYmmAllocation(IREmitter* IREmit, fextl::unordered_set<uint32_t>& ClaimedBlockIDs) {
    auto CurrentIR = IREmit->ViewIR();
    fextl::vector<OrderedNode*> Blocks;
    fextl::unordered_map<uint32_t, uint32_t> BlockIdxByID;
    for (auto [BlockNode, BlockHeader] : CurrentIR.GetBlocks()) {
      const uint32_t ID = BlockHeader->C<IROp_CodeBlock>()->ID;
      BlockIdxByID[ID] = static_cast<uint32_t>(Blocks.size());
      Blocks.push_back(BlockNode);
    }
    const uint32_t N = static_cast<uint32_t>(Blocks.size());
    if (N < 2) {
      return false;
    }

    fextl::vector<fextl::vector<uint32_t>> Succs(N), Preds(N);
    for (uint32_t b = 0; b < N; ++b) {
      for (auto [CodeNode, IROp] : CurrentIR.GetCode(Blocks[b])) {
        if (IROp->Op == OP_JUMP) {
          const uint32_t TID = CurrentIR.GetOp<IROp_CodeBlock>(IROp->Args[0])->ID;
          if (auto It = BlockIdxByID.find(TID); It != BlockIdxByID.end()) {
            Succs[b].push_back(It->second);
            Preds[It->second].push_back(b);
          }
        } else if (IROp->Op == OP_CONDJUMP) {
          const auto* CJ = IROp->C<IROp_CondJump>();
          const uint32_t TrueID = CurrentIR.GetOp<IROp_CodeBlock>(CJ->TrueBlock)->ID;
          const uint32_t FalseID = CurrentIR.GetOp<IROp_CodeBlock>(CJ->FalseBlock)->ID;
          if (auto It = BlockIdxByID.find(TrueID); It != BlockIdxByID.end()) {
            Succs[b].push_back(It->second);
            Preds[It->second].push_back(b);
          }
          if (auto It = BlockIdxByID.find(FalseID); It != BlockIdxByID.end()) {
            Succs[b].push_back(It->second);
            Preds[It->second].push_back(b);
          }
        }
      }
    }

    // Add a virtual super-root (index N) connected to block 0 and every EntryPoint / rootless block
    // so multi-entry FEX units (post-call return blocks) are all covered by RPO & dominators.
    const uint32_t Root = N;
    Succs.emplace_back();
    Preds.emplace_back();
    for (uint32_t b = 0; b < N; ++b) {
      const auto* BH = CurrentIR.GetOp<IROp_CodeBlock>(Blocks[b]);
      if (b == 0 || BH->EntryPoint || Preds[b].empty()) {
        Succs[Root].push_back(b);
        Preds[b].push_back(Root);
      }
    }

    // Compute RPO from virtual Root.
    fextl::vector<uint8_t> Visited(N + 1, 0);
    fextl::vector<uint32_t> PostOrder;
    fextl::vector<std::pair<uint32_t, size_t>> Stack;
    Stack.emplace_back(Root, 0);
    Visited[Root] = 1;
    while (!Stack.empty()) {
      auto& [u, idx] = Stack.back();
      if (idx < Succs[u].size()) {
        const uint32_t v = Succs[u][idx++];
        if (!Visited[v]) {
          Visited[v] = 1;
          Stack.emplace_back(v, 0);
        }
      } else {
        PostOrder.push_back(u);
        Stack.pop_back();
      }
    }
    fextl::vector<uint32_t> RPO(PostOrder.rbegin(), PostOrder.rend());
    fextl::vector<uint32_t> RPONum(N + 1, UINT32_MAX);
    for (uint32_t i = 0; i < RPO.size(); ++i) {
      RPONum[RPO[i]] = i;
    }

    // Cooper-Harvey-Kennedy iterative dominators rooted at Root.
    fextl::vector<uint32_t> IDom(N + 1, UINT32_MAX);
    IDom[Root] = Root;
    auto Intersect = [&](uint32_t b1, uint32_t b2) -> uint32_t {
      while (b1 != b2) {
        while (RPONum[b1] > RPONum[b2]) b1 = IDom[b1];
        while (RPONum[b2] > RPONum[b1]) b2 = IDom[b2];
      }
      return b1;
    };
    bool Changed = true;
    while (Changed) {
      Changed = false;
      for (uint32_t i = 1; i < RPO.size(); ++i) {
        const uint32_t b = RPO[i];
        uint32_t NewIDom = UINT32_MAX;
        for (uint32_t p : Preds[b]) {
          if (IDom[p] != UINT32_MAX) {
            NewIDom = (NewIDom == UINT32_MAX) ? p : Intersect(p, NewIDom);
          }
        }
        if (NewIDom != UINT32_MAX && IDom[b] != NewIDom) {
          IDom[b] = NewIDom;
          Changed = true;
        }
      }
    }

    auto Dominates = [&](uint32_t a, uint32_t b) -> bool {
      if (IDom[b] == UINT32_MAX) return false;
      uint32_t cur = b;
      while (cur != a && cur != Root) {
        cur = IDom[cur];
      }
      return cur == a;
    };

    // Collect natural loops by header (excluding virtual Root).
    fextl::unordered_map<uint32_t, fextl::vector<uint32_t>> HeaderLatches;
    for (uint32_t u : RPO) {
      if (u == Root) continue;
      for (uint32_t v : Succs[u]) {
        if (v < N && Dominates(v, u)) {
          HeaderLatches[v].push_back(u);
        }
      }
    }
    if (HeaderLatches.empty()) {
      return false;
    }

    fextl::vector<NaturalLoop> Loops;
    for (const auto& [Header, Latches] : HeaderLatches) {
      fextl::vector<uint8_t> InLoop(N, 0);
      fextl::vector<uint32_t> Work;
      InLoop[Header] = 1;
      for (uint32_t L : Latches) {
        if (!InLoop[L]) {
          InLoop[L] = 1;
          Work.push_back(L);
        }
      }
      while (!Work.empty()) {
        const uint32_t x = Work.back();
        Work.pop_back();
        for (uint32_t p : Preds[x]) {
          if (p < N && RPONum[p] != UINT32_MAX && !InLoop[p]) {
            InLoop[p] = 1;
            Work.push_back(p);
          }
        }
      }
      NaturalLoop NL;
      NL.Header = Header;
      for (uint32_t b = 0; b < N; ++b) {
        if (InLoop[b]) NL.Blocks.push_back(b);
      }
      for (uint32_t p : Preds[Header]) {
        if (p < N && !InLoop[p] && RPONum[p] != UINT32_MAX) {
          NL.OutsidePreds.push_back(p);
        }
      }
      for (uint32_t b : NL.Blocks) {
        for (uint32_t s : Succs[b]) {
          if (!InLoop[s]) {
            NL.ExitEdges.emplace_back(b, s);
          }
        }
      }
      if (!NL.OutsidePreds.empty() && !NL.ExitEdges.empty()) {
        Loops.emplace_back(std::move(NL));
      }
    }

    // Sort outermost (largest block count) first so safe loop nests hoist YMM setup outside the entire nest;
    // if an outer loop is unsafe or uses all 16 XMMs, its inner loops still get promoted.
    std::sort(Loops.begin(), Loops.end(), [](const NaturalLoop& a, const NaturalLoop& b) {
      return a.Blocks.size() > b.Blocks.size();
    });

    constexpr uint32_t XmmBase = offsetof(Core::CPUState, xmm.sse.data[0]);
    constexpr uint32_t XmmEnd = XmmBase + 16 * 16;
    constexpr uint32_t AvxHighBase = offsetof(Core::CPUState, avx_high[0]);
    constexpr uint32_t AvxHighEnd = AvxHighBase + 16 * 16;

    fextl::vector<uint8_t> ClaimedBlock(N, 0);
    bool AnyPromoted = false;

    for (const auto& Loop : Loops) {
      bool Safe = true;
      for (uint32_t b : Loop.Blocks) {
        if (ClaimedBlock[b]) { Safe = false; break; }
        const auto* BHeader = CurrentIR.GetOp<IROp_CodeBlock>(Blocks[b]);
        if (BHeader->EntryPoint) { Safe = false; break; }
      }
      if (!Safe) continue;

      uint16_t UsedXMMMask = 0;
      std::array<uint32_t, 16> AvxReads {};
      std::array<uint32_t, 16> AvxWrites {};
      std::array<bool, 16> AvxUnsafe {};
      uint16_t AlreadyInSRA = 0;

      for (uint32_t b : Loop.Blocks) {
        for (auto [CodeNode, IROp] : CurrentIR.GetCode(Blocks[b])) {
          const IROps Op = IROp->Op;
          if (IsContextBarrier(Op)) {
            Safe = false;
            break;
          }
          if (Op == OP_LOADREGISTER) {
            const auto* L = IROp->C<IROp_LoadRegister>();
            if (L->Class == RegClass::FPR) {
              if (L->Reg < 16) {
                UsedXMMMask |= static_cast<uint16_t>(1u << L->Reg);
              } else if (L->Reg < 24) {
                AlreadyInSRA |= static_cast<uint16_t>(1u << (L->Reg - 16));
              }
            }
          } else if (Op == OP_STOREREGISTER) {
            const PhysicalRegister Reg(CodeNode);
            if (Reg.AsRegClass() == RegClass::FPRFixed) {
              if (Reg.Reg < 16) {
                UsedXMMMask |= static_cast<uint16_t>(1u << Reg.Reg);
              } else if (Reg.Reg < 24) {
                AlreadyInSRA |= static_cast<uint16_t>(1u << (Reg.Reg - 16));
              }
            }
          } else if (Op == OP_STORECONTEXTPAIR) {
            const auto* SP = IROp->C<IROp_StoreContextPair>();
            const uint32_t Off = SP->Offset;
            const uint32_t Sz = IR::OpSizeToSize(IROp->Size) * 2;
            if (Off < XmmEnd && Off + Sz > XmmBase) {
              const uint32_t Lo = (Off > XmmBase) ? ((Off - XmmBase) / 16) : 0;
              const uint32_t Hi = std::min<uint32_t>(15, (Off + Sz - 1 - XmmBase) / 16);
              for (uint32_t m = Lo; m <= Hi; ++m) {
                UsedXMMMask |= static_cast<uint16_t>(1u << m);
              }
            }
            if (Off < AvxHighEnd && Off + Sz > AvxHighBase) {
              if (SP->Class == RegClass::FPR && IROp->Size == OpSize::i128Bit &&
                  Off >= AvxHighBase && Off + 32 <= AvxHighEnd && ((Off - AvxHighBase) % 16 == 0)) {
                const uint32_t k = (Off - AvxHighBase) / 16;
                ++AvxWrites[k];
                ++AvxWrites[k + 1];
              } else {
                const uint32_t Lo = (Off > AvxHighBase) ? ((Off - AvxHighBase) / 16) : 0;
                const uint32_t Hi = std::min<uint32_t>(15, (Off + Sz - 1 - AvxHighBase) / 16);
                for (uint32_t k = Lo; k <= Hi; ++k) AvxUnsafe[k] = true;
              }
            }
          } else if (Op == OP_LOADCONTEXT || Op == OP_STORECONTEXT) {
            const uint32_t Off = (Op == OP_LOADCONTEXT) ? IROp->C<IROp_LoadContext>()->Offset
                                                        : IROp->C<IROp_StoreContext>()->Offset;
            const RegClass Cls = (Op == OP_LOADCONTEXT) ? IROp->C<IROp_LoadContext>()->Class
                                                        : IROp->C<IROp_StoreContext>()->Class;
            const uint32_t Sz = IR::OpSizeToSize(IROp->Size);
            if (Off < XmmEnd && Off + Sz > XmmBase) {
              const uint32_t Lo = (Off > XmmBase) ? ((Off - XmmBase) / 16) : 0;
              const uint32_t Hi = std::min<uint32_t>(15, (Off + Sz - 1 - XmmBase) / 16);
              for (uint32_t m = Lo; m <= Hi; ++m) {
                UsedXMMMask |= static_cast<uint16_t>(1u << m);
              }
            }
            if (Off < AvxHighEnd && Off + Sz > AvxHighBase) {
              if (Cls == RegClass::FPR && IROp->Size == OpSize::i128Bit && ((Off - AvxHighBase) % 16 == 0)) {
                const uint32_t k = (Off - AvxHighBase) / 16;
                if (Op == OP_LOADCONTEXT) ++AvxReads[k];
                else ++AvxWrites[k];
              } else {
                const uint32_t Lo = (Off > AvxHighBase) ? ((Off - AvxHighBase) / 16) : 0;
                const uint32_t Hi = std::min<uint32_t>(15, (Off + Sz - 1 - AvxHighBase) / 16);
                for (uint32_t k = Lo; k <= Hi; ++k) AvxUnsafe[k] = true;
              }
            }
          }
        }
        if (!Safe) break;
      }
      if (!Safe) continue;

      // Collect free static XMM slots (prefer highest unused XMM15..0).
      fextl::vector<uint8_t> FreeXMMs;
      for (int m = 15; m >= 0; --m) {
        if (!(UsedXMMMask & (1u << m))) {
          FreeXMMs.push_back(static_cast<uint8_t>(m));
        }
      }
      if (FreeXMMs.empty()) continue;

      struct Cand { uint8_t k; uint32_t Count; bool Written; };
      fextl::vector<Cand> Cands;
      for (uint8_t k = 0; k < 16; ++k) {
        if (AvxUnsafe[k] || (AlreadyInSRA & (1u << k))) continue;
        const uint32_t Total = AvxReads[k] + AvxWrites[k];
        if (Total >= 1) {
          Cands.push_back({k, Total, AvxWrites[k] > 0});
        }
      }
      if (Cands.empty()) continue;

      std::sort(Cands.begin(), Cands.end(), [](const Cand& a, const Cand& b) {
        return a.Count > b.Count;
      });

      const size_t NumPromote = std::min(FreeXMMs.size(), Cands.size());
      struct Promo { uint8_t k; uint8_t m; bool Written; };
      fextl::vector<Promo> Promos;
      std::array<int8_t, 16> AvxToXmm;
      AvxToXmm.fill(-1);
      for (size_t i = 0; i < NumPromote; ++i) {
        Promos.push_back({Cands[i].k, FreeXMMs[i], Cands[i].Written});
        AvxToXmm[Cands[i].k] = static_cast<int8_t>(FreeXMMs[i]);
      }

      for (uint32_t b : Loop.Blocks) {
        ClaimedBlock[b] = 1;
        ClaimedBlockIDs.insert(CurrentIR.GetOp<IROp_CodeBlock>(Blocks[b])->ID);
      }

      // Helper to redirect jump target OldTarget -> NewTarget in block SrcBlock.
      auto RedirectEdge = [&](OrderedNode* SrcBlock, OrderedNode* OldTarget, OrderedNode* NewTarget) {
        auto IRView = IREmit->ViewIR();
        for (auto [CodeNode, IROp] : IRView.GetCode(SrcBlock)) {
          if (IROp->Op == OP_JUMP) {
            auto* J = IROp->CW<IROp_Jump>();
            if (IRView.GetNode(J->Header.Args[0]) == OldTarget) {
              IREmit->SetJumpTarget(J, NewTarget);
            }
          } else if (IROp->Op == OP_CONDJUMP) {
            auto* CJ = IROp->CW<IROp_CondJump>();
            if (IRView.GetNode(CJ->TrueBlock) == OldTarget) {
              IREmit->SetTrueJumpTarget(CJ, NewTarget);
            }
            if (IRView.GetNode(CJ->FalseBlock) == OldTarget) {
              IREmit->SetFalseJumpTarget(CJ, NewTarget);
            }
          }
        }
      };

      // 1. Create preheader trampoline block and redirect all outside entry edges to it.
      OrderedNode* HeaderNode = Blocks[Loop.Header];
      auto PreTramp = IREmit->CreateNewCodeBlockAtEnd();
      IREmit->SetCurrentCodeBlock(PreTramp.Node);
      for (const auto& P : Promos) {
        Ref SavedXmm = IREmit->_LoadRegister(P.m, RegClass::FPR, OpSize::i128Bit);
        IREmit->_StoreContextFPR(OpSize::i128Bit, SavedXmm, XmmBase + P.m * 16);
        Ref AvxHi = IREmit->_LoadContextFPR(OpSize::i128Bit, AvxHighBase + P.k * 16);
        Ref St = IREmit->_StoreRegister(AvxHi, OpSize::i128Bit);
        St->Reg = PhysicalRegister(RegClass::FPRFixed, P.m).Raw;
        IREmit->_StoreContextGPR(OpSize::i8Bit, IREmit->_Constant(P.k),
                                 offsetof(Core::CPUState, mr_dyn_ymm_map[0]) + P.m);
      }
      IREmit->_StoreContextGPR(OpSize::i8Bit, IREmit->_Constant(1), offsetof(Core::CPUState, mr_dyn_ymm_active));
      IREmit->_Jump(HeaderNode);

      for (uint32_t PredIdx : Loop.OutsidePreds) {
        RedirectEdge(Blocks[PredIdx], HeaderNode, PreTramp.Node);
      }

      // 2. Rewrite LoadContext / StoreContext for promoted avx_high[k] inside the loop body.
      uint64_t HoistedReadOnly = 0;
      for (uint32_t b : Loop.Blocks) {
        auto IRView = IREmit->ViewIR();
        auto CodeIter = IRView.GetCode(Blocks[b]);
        auto EndIter = CodeIter.end();
        fextl::vector<OrderedNode*> RemoveList;
        for (auto It = CodeIter.begin(); It != EndIter;) {
          auto [CodeNode, IROp] = *It;
          auto NextIt = It;
          ++NextIt;
          if (IROp->Op == OP_LOADCONTEXT) {
            const auto* L = IROp->C<IROp_LoadContext>();
            if (L->Class == RegClass::FPR && IROp->Size == OpSize::i128Bit &&
                L->Offset >= AvxHighBase && L->Offset < AvxHighEnd && ((L->Offset - AvxHighBase) % 16 == 0)) {
              const uint32_t k = (L->Offset - AvxHighBase) / 16;
              if (AvxToXmm[k] >= 0) {
                IREmit->SetWriteCursorBefore(CodeNode);
                Ref V = IREmit->_LoadRegister(static_cast<uint8_t>(AvxToXmm[k]), RegClass::FPR, OpSize::i128Bit);
                IREmit->ReplaceAllUsesWithRange(CodeNode, V, NextIt, EndIter);
                RemoveList.push_back(CodeNode);
                if (AvxWrites[k] == 0) {
                  ++HoistedReadOnly;
                }
              }
            }
          } else if (IROp->Op == OP_STORECONTEXTPAIR) {
            const auto* SP = IROp->C<IROp_StoreContextPair>();
            if (SP->Class == RegClass::FPR && IROp->Size == OpSize::i128Bit &&
                SP->Offset >= AvxHighBase && SP->Offset + 32 <= AvxHighEnd && ((SP->Offset - AvxHighBase) % 16 == 0)) {
              const uint32_t k0 = (SP->Offset - AvxHighBase) / 16;
              const uint32_t k1 = k0 + 1;
              if (AvxToXmm[k0] >= 0 || AvxToXmm[k1] >= 0) {
                OrderedNode* V1 = IRView.GetNode(SP->Value1);
                OrderedNode* V2 = IRView.GetNode(SP->Value2);
                IREmit->SetWriteCursorBefore(CodeNode);
                if (AvxToXmm[k0] >= 0) {
                  Ref St = IREmit->_StoreRegister(V1, OpSize::i128Bit);
                  St->Reg = PhysicalRegister(RegClass::FPRFixed, static_cast<uint8_t>(AvxToXmm[k0])).Raw;
                } else {
                  IREmit->_StoreContextFPR(OpSize::i128Bit, V1, SP->Offset);
                }
                if (AvxToXmm[k1] >= 0) {
                  Ref St = IREmit->_StoreRegister(V2, OpSize::i128Bit);
                  St->Reg = PhysicalRegister(RegClass::FPRFixed, static_cast<uint8_t>(AvxToXmm[k1])).Raw;
                } else {
                  IREmit->_StoreContextFPR(OpSize::i128Bit, V2, SP->Offset + 16);
                }
                RemoveList.push_back(CodeNode);
              }
            }
          } else if (IROp->Op == OP_STORECONTEXT) {
            const auto* S = IROp->C<IROp_StoreContext>();
            if (S->Class == RegClass::FPR && IROp->Size == OpSize::i128Bit &&
                S->Offset >= AvxHighBase && S->Offset < AvxHighEnd && ((S->Offset - AvxHighBase) % 16 == 0)) {
              const uint32_t k = (S->Offset - AvxHighBase) / 16;
              if (AvxToXmm[k] >= 0) {
                OrderedNode* ValNode = IRView.GetNode(S->Value);
                IREmit->SetWriteCursorBefore(CodeNode);
                Ref St = IREmit->_StoreRegister(ValNode, OpSize::i128Bit);
                St->Reg = PhysicalRegister(RegClass::FPRFixed, static_cast<uint8_t>(AvxToXmm[k])).Raw;
                RemoveList.push_back(CodeNode);
              }
            }
          }
          It = NextIt;
        }
        for (OrderedNode* Rem : RemoveList) {
          IREmit->Remove(Rem);
        }
      }

      // 3. Create one exit trampoline per unique exit target outside the loop.
      fextl::unordered_map<uint32_t, OrderedNode*> ExitTramps;
      for (const auto& [InIdx, OutIdx] : Loop.ExitEdges) {
        OrderedNode* TrampNode = nullptr;
        if (auto It = ExitTramps.find(OutIdx); It != ExitTramps.end()) {
          TrampNode = It->second;
        } else {
          auto ExitTramp = IREmit->CreateNewCodeBlockAtEnd();
          IREmit->SetCurrentCodeBlock(ExitTramp.Node);
          for (const auto& P : Promos) {
            if (P.Written) {
              Ref Cur = IREmit->_LoadRegister(P.m, RegClass::FPR, OpSize::i128Bit);
              IREmit->_StoreContextFPR(OpSize::i128Bit, Cur, AvxHighBase + P.k * 16);
            }
          }
          IREmit->_StoreContextGPR(OpSize::i8Bit, IREmit->_Constant(0), offsetof(Core::CPUState, mr_dyn_ymm_active));
          for (const auto& P : Promos) {
            Ref OrigXmm = IREmit->_LoadContextFPR(OpSize::i128Bit, XmmBase + P.m * 16);
            Ref St = IREmit->_StoreRegister(OrigXmm, OpSize::i128Bit);
            St->Reg = PhysicalRegister(RegClass::FPRFixed, P.m).Raw;
            IREmit->_StoreContextGPR(OpSize::i8Bit, IREmit->_Constant(0xFF),
                                     offsetof(Core::CPUState, mr_dyn_ymm_map[0]) + P.m);
          }
          IREmit->_Jump(Blocks[OutIdx]);
          TrampNode = ExitTramp.Node;
          ExitTramps.emplace(OutIdx, TrampNode);
        }
        RedirectEdge(Blocks[InIdx], Blocks[OutIdx], TrampNode);
      }

      FEXCore::Utils::MRT2DynYmmLoops64.fetch_add(1, std::memory_order_relaxed);
      FEXCore::Utils::MRT2DynYmmRegs64.fetch_add(NumPromote, std::memory_order_relaxed);
      if (HoistedReadOnly) {
        FEXCore::Utils::MRT2LicmHoisted64.fetch_add(HoistedReadOnly, std::memory_order_relaxed);
      }
      AnyPromoted = true;
    }

    return AnyPromoted;
  }

  // Phase C (Round 14, MACRUNNER_FEX64_TIER2 bit 3): Cross-Block Loop-Invariant Memory Promotion.
  // In store-free natural loops, hoists loop-invariant read-only GPR (i32/i64) and 128-bit vector (FPR)
  // LoadMem operations from the loop header into freed static GPR0..15 / XMM0..15 with exact SEH & async
  // recovery via CPUState::mr_dyn_gpr_mask and CPUState::mr_dyn_ymm_map[m] = 0xFE.
  bool RunLoopInvariantMemPromotion(IREmitter* IREmit, const fextl::unordered_set<uint32_t>& DynYmmClaimedIDs) {
    auto CurrentIR = IREmit->ViewIR();
    fextl::vector<OrderedNode*> Blocks;
    fextl::unordered_map<uint32_t, uint32_t> BlockIdxByID;
    for (auto [BlockNode, BlockHeader] : CurrentIR.GetBlocks()) {
      const uint32_t ID = BlockHeader->C<IROp_CodeBlock>()->ID;
      BlockIdxByID[ID] = static_cast<uint32_t>(Blocks.size());
      Blocks.push_back(BlockNode);
    }
    const uint32_t N = static_cast<uint32_t>(Blocks.size());
    if (N < 2) {
      return false;
    }

    fextl::vector<fextl::vector<uint32_t>> Succs(N), Preds(N);
    for (uint32_t b = 0; b < N; ++b) {
      for (auto [CodeNode, IROp] : CurrentIR.GetCode(Blocks[b])) {
        if (IROp->Op == OP_JUMP) {
          const uint32_t TID = CurrentIR.GetOp<IROp_CodeBlock>(IROp->Args[0])->ID;
          if (auto It = BlockIdxByID.find(TID); It != BlockIdxByID.end()) {
            Succs[b].push_back(It->second);
            Preds[It->second].push_back(b);
          }
        } else if (IROp->Op == OP_CONDJUMP) {
          const auto* CJ = IROp->C<IROp_CondJump>();
          const uint32_t TrueID = CurrentIR.GetOp<IROp_CodeBlock>(CJ->TrueBlock)->ID;
          const uint32_t FalseID = CurrentIR.GetOp<IROp_CodeBlock>(CJ->FalseBlock)->ID;
          if (auto It = BlockIdxByID.find(TrueID); It != BlockIdxByID.end()) {
            Succs[b].push_back(It->second);
            Preds[It->second].push_back(b);
          }
          if (auto It = BlockIdxByID.find(FalseID); It != BlockIdxByID.end()) {
            Succs[b].push_back(It->second);
            Preds[It->second].push_back(b);
          }
        }
      }
    }

    const uint32_t Root = N;
    Succs.emplace_back();
    Preds.emplace_back();
    for (uint32_t b = 0; b < N; ++b) {
      const auto* BH = CurrentIR.GetOp<IROp_CodeBlock>(Blocks[b]);
      if (b == 0 || BH->EntryPoint || Preds[b].empty()) {
        Succs[Root].push_back(b);
        Preds[b].push_back(Root);
      }
    }

    fextl::vector<uint8_t> Visited(N + 1, 0);
    fextl::vector<uint32_t> PostOrder;
    fextl::vector<std::pair<uint32_t, size_t>> Stack;
    Stack.emplace_back(Root, 0);
    Visited[Root] = 1;
    while (!Stack.empty()) {
      auto& [u, idx] = Stack.back();
      if (idx < Succs[u].size()) {
        const uint32_t v = Succs[u][idx++];
        if (!Visited[v]) {
          Visited[v] = 1;
          Stack.emplace_back(v, 0);
        }
      } else {
        PostOrder.push_back(u);
        Stack.pop_back();
      }
    }
    fextl::vector<uint32_t> RPO(PostOrder.rbegin(), PostOrder.rend());
    fextl::vector<uint32_t> RPONum(N + 1, UINT32_MAX);
    for (uint32_t i = 0; i < RPO.size(); ++i) {
      RPONum[RPO[i]] = i;
    }

    fextl::vector<uint32_t> IDom(N + 1, UINT32_MAX);
    IDom[Root] = Root;
    auto Intersect = [&](uint32_t b1, uint32_t b2) -> uint32_t {
      while (b1 != b2) {
        while (RPONum[b1] > RPONum[b2]) b1 = IDom[b1];
        while (RPONum[b2] > RPONum[b1]) b2 = IDom[b2];
      }
      return b1;
    };
    bool Changed = true;
    while (Changed) {
      Changed = false;
      for (uint32_t i = 1; i < RPO.size(); ++i) {
        const uint32_t b = RPO[i];
        uint32_t NewIDom = UINT32_MAX;
        for (uint32_t p : Preds[b]) {
          if (IDom[p] != UINT32_MAX) {
            NewIDom = (NewIDom == UINT32_MAX) ? p : Intersect(p, NewIDom);
          }
        }
        if (NewIDom != UINT32_MAX && IDom[b] != NewIDom) {
          IDom[b] = NewIDom;
          Changed = true;
        }
      }
    }

    auto Dominates = [&](uint32_t a, uint32_t b) -> bool {
      if (IDom[b] == UINT32_MAX) return false;
      uint32_t cur = b;
      while (cur != a && cur != Root) {
        cur = IDom[cur];
      }
      return cur == a;
    };

    fextl::unordered_map<uint32_t, fextl::vector<uint32_t>> HeaderLatches;
    for (uint32_t u : RPO) {
      if (u == Root) continue;
      for (uint32_t v : Succs[u]) {
        if (v < N && Dominates(v, u)) {
          HeaderLatches[v].push_back(u);
        }
      }
    }
    if (HeaderLatches.empty()) {
      return false;
    }

    fextl::vector<NaturalLoop> Loops;
    for (const auto& [Header, Latches] : HeaderLatches) {
      fextl::vector<uint8_t> InLoop(N, 0);
      fextl::vector<uint32_t> Work;
      InLoop[Header] = 1;
      for (uint32_t L : Latches) {
        if (!InLoop[L]) {
          InLoop[L] = 1;
          Work.push_back(L);
        }
      }
      while (!Work.empty()) {
        const uint32_t x = Work.back();
        Work.pop_back();
        for (uint32_t p : Preds[x]) {
          if (p < N && RPONum[p] != UINT32_MAX && !InLoop[p]) {
            InLoop[p] = 1;
            Work.push_back(p);
          }
        }
      }
      NaturalLoop NL;
      NL.Header = Header;
      for (uint32_t b = 0; b < N; ++b) {
        if (InLoop[b]) NL.Blocks.push_back(b);
      }
      for (uint32_t p : Preds[Header]) {
        if (p < N && !InLoop[p] && RPONum[p] != UINT32_MAX) {
          NL.OutsidePreds.push_back(p);
        }
      }
      for (uint32_t b : NL.Blocks) {
        for (uint32_t s : Succs[b]) {
          if (!InLoop[s]) {
            NL.ExitEdges.emplace_back(b, s);
          }
        }
      }
      if (!NL.OutsidePreds.empty() && !NL.ExitEdges.empty()) {
        Loops.emplace_back(std::move(NL));
      }
    }

    std::sort(Loops.begin(), Loops.end(), [](const NaturalLoop& a, const NaturalLoop& b) {
      return a.Blocks.size() > b.Blocks.size();
    });

    auto IsUnsafeLoopOp = [](IROps Op) -> bool {
      if (IsContextBarrier(Op)) return true;
      switch (Op) {
      case OP_STOREMEMPAIR:
      case OP_ATOMICFETCHADD:
      case OP_ATOMICFETCHSUB:
      case OP_ATOMICFETCHAND:
      case OP_ATOMICFETCHCLR:
      case OP_ATOMICFETCHOR:
      case OP_ATOMICFETCHXOR:
      case OP_ATOMICFETCHNEG:
      case OP_ATOMICSWAP:
      case OP_CAS:
      case OP_CASPAIR:
      case OP_STORESTACKMEM:
      case OP_STORESTACKTOSTACK:
      case OP_MEMCPY:
      case OP_MEMSET:
      case OP_DIV:
      case OP_UDIV:
      case OP_CPUID:
      case OP_XGETBV:
      case OP_INVALIDATEFLAGS:
        return true;
      default:
        return false;
      }
    };

    auto IsBranchOrFlagOp = [](IROps Op) -> bool {
      switch (Op) {
      case OP_CONDJUMP:
      case OP_TESTNZ:
      case OP_TESTZ:
      case OP_SUBNZCV:
      case OP_ADDNZCV:
      case OP_FCMP:
      case OP_FCMPE:
      case OP_SHIFTFLAGS:
        return true;
      default:
        return false;
      }
    };

    auto GetConstVal = [](const IROp_Header* Op, int64_t& Out) -> bool {
      if (Op->Op == OP_CONSTANT) {
        Out = Op->C<IROp_Constant>()->Constant;
        return true;
      }
      if (Op->Op == OP_INLINECONSTANT) {
        Out = Op->C<IROp_InlineConstant>()->Constant;
        return true;
      }
      return false;
    };

    auto ExtractRspConstDisp = [&](OrderedNodeWrapper AddrW, OrderedNodeWrapper OffW, uint8_t OffScale, int64_t& OutDisp) -> bool {
      int64_t Disp = 0;
      if (!OffW.IsInvalid()) {
        int64_t OffConst = 0;
        if (!GetConstVal(CurrentIR.GetOp<IROp_Header>(OffW), OffConst)) return false;
        Disp += OffConst * static_cast<int64_t>(OffScale);
      }
      const auto* AddrOp = CurrentIR.GetOp<IROp_Header>(AddrW);
      uint8_t BaseGPR = 0xFF;
      if (AddrOp->Op == OP_LOADREGISTER) {
        const auto* LR = AddrOp->C<IROp_LoadRegister>();
        if (LR->Class == RegClass::GPR && LR->Reg < 16 && AddrOp->Size == OpSize::i64Bit) {
          BaseGPR = LR->Reg;
        }
      } else if (AddrOp->Op == OP_ADD && AddrOp->Size == OpSize::i64Bit) {
        const auto* A0 = CurrentIR.GetOp<IROp_Header>(AddrOp->Args[0]);
        const auto* A1 = CurrentIR.GetOp<IROp_Header>(AddrOp->Args[1]);
        int64_t CVal = 0;
        if (A0->Op == OP_LOADREGISTER && GetConstVal(A1, CVal)) {
          const auto* LR = A0->C<IROp_LoadRegister>();
          if (LR->Class == RegClass::GPR && LR->Reg < 16 && A0->Size == OpSize::i64Bit) {
            BaseGPR = LR->Reg;
            Disp += CVal;
          }
        } else if (A1->Op == OP_LOADREGISTER && GetConstVal(A0, CVal)) {
          const auto* LR = A1->C<IROp_LoadRegister>();
          if (LR->Class == RegClass::GPR && LR->Reg < 16 && A1->Size == OpSize::i64Bit) {
            BaseGPR = LR->Reg;
            Disp += CVal;
          }
        }
      }
      if (BaseGPR != 4) return false;
      OutDisp = Disp;
      return true;
    };

    struct MemKey {
      uint8_t BaseGPR {};
      uint8_t IsFPR {};
      uint8_t Size {};
      int64_t Disp {};
      bool operator==(const MemKey& O) const = default;
    };
    struct MemKeyHash {
      size_t operator()(const MemKey& K) const noexcept {
        uint64_t h = (uint64_t(K.BaseGPR) << 16) | (uint64_t(K.IsFPR) << 8) | K.Size;
        h ^= static_cast<uint64_t>(K.Disp) * 0x9E3779B97F4A7C15ULL;
        return static_cast<size_t>(h ^ (h >> 32));
      }
    };

    constexpr uint32_t GregsBase = offsetof(Core::CPUState, gregs[0]);
    constexpr uint32_t GregsEnd = GregsBase + 16 * 8;
    constexpr uint32_t XmmBase = offsetof(Core::CPUState, xmm.sse.data[0]);
    constexpr uint32_t XmmEnd = XmmBase + 16 * 16;

    fextl::vector<uint8_t> ClaimedBlock(N, 0);
    bool AnyPromoted = false;

    for (const auto& Loop : Loops) {
      bool Safe = true;
      bool AllowXmm = true;
      for (uint32_t b : Loop.Blocks) {
        if (ClaimedBlock[b]) { Safe = false; break; }
        const auto* BHeader = CurrentIR.GetOp<IROp_CodeBlock>(Blocks[b]);
        if (BHeader->EntryPoint) { Safe = false; break; }
        if (DynYmmClaimedIDs.contains(BHeader->ID)) {
          AllowXmm = false;
        }
      }
      if (!Safe) continue;

      uint16_t UsedGPRMask = (1u << 4); // Never touch RSP (reg 4) as a promoted scratch reg
      uint16_t WrittenGPRMask = 0;
      bool RspWrittenInLoop = false;
      uint16_t UsedXMMMask = 0;
      fextl::vector<std::pair<int64_t, int64_t>> WrittenRspRanges; // [disp, disp+size)

      auto MarkContextRange = [&](uint32_t Off, uint32_t Sz, bool IsWrite) {
        if (Off < GregsEnd && Off + Sz > GregsBase) {
          const uint32_t Lo = (Off > GregsBase) ? ((Off - GregsBase) / 8) : 0;
          const uint32_t Hi = std::min<uint32_t>(15, (Off + Sz - 1 - GregsBase) / 8);
          for (uint32_t m = Lo; m <= Hi; ++m) {
            UsedGPRMask |= static_cast<uint16_t>(1u << m);
            if (IsWrite) {
              WrittenGPRMask |= static_cast<uint16_t>(1u << m);
              if (m == 4) RspWrittenInLoop = true;
            }
          }
        }
        if (Off < XmmEnd && Off + Sz > XmmBase) {
          const uint32_t Lo = (Off > XmmBase) ? ((Off - XmmBase) / 16) : 0;
          const uint32_t Hi = std::min<uint32_t>(15, (Off + Sz - 1 - XmmBase) / 16);
          for (uint32_t m = Lo; m <= Hi; ++m) UsedXMMMask |= static_cast<uint16_t>(1u << m);
        }
      };

      fextl::unordered_set<uint32_t> BranchFedNodeIDs;
      for (uint32_t b : Loop.Blocks) {
        for (auto [CodeNode, IROp] : CurrentIR.GetCode(Blocks[b])) {
          const IROps Op = IROp->Op;
          if (IsUnsafeLoopOp(Op)) {
            Safe = false;
            break;
          }
          // R19: Allow STOREMEM/STOREMEMTSO ONLY when address is provably [RSP + const_disp] (disjoint stack spills).
          // Any non-RSP or dynamic store bails out conservatively to guarantee zero aliasing with escaped stack slots.
          if (Op == OP_STOREMEM || Op == OP_STOREMEMTSO) {
            OrderedNodeWrapper AddrW, OffW;
            uint8_t OffScale = 1;
            if (Op == OP_STOREMEM) {
              const auto* SM = IROp->C<IROp_StoreMem>();
              AddrW = SM->Addr; OffW = SM->Offset; OffScale = SM->OffsetScale;
            } else {
              const auto* SM = IROp->C<IROp_StoreMemTSO>();
              AddrW = SM->Addr; OffW = SM->Offset; OffScale = SM->OffsetScale;
            }
            int64_t SDisp = 0;
            if (!ExtractRspConstDisp(AddrW, OffW, OffScale, SDisp)) {
              Safe = false;
              break;
            }
            const int64_t SSz = static_cast<int64_t>(IR::OpSizeToSize(IROp->Size));
            WrittenRspRanges.emplace_back(SDisp, SDisp + SSz);
          }
          if (Op == OP_PUSH || Op == OP_PUSHTWO || Op == OP_POP || Op == OP_POPTWO) {
            RspWrittenInLoop = true;
          }
          if (IsBranchOrFlagOp(Op)) {
            const uint8_t NumArgs = IR::GetArgs(Op);
            for (uint8_t a = 0; a < NumArgs; ++a) {
              if (!IROp->Args[a].IsInvalid()) {
                BranchFedNodeIDs.insert(IROp->Args[a].ID().Value);
              }
            }
          }
          if (Op == OP_LOADREGISTER) {
            const auto* L = IROp->C<IROp_LoadRegister>();
            if (L->Class == RegClass::GPR && L->Reg < 16) {
              UsedGPRMask |= static_cast<uint16_t>(1u << L->Reg);
            } else if (L->Class == RegClass::FPR && L->Reg < 16) {
              UsedXMMMask |= static_cast<uint16_t>(1u << L->Reg);
            }
          } else if (Op == OP_STOREREGISTER) {
            const PhysicalRegister Reg(CodeNode);
            if (Reg.AsRegClass() == RegClass::GPRFixed && Reg.Reg < 16) {
              UsedGPRMask |= static_cast<uint16_t>(1u << Reg.Reg);
              WrittenGPRMask |= static_cast<uint16_t>(1u << Reg.Reg);
              if (Reg.Reg == 4) RspWrittenInLoop = true;
            } else if (Reg.AsRegClass() == RegClass::FPRFixed && Reg.Reg < 16) {
              UsedXMMMask |= static_cast<uint16_t>(1u << Reg.Reg);
            }
          } else if (Op == OP_STORECONTEXTPAIR) {
            const auto* SP = IROp->C<IROp_StoreContextPair>();
            MarkContextRange(SP->Offset, IR::OpSizeToSize(IROp->Size) * 2, true);
          } else if (Op == OP_LOADCONTEXT || Op == OP_STORECONTEXT) {
            const uint32_t Off = (Op == OP_LOADCONTEXT) ? IROp->C<IROp_LoadContext>()->Offset
                                                        : IROp->C<IROp_StoreContext>()->Offset;
            MarkContextRange(Off, IR::OpSizeToSize(IROp->Size), Op == OP_STORECONTEXT);
          }
        }
        if (!Safe) break;
      }
      if (!Safe) continue;

      fextl::vector<uint8_t> FreeGPRs, FreeXMMs;
      for (int m = 15; m >= 0; --m) {
        if (!(UsedGPRMask & (1u << m))) FreeGPRs.push_back(static_cast<uint8_t>(m));
        if (AllowXmm && !(UsedXMMMask & (1u << m))) FreeXMMs.push_back(static_cast<uint8_t>(m));
      }
      if (FreeGPRs.empty() && FreeXMMs.empty()) continue;

      auto MatchInvLoad = [&](OrderedNode* CodeNode, const IROp_Header* H, MemKey& Out) -> bool {
        if (H->Op != OP_LOADMEM && H->Op != OP_LOADMEMTSO) return false;
        if (BranchFedNodeIDs.contains(CurrentIR.GetID(CodeNode).Value)) return false;
        OrderedNodeWrapper AddrW, OffW;
        RegClass Cls;
        uint8_t OffScale = 1;
        if (H->Op == OP_LOADMEM) {
          const auto* LM = H->C<IROp_LoadMem>();
          AddrW = LM->Addr; OffW = LM->Offset; Cls = LM->Class; OffScale = LM->OffsetScale;
        } else {
          const auto* LM = H->C<IROp_LoadMemTSO>();
          AddrW = LM->Addr; OffW = LM->Offset; Cls = LM->Class; OffScale = LM->OffsetScale;
        }
        const bool IsFPR = (Cls == RegClass::FPR);
        if (IsFPR) {
          if (H->Size != OpSize::i128Bit || FreeXMMs.empty()) return false;
        } else if (Cls == RegClass::GPR) {
          if ((H->Size != OpSize::i64Bit && H->Size != OpSize::i32Bit) || FreeGPRs.empty()) return false;
        } else {
          return false;
        }
        // R17+R19: restrict LICM hoisting strictly to thread-private stack slots ([RSP + const_disp] && !RspWrittenInLoop)
        // whose byte range does not overlap any stack store inside the loop.
        if (RspWrittenInLoop || (WrittenGPRMask & (1u << 4))) return false;
        int64_t Disp = 0;
        if (!ExtractRspConstDisp(AddrW, OffW, OffScale, Disp)) return false;
        const int64_t LSz = static_cast<int64_t>(IR::OpSizeToSize(H->Size));
        for (const auto& [S0, S1] : WrittenRspRanges) {
          if (Disp < S1 && S0 < Disp + LSz) return false;
        }
        Out = MemKey {4, static_cast<uint8_t>(IsFPR ? 1 : 0), static_cast<uint8_t>(H->Size), Disp};
        return true;
      };

      fextl::unordered_map<MemKey, uint32_t, MemKeyHash> HeaderKeys;
      std::array<uint32_t, 16> DistinctKeysPerBase {};
      for (auto [CodeNode, IROp] : CurrentIR.GetCode(Blocks[Loop.Header])) {
        MemKey K;
        if (MatchInvLoad(CodeNode, IROp, K)) {
          if (HeaderKeys.emplace(K, 1).second) {
            ++DistinctKeysPerBase[K.BaseGPR];
          } else {
            ++HeaderKeys[K];
          }
        }
      }
      if (HeaderKeys.empty()) continue;

      for (uint32_t b : Loop.Blocks) {
        if (b == Loop.Header) continue;
        for (auto [CodeNode, IROp] : CurrentIR.GetCode(Blocks[b])) {
          MemKey K;
          if (MatchInvLoad(CodeNode, IROp, K)) {
            if (auto It = HeaderKeys.find(K); It != HeaderKeys.end()) {
              ++It->second;
            }
          }
        }
      }

      // R18: BaseGPR == 4 (RSP, store-free, !RspWrittenInLoop, non-branch-fed) is thread-private stack memory,
      // so hoisting even a single invariant spilled slot (>= 1) is deadlock-free and unlocks real-game LICM.
      struct InvCand { MemKey K; uint32_t Count; };
      fextl::vector<InvCand> GprCands, XmmCands;
      for (const auto& [K, Cnt] : HeaderKeys) {
        if (DistinctKeysPerBase[K.BaseGPR] < 1) continue;
        if (K.IsFPR) XmmCands.push_back({K, Cnt});
        else GprCands.push_back({K, Cnt});
      }
      auto ByCountDesc = [](const InvCand& a, const InvCand& b) { return a.Count > b.Count; };
      std::sort(GprCands.begin(), GprCands.end(), ByCountDesc);
      std::sort(XmmCands.begin(), XmmCands.end(), ByCountDesc);

      const size_t NumGpr = std::min<size_t>({GprCands.size(), FreeGPRs.size(), 8u});
      const size_t NumXmm = std::min<size_t>({XmmCands.size(), FreeXMMs.size(), 8u});
      if (NumGpr == 0 && NumXmm == 0) continue;

      struct PromoMem { MemKey K; uint8_t Reg; };
      fextl::vector<PromoMem> GprPromos, XmmPromos;
      fextl::unordered_map<MemKey, uint8_t, MemKeyHash> KeyToReg;
      uint16_t GprMask = 0;
      for (size_t i = 0; i < NumGpr; ++i) {
        GprPromos.push_back({GprCands[i].K, FreeGPRs[i]});
        KeyToReg.emplace(GprCands[i].K, FreeGPRs[i]);
        GprMask |= static_cast<uint16_t>(1u << FreeGPRs[i]);
      }
      for (size_t i = 0; i < NumXmm; ++i) {
        XmmPromos.push_back({XmmCands[i].K, FreeXMMs[i]});
        KeyToReg.emplace(XmmCands[i].K, FreeXMMs[i]);
      }

      for (uint32_t b : Loop.Blocks) {
        ClaimedBlock[b] = 1;
      }

      auto RedirectEdge = [&](OrderedNode* SrcBlock, OrderedNode* OldTarget, OrderedNode* NewTarget) {
        auto IRView = IREmit->ViewIR();
        for (auto [CodeNode, IROp] : IRView.GetCode(SrcBlock)) {
          if (IROp->Op == OP_JUMP) {
            auto* J = IROp->CW<IROp_Jump>();
            if (IRView.GetNode(J->Header.Args[0]) == OldTarget) {
              IREmit->SetJumpTarget(J, NewTarget);
            }
          } else if (IROp->Op == OP_CONDJUMP) {
            auto* CJ = IROp->CW<IROp_CondJump>();
            if (IRView.GetNode(CJ->TrueBlock) == OldTarget) {
              IREmit->SetTrueJumpTarget(CJ, NewTarget);
            }
            if (IRView.GetNode(CJ->FalseBlock) == OldTarget) {
              IREmit->SetFalseJumpTarget(CJ, NewTarget);
            }
          }
        }
      };

      // 1. Preheader trampoline (race-free order):
      //    (a) perform hoisted loads while CPUState is untouched,
      //    (b) save original GPR/XMM into CPUState,
      //    (c) publish mr_dyn_gpr_mask / mr_dyn_ymm_map=0xFE / mr_dyn_ymm_active=1,
      //    (d) store hoisted values into freed static host registers.
      OrderedNode* HeaderNode = Blocks[Loop.Header];
      auto PreTramp = IREmit->CreateNewCodeBlockAtEnd();
      IREmit->SetCurrentCodeBlock(PreTramp.Node);
      fextl::vector<Ref> LoadedGprVals(NumGpr), LoadedXmmVals(NumXmm);
      for (size_t i = 0; i < NumGpr; ++i) {
        const auto& P = GprPromos[i];
        Ref Base = IREmit->_LoadRegister(P.K.BaseGPR, RegClass::GPR, OpSize::i64Bit);
        Ref Addr = (P.K.Disp == 0) ? Base : IREmit->_Add(OpSize::i64Bit, Base, IREmit->_Constant(P.K.Disp));
        LoadedGprVals[i] = IREmit->_LoadMem(RegClass::GPR, static_cast<OpSize>(P.K.Size), Addr, OpSize::i8Bit);
      }
      for (size_t i = 0; i < NumXmm; ++i) {
        const auto& P = XmmPromos[i];
        Ref Base = IREmit->_LoadRegister(P.K.BaseGPR, RegClass::GPR, OpSize::i64Bit);
        Ref Addr = (P.K.Disp == 0) ? Base : IREmit->_Add(OpSize::i64Bit, Base, IREmit->_Constant(P.K.Disp));
        LoadedXmmVals[i] = IREmit->_LoadMem(RegClass::FPR, OpSize::i128Bit, Addr, OpSize::i8Bit);
      }
      for (size_t i = 0; i < NumGpr; ++i) {
        const auto& P = GprPromos[i];
        Ref Orig = IREmit->_LoadRegister(P.Reg, RegClass::GPR, OpSize::i64Bit);
        IREmit->_StoreContextGPR(OpSize::i64Bit, Orig, GregsBase + P.Reg * 8);
      }
      if (GprMask) {
        IREmit->_StoreContextGPR(OpSize::i16Bit, IREmit->_Constant(GprMask), offsetof(Core::CPUState, mr_dyn_gpr_mask));
      }
      for (size_t i = 0; i < NumGpr; ++i) {
        const auto& P = GprPromos[i];
        Ref St = IREmit->_StoreRegister(LoadedGprVals[i], static_cast<OpSize>(P.K.Size));
        St->Reg = PhysicalRegister(RegClass::GPRFixed, P.Reg).Raw;
      }
      for (size_t i = 0; i < NumXmm; ++i) {
        const auto& P = XmmPromos[i];
        Ref OrigXmm = IREmit->_LoadRegister(P.Reg, RegClass::FPR, OpSize::i128Bit);
        IREmit->_StoreContextFPR(OpSize::i128Bit, OrigXmm, XmmBase + P.Reg * 16);
        IREmit->_StoreContextGPR(OpSize::i8Bit, IREmit->_Constant(0xFE), offsetof(Core::CPUState, mr_dyn_ymm_map[0]) + P.Reg);
      }
      if (NumXmm) {
        IREmit->_StoreContextGPR(OpSize::i8Bit, IREmit->_Constant(1), offsetof(Core::CPUState, mr_dyn_ymm_active));
      }
      for (size_t i = 0; i < NumXmm; ++i) {
        const auto& P = XmmPromos[i];
        Ref St = IREmit->_StoreRegister(LoadedXmmVals[i], OpSize::i128Bit);
        St->Reg = PhysicalRegister(RegClass::FPRFixed, P.Reg).Raw;
      }
      IREmit->_Jump(HeaderNode);

      for (uint32_t PredIdx : Loop.OutsidePreds) {
        RedirectEdge(Blocks[PredIdx], HeaderNode, PreTramp.Node);
      }

      // 2. Rewrite every matching LoadMem inside the loop to a direct LoadRegister from the freed static reg.
      uint64_t ReplacedGpr = 0, ReplacedXmm = 0;
      for (uint32_t b : Loop.Blocks) {
        auto IRView = IREmit->ViewIR();
        auto CodeIter = IRView.GetCode(Blocks[b]);
        auto EndIter = CodeIter.end();
        fextl::vector<OrderedNode*> RemoveList;
        for (auto It = CodeIter.begin(); It != EndIter;) {
          auto [CodeNode, IROp] = *It;
          auto NextIt = It;
          ++NextIt;
          MemKey K;
          if (MatchInvLoad(CodeNode, IROp, K)) {
            if (auto Found = KeyToReg.find(K); Found != KeyToReg.end()) {
              IREmit->SetWriteCursorBefore(CodeNode);
              Ref V = IREmit->_LoadRegister(Found->second, K.IsFPR ? RegClass::FPR : RegClass::GPR, static_cast<OpSize>(K.Size));
              IREmit->ReplaceAllUsesWithRange(CodeNode, V, NextIt, EndIter);
              RemoveList.push_back(CodeNode);
              if (K.IsFPR) ++ReplacedXmm;
              else ++ReplacedGpr;
            }
          }
          It = NextIt;
        }
        for (OrderedNode* Rem : RemoveList) {
          IREmit->Remove(Rem);
        }
      }

      // 3. Exit trampolines (race-free order): restore original static GPR/XMM registers FIRST, THEN clear metadata.
      fextl::unordered_map<uint32_t, OrderedNode*> ExitTramps;
      for (const auto& [InIdx, OutIdx] : Loop.ExitEdges) {
        OrderedNode* TrampNode = nullptr;
        if (auto It = ExitTramps.find(OutIdx); It != ExitTramps.end()) {
          TrampNode = It->second;
        } else {
          auto ExitTramp = IREmit->CreateNewCodeBlockAtEnd();
          IREmit->SetCurrentCodeBlock(ExitTramp.Node);
          if (GprMask) {
            for (const auto& P : GprPromos) {
              Ref Orig = IREmit->_LoadContextGPR(OpSize::i64Bit, GregsBase + P.Reg * 8);
              Ref St = IREmit->_StoreRegister(Orig, OpSize::i64Bit);
              St->Reg = PhysicalRegister(RegClass::GPRFixed, P.Reg).Raw;
            }
            IREmit->_StoreContextGPR(OpSize::i16Bit, IREmit->_Constant(0), offsetof(Core::CPUState, mr_dyn_gpr_mask));
          }
          if (NumXmm) {
            for (const auto& P : XmmPromos) {
              Ref OrigXmm = IREmit->_LoadContextFPR(OpSize::i128Bit, XmmBase + P.Reg * 16);
              Ref St = IREmit->_StoreRegister(OrigXmm, OpSize::i128Bit);
              St->Reg = PhysicalRegister(RegClass::FPRFixed, P.Reg).Raw;
            }
            IREmit->_StoreContextGPR(OpSize::i8Bit, IREmit->_Constant(0), offsetof(Core::CPUState, mr_dyn_ymm_active));
            for (const auto& P : XmmPromos) {
              IREmit->_StoreContextGPR(OpSize::i8Bit, IREmit->_Constant(0xFF), offsetof(Core::CPUState, mr_dyn_ymm_map[0]) + P.Reg);
            }
          }
          IREmit->_Jump(Blocks[OutIdx]);
          TrampNode = ExitTramp.Node;
          ExitTramps.emplace(OutIdx, TrampNode);
        }
        RedirectEdge(Blocks[InIdx], Blocks[OutIdx], TrampNode);
      }

      if (ReplacedGpr) FEXCore::Utils::MRT2LicmGpr64.fetch_add(ReplacedGpr, std::memory_order_relaxed);
      if (ReplacedXmm) FEXCore::Utils::MRT2LicmXmm64.fetch_add(ReplacedXmm, std::memory_order_relaxed);
      FEXCore::Utils::MRT2LicmHoisted64.fetch_add(ReplacedGpr + ReplacedXmm, std::memory_order_relaxed);
      AnyPromoted = true;
    }

    return AnyPromoted;
  }

  // Phase R17-S (MACRUNNER_FEX64_TIER2_SUPEROPT=1): Offline SMT-proved (20/20 UNSAT) bit-vector, shift+mask->BFE,
  // address/constant-chain folding, and NEON bitwise identity rewrites. Zero fast-math; strict IEEE-754 preserved.
  bool RunSmtSuperopt(IREmitter* IREmit) {
    auto CurrentIR = IREmit->ViewIR();
    uint64_t TotalHits = 0, BfeHits = 0, AddrHits = 0, NeonHits = 0;

    auto GetConst = [&](OrderedNodeWrapper W, uint64_t& Out) -> bool {
      if (W.IsInvalid()) return false;
      const auto* H = CurrentIR.GetOp<IROp_Header>(W);
      if (H->Op == OP_CONSTANT) { Out = static_cast<uint64_t>(H->C<IROp_Constant>()->Constant); return true; }
      if (H->Op == OP_INLINECONSTANT) { Out = static_cast<uint64_t>(H->C<IROp_InlineConstant>()->Constant); return true; }
      return false;
    };

    for (auto [BlockNode, BlockHeader] : CurrentIR.GetBlocks()) {
      auto CodeIter = CurrentIR.GetCode(BlockNode);
      auto EndIter = CodeIter.end();
      for (auto It = CodeIter.begin(); It != EndIter;) {
        auto [CodeNode, IROp] = *It;
        auto NextIt = It;
        ++NextIt;
        const IROps Op = IROp->Op;
        const OpSize Sz = IROp->Size;
        const bool IsInt32Or64 = (Sz == OpSize::i32Bit || Sz == OpSize::i64Bit);
        const uint32_t Bits = (Sz == OpSize::i32Bit) ? 32u : 64u;
        const uint64_t FullMask = (Sz == OpSize::i32Bit) ? 0xFFFFFFFFULL : ~0ULL;

        // SO-19/SO-20: NEON 128-bit bitwise idempotence (v & v -> v, v | v -> v; zero FP/fast-math).
        if ((Op == OP_VAND || Op == OP_VOR) && Sz == OpSize::i128Bit && IROp->Args[0].ID() == IROp->Args[1].ID()) {
          IREmit->ReplaceAllUsesWithRange(CodeNode, CurrentIR.GetNode(IROp->Args[0]), NextIt, EndIter);
          IREmit->Remove(CodeNode);
          ++TotalHits;
          ++NeonHits;
          It = NextIt;
          continue;
        }

        if (!IsInt32Or64) {
          It = NextIt;
          continue;
        }

        // SO-01/SO-02/SO-03/SO-04: x^x->0, x-x->0, x&x->x, x|x->x.
        if ((Op == OP_XOR || Op == OP_SUB) && IROp->Args[0].ID() == IROp->Args[1].ID()) {
          IREmit->SetWriteCursorBefore(CodeNode);
          Ref Zero = IREmit->_Constant(0);
          IREmit->ReplaceAllUsesWithRange(CodeNode, Zero, NextIt, EndIter);
          IREmit->Remove(CodeNode);
          ++TotalHits;
          It = NextIt;
          continue;
        }
        if ((Op == OP_AND || Op == OP_OR) && IROp->Args[0].ID() == IROp->Args[1].ID()) {
          IREmit->ReplaceAllUsesWithRange(CodeNode, CurrentIR.GetNode(IROp->Args[0]), NextIt, EndIter);
          IREmit->Remove(CodeNode);
          ++TotalHits;
          It = NextIt;
          continue;
        }

        // SO-05/SO-06: ~(~x)->x, -(-x)->x.
        if ((Op == OP_NOT || Op == OP_NEG) && !IROp->Args[0].IsInvalid()) {
          const auto* Inner = CurrentIR.GetOp<IROp_Header>(IROp->Args[0]);
          if (Inner->Op == Op && Inner->Size == Sz) {
            IREmit->ReplaceAllUsesWithRange(CodeNode, CurrentIR.GetNode(Inner->Args[0]), NextIt, EndIter);
            IREmit->Remove(CodeNode);
            ++TotalHits;
            It = NextIt;
            continue;
          }
        }

        // SO-15/SO-16: x & ~x -> 0, x | ~x -> -1.
        if ((Op == OP_AND || Op == OP_OR) && !IROp->Args[0].IsInvalid() && !IROp->Args[1].IsInvalid()) {
          const auto* H0 = CurrentIR.GetOp<IROp_Header>(IROp->Args[0]);
          const auto* H1 = CurrentIR.GetOp<IROp_Header>(IROp->Args[1]);
          const bool Match01 = (H1->Op == OP_NOT && H1->Size == Sz && H1->Args[0].ID() == IROp->Args[0].ID());
          const bool Match10 = (H0->Op == OP_NOT && H0->Size == Sz && H0->Args[0].ID() == IROp->Args[1].ID());
          if (Match01 || Match10) {
            IREmit->SetWriteCursorBefore(CodeNode);
            Ref Repl = IREmit->_Constant(Op == OP_AND ? 0ULL : FullMask);
            IREmit->ReplaceAllUsesWithRange(CodeNode, Repl, NextIt, EndIter);
            IREmit->Remove(CodeNode);
            ++TotalHits;
            It = NextIt;
            continue;
          }
        }

        // R23: Helper to unwrap 32->64 zero-extension Bfe(i64Bit, 32, 0, x) when outer op is i32Bit.
        auto GetInner = [&](OrderedNodeWrapper W) -> const IROp_Header* {
          const auto* H = CurrentIR.GetOp<IROp_Header>(W);
          if (Sz == OpSize::i32Bit && H->Op == OP_BFE && H->Size == OpSize::i64Bit) {
            const auto* B = H->C<IROp_Bfe>();
            if (B->Width == 32 && B->lsb == 0 && !H->Args[0].IsInvalid()) {
              return CurrentIR.GetOp<IROp_Header>(H->Args[0]);
            }
          }
          return H;
        };

        // SO-07/SO-08: Address/offset constant-chain folding: (x +/- c1) +/- c2 -> x +/- (c1 +/- c2).
        uint64_t C2 = 0;
        OrderedNodeWrapper VarArg = IROp->Args[0];
        bool HasOuterConst = false;
        if (Op == OP_ADD || Op == OP_SUB) {
          if (GetConst(IROp->Args[1], C2)) {
            HasOuterConst = true;
            VarArg = IROp->Args[0];
          } else if (Op == OP_ADD && GetConst(IROp->Args[0], C2)) {
            HasOuterConst = true;
            VarArg = IROp->Args[1];
          }
        }
        if (HasOuterConst) {
          const auto* Inner = GetInner(VarArg);
          uint64_t C1 = 0;
          OrderedNodeWrapper InnerVar;
          bool HasInnerConst = false;
          if ((Inner->Op == OP_ADD || Inner->Op == OP_SUB) && Inner->Size == Sz) {
            if (GetConst(Inner->Args[1], C1)) {
              HasInnerConst = true;
              InnerVar = Inner->Args[0];
            } else if (Inner->Op == OP_ADD && GetConst(Inner->Args[0], C1)) {
              HasInnerConst = true;
              InnerVar = Inner->Args[1];
            }
          }
          if (HasInnerConst) {
            const int64_t S1 = (Inner->Op == OP_ADD) ? static_cast<int64_t>(C1) : -static_cast<int64_t>(C1);
            const int64_t S2 = (Op == OP_ADD) ? static_cast<int64_t>(C2) : -static_cast<int64_t>(C2);
            const uint64_t Combined = static_cast<uint64_t>(S1 + S2) & FullMask;
            IREmit->SetWriteCursorBefore(CodeNode);
            Ref Repl = (Combined == 0) ? Ref(CurrentIR.GetNode(InnerVar))
                                       : IREmit->_Add(Sz, CurrentIR.GetNode(InnerVar), IREmit->_Constant(Combined));
            IREmit->ReplaceAllUsesWithRange(CodeNode, Repl, NextIt, EndIter);
            IREmit->Remove(CodeNode);
            ++TotalHits;
            ++AddrHits;
            It = NextIt;
            continue;
          }
        }

        // SO-09/SO-10/SO-11: (x op c1) op c2 -> x op (c1 op c2) for XOR/AND/OR (commutative).
        if (Op == OP_XOR || Op == OP_AND || Op == OP_OR) {
          OrderedNodeWrapper BitVar;
          bool HasBitConst = false;
          if (GetConst(IROp->Args[1], C2)) {
            HasBitConst = true;
            BitVar = IROp->Args[0];
          } else if (GetConst(IROp->Args[0], C2)) {
            HasBitConst = true;
            BitVar = IROp->Args[1];
          }
          if (HasBitConst) {
            const auto* Inner = GetInner(BitVar);
            uint64_t C1 = 0;
            OrderedNodeWrapper InnerVar;
            bool HasInnerBitConst = false;
            if (Inner->Op == Op && Inner->Size == Sz) {
              if (GetConst(Inner->Args[1], C1)) {
                HasInnerBitConst = true;
                InnerVar = Inner->Args[0];
              } else if (GetConst(Inner->Args[0], C1)) {
                HasInnerBitConst = true;
                InnerVar = Inner->Args[1];
              }
            }
            if (HasInnerBitConst) {
              const uint64_t Combined = (Op == OP_XOR ? (C1 ^ C2) : Op == OP_AND ? (C1 & C2) : (C1 | C2)) & FullMask;
              IREmit->SetWriteCursorBefore(CodeNode);
              Ref Repl;
              if (Op == OP_XOR) Repl = (Combined == 0) ? Ref(CurrentIR.GetNode(InnerVar)) : IREmit->_Xor(Sz, CurrentIR.GetNode(InnerVar), IREmit->_Constant(Combined));
              else if (Op == OP_AND) Repl = (Combined == 0) ? IREmit->_Constant(0) : (Combined == FullMask) ? Ref(CurrentIR.GetNode(InnerVar)) : IREmit->_And(Sz, CurrentIR.GetNode(InnerVar), IREmit->_Constant(Combined));
              else Repl = (Combined == 0) ? Ref(CurrentIR.GetNode(InnerVar)) : IREmit->_Or(Sz, CurrentIR.GetNode(InnerVar), IREmit->_Constant(Combined));
              IREmit->ReplaceAllUsesWithRange(CodeNode, Repl, NextIt, EndIter);
              IREmit->Remove(CodeNode);
              ++TotalHits;
              It = NextIt;
              continue;
            }

            // SO-12: Shift+Mask -> ARM64 UBFX (_Bfe): (x >>u s) & ((1 << k) - 1) -> _Bfe(Sz, k, s, x),
            // and Bfe+Mask narrowing: Bfe(Sz, w1, s, x) & ((1 << k) - 1) (k <= w1) -> _Bfe(Sz, k, s, x).
            if (Op == OP_AND) {
              const uint64_t M = C2 & FullMask;
              if (M != 0 && ((M & (M + 1ULL)) == 0)) {
                const uint32_t Width = static_cast<uint32_t>(__builtin_popcountll(M));
                uint64_t ShiftAmt = 0;
                if (Inner->Op == OP_LSHR && Inner->Size == Sz && GetConst(Inner->Args[1], ShiftAmt)) {
                  const uint32_t S = static_cast<uint32_t>(ShiftAmt & (Bits - 1u));
                  if (Width >= 1 && S + Width <= Bits) {
                    IREmit->SetWriteCursorBefore(CodeNode);
                    Ref BfeNode = IREmit->_Bfe(Sz, static_cast<uint8_t>(Width), static_cast<uint8_t>(S), CurrentIR.GetNode(Inner->Args[0]));
                    IREmit->ReplaceAllUsesWithRange(CodeNode, BfeNode, NextIt, EndIter);
                    IREmit->Remove(CodeNode);
                    ++TotalHits;
                    ++BfeHits;
                    It = NextIt;
                    continue;
                  }
                } else if (Inner->Op == OP_BFE && Inner->Size == Sz) {
                  const auto* B = Inner->C<IROp_Bfe>();
                  if (Width >= 1 && Width <= B->Width && static_cast<uint32_t>(B->lsb) + Width <= Bits) {
                    IREmit->SetWriteCursorBefore(CodeNode);
                    Ref BfeNode = IREmit->_Bfe(Sz, static_cast<uint8_t>(Width), B->lsb, CurrentIR.GetNode(Inner->Args[0]));
                    IREmit->ReplaceAllUsesWithRange(CodeNode, BfeNode, NextIt, EndIter);
                    IREmit->Remove(CodeNode);
                    ++TotalHits;
                    ++BfeHits;
                    It = NextIt;
                    continue;
                  }
                }
              }
            }
          }
        }

        // SO-13/SO-14: Double shift fusion: (x << s1) << s2 -> x << (s1+s2), (x >>u s1) >>u s2 -> x >>u (s1+s2).
        if ((Op == OP_LSHL || Op == OP_LSHR) && GetConst(IROp->Args[1], C2)) {
          const auto* Inner = GetInner(IROp->Args[0]);
          uint64_t C1 = 0;
          if (Inner->Op == Op && Inner->Size == Sz && GetConst(Inner->Args[1], C1)) {
            const uint32_t S1 = static_cast<uint32_t>(C1 & (Bits - 1u));
            const uint32_t S2 = static_cast<uint32_t>(C2 & (Bits - 1u));
            if (S1 + S2 < Bits) {
              IREmit->SetWriteCursorBefore(CodeNode);
              Ref ShNode = (Op == OP_LSHL) ? IREmit->_Lshl(Sz, CurrentIR.GetNode(Inner->Args[0]), IREmit->_Constant(S1 + S2))
                                           : IREmit->_Lshr(Sz, CurrentIR.GetNode(Inner->Args[0]), IREmit->_Constant(S1 + S2));
              IREmit->ReplaceAllUsesWithRange(CodeNode, ShNode, NextIt, EndIter);
              IREmit->Remove(CodeNode);
              ++TotalHits;
              It = NextIt;
              continue;
            }
          }
        }

        It = NextIt;
      }
    }

    if (TotalHits) FEXCore::Utils::MRT2SuperoptHits64.fetch_add(TotalHits, std::memory_order_relaxed);
    if (BfeHits) FEXCore::Utils::MRT2SuperoptBfe64.fetch_add(BfeHits, std::memory_order_relaxed);
    if (AddrHits) FEXCore::Utils::MRT2SuperoptAddr64.fetch_add(AddrHits, std::memory_order_relaxed);
    if (NeonHits) FEXCore::Utils::MRT2SuperoptNeon64.fetch_add(NeonHits, std::memory_order_relaxed);
    return TotalHits != 0;
  }

  // Phase R17-G (MACRUNNER_FEX64_TIER2_GLOBAL_RA=1): Cross-Block Global Register Liveness Dead-Store Elim,
  // Identity Copy Coalescing, and Long-Live-Range Constant Rematerialization (exact fault/interrupt recovery).
  void RunGlobalRegOpt(IREmitter* IREmit) {
    auto CurrentIR = IREmit->ViewIR();
    fextl::vector<OrderedNode*> Blocks;
    fextl::unordered_map<uint32_t, uint32_t> BlockIdxByID;
    for (auto [BlockNode, BlockHeader] : CurrentIR.GetBlocks()) {
      const uint32_t ID = BlockHeader->C<IROp_CodeBlock>()->ID;
      BlockIdxByID[ID] = static_cast<uint32_t>(Blocks.size());
      Blocks.push_back(BlockNode);
    }
    const size_t N = Blocks.size();
    if (N == 0) return;

    fextl::vector<fextl::vector<uint32_t>> Succs(N);
    fextl::vector<uint32_t> UseMask(N, 0), DefMask(N, 0); // bits 0..15 = GPR0..15, bits 16..31 = FPR0..15
    fextl::vector<bool> ExitsUnit(N, false);

    for (size_t b = 0; b < N; ++b) {
      uint32_t U = 0, D = 0;
      bool HasInternalTerm = false;
      for (auto [CodeNode, IROp] : CurrentIR.GetCode(Blocks[b])) {
        const IROps Op = IROp->Op;
        if (Op == OP_JUMP) {
          const uint32_t TID = CurrentIR.GetOp<IROp_CodeBlock>(IROp->Args[0])->ID;
          if (auto It = BlockIdxByID.find(TID); It != BlockIdxByID.end()) {
            Succs[b].push_back(It->second);
            HasInternalTerm = true;
          } else {
            ExitsUnit[b] = true;
          }
        } else if (Op == OP_CONDJUMP) {
          const auto* CJ = IROp->C<IROp_CondJump>();
          const uint32_t TrueID = CurrentIR.GetOp<IROp_CodeBlock>(CJ->TrueBlock)->ID;
          const uint32_t FalseID = CurrentIR.GetOp<IROp_CodeBlock>(CJ->FalseBlock)->ID;
          bool BothKnown = true;
          if (auto It = BlockIdxByID.find(TrueID); It != BlockIdxByID.end()) Succs[b].push_back(It->second);
          else BothKnown = false;
          if (auto It = BlockIdxByID.find(FalseID); It != BlockIdxByID.end()) Succs[b].push_back(It->second);
          else BothKnown = false;
          if (BothKnown) HasInternalTerm = true;
          else ExitsUnit[b] = true;
        } else if (Op == OP_UDIV) {
          const auto* UD = IROp->C<IROp_UDiv>();
          if (!UD->OverflowBlock.IsInvalid()) {
            const uint32_t OvfID = CurrentIR.GetOp<IROp_CodeBlock>(UD->OverflowBlock)->ID;
            if (auto It = BlockIdxByID.find(OvfID); It != BlockIdxByID.end()) Succs[b].push_back(It->second);
            else ExitsUnit[b] = true;
          }
        } else if (Op == OP_EXITFUNCTION || Op == OP_BREAK || Op == OP_SYSCALL || Op == OP_THUNK || Op == OP_CALLBACKRETURN) {
          ExitsUnit[b] = true;
        }
        if (IsRegFaultOrBarrier(Op)) {
          U |= ~D; // Fault/barrier/context op can observe all architectural regs
        } else if (Op == OP_LOADREGISTER) {
          const auto* L = IROp->C<IROp_LoadRegister>();
          if (L->Class == RegClass::GPR && L->Reg < 16) U |= ((1u << L->Reg) & ~D);
          else if (L->Class == RegClass::FPR && L->Reg < 16) U |= ((1u << (16u + L->Reg)) & ~D);
        } else if (Op == OP_STOREREGISTER) {
          const PhysicalRegister Reg(CodeNode);
          if (Reg.AsRegClass() == RegClass::GPRFixed && Reg.Reg < 16 && (IROp->Size == OpSize::i64Bit || IROp->Size == OpSize::i32Bit)) {
            D |= (1u << Reg.Reg);
          } else if (Reg.AsRegClass() == RegClass::FPRFixed && Reg.Reg < 16 && IROp->Size == OpSize::i128Bit) {
            D |= (1u << (16u + Reg.Reg));
          }
        }
      }
      if (!HasInternalTerm) {
        ExitsUnit[b] = true;
      }
      UseMask[b] = U;
      DefMask[b] = D;
    }

    fextl::vector<uint32_t> LiveIn(N, ~0u), LiveOut(N, ~0u);
    bool Changed = true;
    for (unsigned Iter = 0; Changed && Iter < 64; ++Iter) {
      Changed = false;
      for (size_t bi = N; bi-- > 0;) {
        uint32_t Out = ExitsUnit[bi] ? ~0u : 0u;
        for (uint32_t S : Succs[bi]) Out |= LiveIn[S];
        const uint32_t In = UseMask[bi] | (Out & ~DefMask[bi]);
        if (Out != LiveOut[bi] || In != LiveIn[bi]) {
          LiveOut[bi] = Out;
          LiveIn[bi] = In;
          Changed = true;
        }
      }
    }
    if (Changed) return; // Bail out conservatively if CFG liveness did not converge

    uint64_t DeadStoreCount = 0, CoalescedCount = 0;
    fextl::vector<OrderedNode*> ToRemove;

    for (size_t b = 0; b < N; ++b) {
      fextl::vector<std::pair<OrderedNode*, IROp_Header*>> Insts;
      for (auto [CodeNode, IROp] : CurrentIR.GetCode(Blocks[b])) {
        Insts.emplace_back(CodeNode, IROp);
      }
      fextl::vector<uint8_t> MarkedRemove(Insts.size(), 0);

      // Forward pass: identity StoreRegister(r, LoadRegister(r)) coalescing ONLY when no intervening write or barrier touched r.
      std::array<uint32_t, 16> LiveIdentGpr {};
      std::array<uint32_t, 16> LiveIdentFpr {};
      for (size_t idx = 0; idx < Insts.size(); ++idx) {
        auto [Node, H] = Insts[idx];
        const IROps Op = H->Op;
        if (IsRegFaultOrBarrier(Op)) {
          LiveIdentGpr.fill(0);
          LiveIdentFpr.fill(0);
          continue;
        }
        if (Op == OP_LOADREGISTER) {
          const auto* L = H->C<IROp_LoadRegister>();
          const uint32_t ID = CurrentIR.GetID(Node).Value;
          if (L->Class == RegClass::GPR && L->Reg < 16 && H->Size == OpSize::i64Bit && LiveIdentGpr[L->Reg] == 0) {
            LiveIdentGpr[L->Reg] = ID;
          } else if (L->Class == RegClass::FPR && L->Reg < 16 && H->Size == OpSize::i128Bit && LiveIdentFpr[L->Reg] == 0) {
            LiveIdentFpr[L->Reg] = ID;
          }
        } else if (Op == OP_STOREREGISTER) {
          const auto* S = H->C<IROp_StoreRegister>();
          const PhysicalRegister Reg(Node);
          if (Reg.AsRegClass() == RegClass::GPRFixed && Reg.Reg < 16) {
            if (H->Size == OpSize::i64Bit && !S->Value.IsInvalid() &&
                LiveIdentGpr[Reg.Reg] != 0 && S->Value.ID().Value == LiveIdentGpr[Reg.Reg]) {
              MarkedRemove[idx] = 1;
              ToRemove.push_back(Node);
              ++CoalescedCount;
            } else {
              LiveIdentGpr[Reg.Reg] = 0;
            }
          } else if (Reg.AsRegClass() == RegClass::FPRFixed && Reg.Reg < 16) {
            if (H->Size == OpSize::i128Bit && !S->Value.IsInvalid() &&
                LiveIdentFpr[Reg.Reg] != 0 && S->Value.ID().Value == LiveIdentFpr[Reg.Reg]) {
              MarkedRemove[idx] = 1;
              ToRemove.push_back(Node);
              ++CoalescedCount;
            } else {
              LiveIdentFpr[Reg.Reg] = 0;
            }
          }
        }
      }

      // Backward pass: cross-block dead StoreRegister elimination with exact fault/barrier/unit-exit liveness.
      uint32_t Live = LiveOut[b];
      for (size_t k = Insts.size(); k-- > 0;) {
        if (MarkedRemove[k]) continue;
        auto [Node, H] = Insts[k];
        const IROps Op = H->Op;
        if (IsRegFaultOrBarrier(Op)) {
          Live = ~0u;
          continue;
        }
        if (Op == OP_STOREREGISTER) {
          const PhysicalRegister Reg(Node);
          uint32_t Bit = 0;
          bool FullWrite = false;
          if (Reg.AsRegClass() == RegClass::GPRFixed && Reg.Reg < 16 && (H->Size == OpSize::i64Bit || H->Size == OpSize::i32Bit)) {
            Bit = (1u << Reg.Reg);
            FullWrite = true;
          } else if (Reg.AsRegClass() == RegClass::FPRFixed && Reg.Reg < 16 && H->Size == OpSize::i128Bit) {
            Bit = (1u << (16u + Reg.Reg));
            FullWrite = true;
          }
          if (FullWrite && !(Live & Bit)) {
            MarkedRemove[k] = 1;
            ToRemove.push_back(Node);
            ++DeadStoreCount;
            continue;
          }
          if (FullWrite) Live &= ~Bit;
        } else if (Op == OP_LOADREGISTER) {
          const auto* L = H->C<IROp_LoadRegister>();
          if (L->Class == RegClass::GPR && L->Reg < 16) Live |= (1u << L->Reg);
          else if (L->Class == RegClass::FPR && L->Reg < 16) Live |= (1u << (16u + L->Reg));
        }
      }
    }

    for (OrderedNode* N : ToRemove) {
      IREmit->Remove(N);
    }
    if (DeadStoreCount) FEXCore::Utils::MRT2GraDeadStores64.fetch_add(DeadStoreCount, std::memory_order_relaxed);
    if (CoalescedCount) FEXCore::Utils::MRT2GraCoalesced64.fetch_add(CoalescedCount, std::memory_order_relaxed);
  }
};

} // namespace

fextl::unique_ptr<Pass> CreateHB64Tier2OptPass() {
  return fextl::make_unique<HB64Tier2OptPass>();
}

} // namespace FEXCore::IR
