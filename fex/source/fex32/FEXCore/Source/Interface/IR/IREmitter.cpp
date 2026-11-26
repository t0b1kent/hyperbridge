// SPDX-License-Identifier: MIT
/*
$info$
meta: ir|emitter ~ C++ Functions to generate IR. See IR.json for spec.
tags: ir|emitter
$end_info$
*/

#include "Interface/IR/IREmitter.h"

#include <FEXCore/IR/IR.h>
#include <FEXCore/Utils/EnumUtils.h>
#include <FEXCore/Utils/LogManager.h>

#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <cstring>

// ★ MacRunner Opus 19.09.2026 — «последний блок» без обхода всего списка.
// CreateNewCodeBlockAfter(nullptr) шёл по Header.Next от текущего блока до конца списка на
// каждый выход за пределы многоблочной трансляции: O(блоков) на выход, O(N^2) на трансляцию.
// В профиле загрузки Elden Ring (прогон 085) это 22.8 % занятости главного потока.
// Все блоки трансляции лежат в одной цепочке (CreateJumpBlocks + CreateNewCodeBlockAfter),
// поэтому проход от ЛЮБОГО её узла приходит к тому же последнему блоку. Подсказка — узел,
// последним добавленный в конец; сбрасывается в ResetWorkingList (перед каждой трансляцией).
// MACRUNNER_FEX_BLOCKWALK_FIX: 0 (по умолчанию) = как было; 1 = идти от подсказки;
// 2 = считать обоими способами, использовать старый, считать расхождения.
std::atomic<uint64_t> MacRunnerJitWalkSteps {0};
std::atomic<uint64_t> MacRunnerJitWalkCalls {0};
std::atomic<uint64_t> MacRunnerJitWalkMismatch {0};
int MacRunnerBlockWalkMode() {
  static const int Mode = [] {
    const char* Value = getenv("MACRUNNER_FEX_BLOCKWALK_FIX");
    return (Value && Value[0] >= '0' && Value[0] <= '2' && !Value[1]) ? Value[0] - '0' : 0;
  }();
  return Mode;
}

namespace FEXCore::IR {
namespace {
// НЕ thread_local: у PE-модулей FEX нет каталога TLS (_tls_index вручную = 0), и thread_local
// пишет в TLS-блок ГЛАВНОГО модуля (слот 0). В прогоне 087 это испортило TLS Elden Ring
// (падение 0x140E649C3, чтение 0x2FEB). См. Utils/Allocator.cpp «ЗДЕСЬ БЫЛ thread_local».
// Подсказка — НОМЕР блока в собственном CodeBlocks эмиттера (+ метка владельца), одно
// 64-битное атомарное значение. Номер разыменовывается только в СВОЁМ CodeBlocks, а любой
// уже связанный блок своей цепочки ведёт к тому же концу — поэтому даже чужая подсказка
// (совпадение метки) не ломает результат, только удлиняет проход.
constexpr size_t MacRunnerHintSlots = 1024;
std::atomic<uint64_t> MacRunnerHint[MacRunnerHintSlots];
size_t MacRunnerHintSlot(const void* Owner) {
  return size_t(((reinterpret_cast<uintptr_t>(Owner) >> 4) * 0x9E3779B97F4A7C15ull) >> 54);
}
uint64_t MacRunnerHintTag(const void* Owner) {
  return (uint64_t(uint32_t(reinterpret_cast<uintptr_t>(Owner) >> 4)) | 1) << 32;
}
} // namespace

static bool IsFragmentExit(FEXCore::IR::IROps Op) {
  switch (Op) {
  case OP_EXITFUNCTION:
  case OP_BREAK: return true;
  default: return false;
  }
}

bool IsBlockExit(FEXCore::IR::IROps Op) {
  switch (Op) {
  case OP_JUMP:
  case OP_CONDJUMP: return true;
  default: return IsFragmentExit(Op);
  }
}

RegClass IREmitter::WalkFindRegClass(Ref Node) const {
  auto Class = GetOpRegClass(Node);
  switch (Class) {
  case RegClass::GPR:
  case RegClass::FPR:
  case RegClass::GPRFixed:
  case RegClass::FPRFixed:
  case RegClass::Invalid: return Class;
  default: break;
  }

  // Complex case, needs to be handled on an op by op basis
  const uintptr_t DataBegin = DualListData.DataBegin();
  const auto* IROp = Node->Op(DataBegin);

  switch (IROp->Op) {
  case IROps::OP_LOADREGISTER: {
    auto Op = IROp->C<IROp_LoadRegister>();
    return Op->Class;
    break;
  }
  case IROps::OP_LOADCONTEXT: {
    auto Op = IROp->C<IROp_LoadContext>();
    return Op->Class;
    break;
  }
  case IROps::OP_LOADCONTEXTINDEXED: {
    auto Op = IROp->C<IROp_LoadContextIndexed>();
    return Op->Class;
    break;
  }
  case IROps::OP_FILLREGISTER: {
    auto Op = IROp->C<IROp_FillRegister>();
    return Op->Class;
    break;
  }
  case IROps::OP_LOADMEM: {
    auto Op = IROp->C<IROp_LoadMem>();
    return Op->Class;
    break;
  }
  case IROps::OP_LOADMEMTSO: {
    auto Op = IROp->C<IROp_LoadMemTSO>();
    return Op->Class;
    break;
  }
  default: LOGMAN_MSG_A_FMT("Unhandled op type: {} {} in argument class validation", ToUnderlying(IROp->Op), GetOpName(Node)); break;
  }
  return RegClass::Invalid;
}

void IREmitter::ResetWorkingList() {
  DualListData.Reset();
  CodeBlocks.clear();
  CurrentWriteCursor = nullptr;
  // This is necessary since we do "null" pointer checks
  InvalidNode = reinterpret_cast<Ref>(DualListData.ListAllocate(sizeof(OrderedNode)));
  memset(InvalidNode, 0, sizeof(OrderedNode));
  CurrentCodeBlock = nullptr;
  MacRunnerHint[MacRunnerHintSlot(this)].store(0, std::memory_order_relaxed);
}

void IREmitter::ReplaceAllUsesWithRange(Ref Node, Ref NewNode, AllNodesIterator Begin, AllNodesIterator End) {
  uintptr_t ListBegin = DualListData.ListBegin();
  auto NodeId = Node->Wrapped(ListBegin).ID();

  while (Begin != End) {
    auto [RealNode, IROp] = Begin();

    const uint8_t NumArgs = IR::GetArgs(IROp->Op);
    for (uint8_t i = 0; i < NumArgs; ++i) {
      if (IROp->Args[i].ID() == NodeId) {
        Node->RemoveUse();
        NewNode->AddUse();
        IROp->Args[i].NodeOffset = NewNode->Wrapped(ListBegin).NodeOffset;

        // We can stop searching once all uses of the node are gone.
        if (Node->NumUses == 0) {
          return;
        }
      }
    }

    ++Begin;
  }
}

void IREmitter::ReplaceNodeArgument(Ref Node, uint8_t Arg, Ref NewArg) {
  uintptr_t ListBegin = DualListData.ListBegin();
  uintptr_t DataBegin = DualListData.DataBegin();

  FEXCore::IR::IROp_Header* IROp = Node->Op(DataBegin);
  OrderedNodeWrapper OldArgWrapper = IROp->Args[Arg];
  Ref OldArg = OldArgWrapper.GetNode(ListBegin);
  OldArg->RemoveUse();
  NewArg->AddUse();
  IROp->Args[Arg].NodeOffset = NewArg->Wrapped(ListBegin).NodeOffset;
}

void IREmitter::RemoveArgUses(Ref Node) {
  uintptr_t ListBegin = DualListData.ListBegin();
  uintptr_t DataBegin = DualListData.DataBegin();

  FEXCore::IR::IROp_Header* IROp = Node->Op(DataBegin);

  const uint8_t NumArgs = IR::GetArgs(IROp->Op);
  for (uint8_t i = 0; i < NumArgs; ++i) {
    auto ArgNode = IROp->Args[i].GetNode(ListBegin);
    ArgNode->RemoveUse();
  }
}

void IREmitter::RemovePostRA(Ref Node) {
  Node->Unlink(DualListData.ListBegin());
}

void IREmitter::Remove(Ref Node) {
  RemoveArgUses(Node);

  Node->Unlink(DualListData.ListBegin());
}

IREmitter::IRPair<IROp_CodeBlock> IREmitter::CreateNewCodeBlockAfter(Ref insertAfter) {
  auto OldCursor = GetWriteCursor();

  auto CodeNode = CreateCodeNode();

  if (insertAfter) {
    LinkCodeBlocks(insertAfter, CodeNode);
  } else {
    LOGMAN_THROW_A_FMT(CurrentCodeBlock != nullptr, "CurrentCodeBlock must not be null here");

    // Find last block
    const int Mode = MacRunnerBlockWalkMode();
    // CodeBlocks.back() — только что созданный и ещё НЕ связанный узел: его исключаем.
    const uint64_t Packed = MacRunnerHint[MacRunnerHintSlot(this)].load(std::memory_order_relaxed);
    const size_t HintIndex = size_t(uint32_t(Packed));
    Ref HintNode = nullptr;
    if ((Packed & ~uint64_t {0xffffffff}) == MacRunnerHintTag(this) && HintIndex + 1 < CodeBlocks.size()) {
      HintNode = CodeBlocks[HintIndex];
      if (HintNode->Op(DualListData.DataBegin())->Op != OP_CODEBLOCK) {
        HintNode = nullptr;
      }
    }
    const bool HaveHint = HintNode != nullptr;
    auto LastBlock = (Mode == 1 && HaveHint) ? HintNode : CurrentCodeBlock;
    uint64_t Steps = 0;

    while (LastBlock->Header.Next.GetNode(DualListData.ListBegin()) != InvalidNode) {
      LastBlock = LastBlock->Header.Next.GetNode(DualListData.ListBegin());
      ++Steps;
    }

    if (Mode == 2 && HaveHint) {
      auto FromHint = HintNode;
      while (FromHint->Header.Next.GetNode(DualListData.ListBegin()) != InvalidNode) {
        FromHint = FromHint->Header.Next.GetNode(DualListData.ListBegin());
      }
      if (FromHint != LastBlock) {
        MacRunnerJitWalkMismatch.fetch_add(1, std::memory_order_relaxed);
      }
    }
    MacRunnerJitWalkSteps.fetch_add(Steps, std::memory_order_relaxed);
    MacRunnerJitWalkCalls.fetch_add(1, std::memory_order_relaxed);

    // Append it after the last block
    LinkCodeBlocks(LastBlock, CodeNode);
    if (!CodeBlocks.empty() && CodeBlocks.back() == static_cast<Ref>(CodeNode)) {
      MacRunnerHint[MacRunnerHintSlot(this)].store(MacRunnerHintTag(this) | uint64_t(CodeBlocks.size() - 1), std::memory_order_relaxed);
    }
  }

  SetWriteCursor(OldCursor);

  return CodeNode;
}

void IREmitter::SetCurrentCodeBlock(Ref Node) {
  CurrentCodeBlock = Node;
  LOGMAN_THROW_A_FMT(Node->Op(DualListData.DataBegin())->Op == OP_CODEBLOCK, "Node wasn't codeblock. It was '{}'",
                     IR::GetName(Node->Op(DualListData.DataBegin())->Op));
  SetWriteCursor(Node->Op(DualListData.DataBegin())->CW<IROp_CodeBlock>()->Begin.GetNode(DualListData.ListBegin()));

  // Constants are pooled only within a single block.
  NrConstants = 0;
}

} // namespace FEXCore::IR
