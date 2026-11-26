// SPDX-License-Identifier: MIT
#pragma once
#include <FEXCore/Debug/InternalThreadState.h>
#include <FEXCore/Utils/LongJump.h>

namespace FEX::Windows::JITGuardPage {
static constexpr bool IsAddressInGuardSpan(uintptr_t GuardPage, uintptr_t Address, uintptr_t Span) {
  return GuardPage != 0 && Address >= GuardPage && Address - GuardPage < Span;
}

static inline bool IsAddressInJITGuardPage(uintptr_t GuardPage, uintptr_t Address) {
  return IsAddressInGuardSpan(GuardPage, Address, FEXCore::Utils::JITGuardPageSize());
}

static_assert(!IsAddressInGuardSpan(0, 0, 4096));
static_assert(IsAddressInGuardSpan(0x1000, 0x1000, 4096));
static_assert(IsAddressInGuardSpan(0x1000, 0x1fff, 4096));
static_assert(!IsAddressInGuardSpan(0x1000, 0x2000, 4096));
static_assert(IsAddressInGuardSpan(0x4000, 0x7fff, 16384));
static_assert(!IsAddressInGuardSpan(0x4000, 0x8000, 16384));

static inline bool HandleJITGuardPage(FEXCore::Core::InternalThreadState* Thread, void* Address, uint64_t* GPRs, __uint128_t* FPRs, uint64_t* PC) {
  if (IsAddressInJITGuardPage(Thread->JITGuardPage, reinterpret_cast<uintptr_t>(Address))) {
    FEXCore::UncheckedLongJump::ManuallyLoadJumpBuf(Thread->RestartJump, Thread->JITGuardOverflowArgument, GPRs, FPRs, PC);
    return true;
  }

  return false;
}

} // namespace FEX::Windows::JITGuardPage
