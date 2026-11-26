// SPDX-License-Identifier: MIT
#pragma once
#include <cstdint>
#include <FEXCore/Utils/AllocatorHooks.h>
#include <FEXCore/Utils/EnumUtils.h>
#include "../UnixLib/FEXUnixLib.h"
#include "wine/unixlib.h"

extern "C" uint32_t MacRunnerHardwareTSOMode;
extern "C" bool MacRunnerAppleAFPEnabled;

namespace FEX::Windows::UnixLib {
extern decltype(__wine_unix_call_dispatcher) UnixCallDispatcher;
extern unixlib_handle_t UnixLibHandle;

inline NTSTATUS Call(FEXUnixLibFunctions code, void* args) {
  if (!UnixCallDispatcher) {
    return STATUS_NOT_SUPPORTED;
  }

  return UnixCallDispatcher(UnixLibHandle, FEXCore::ToUnderlying(code), args);
}

bool Init(HMODULE NtDll);

/**
 * @brief Tries to enable hardware TSO if supported.
 *
 * @return true if hardware TSO is supported and enabled.
 */
bool TryEnableHardwareTSO();

// Darwin only: immutable process decision and current native-thread admission.
uint32_t InitializeHardwareTSO();
void HardwareTSOThreadEnter(FEXHardwareTSOEntryKind Kind);

/**
 * @brief Tries to enable kernel unaligned atomic handling if supported.
 *
 * @param Flags Which unaligned types to enable
 *
 * @return true if the flags were enabled
 */
bool SetKernelUnalignedAtomicControl(uint64_t Flags);

void VirtualTHPControl(const void* Ptr, size_t Size, FEXCore::Allocator::THPControl Control);
void VirtualName(const char* Name, const void* Ptr, size_t Size);

/**
 * @brief MacRunner N2b, обработчик 6: проверить, что выделение легло в область MAP_JIT.
 *
 * Возврат true = проверено и годно. false = либо клея нет, либо область НЕ MAP_JIT,
 * и тогда первая же запись кода упрётся в W^X.
 */
bool MarkJITMemory(void* Base, size_t Size);

/**
 * @brief MacRunner N2b, обработчик 7: режим ВЫЗЫВАЮЩЕГО ПОТОКА.
 *
 * @param Enable 0 = можно писать, нельзя исполнять; 1 = исполнять, запись закрыта.
 * @return true при STATUS_SUCCESS.
 */
bool EnableJITExec(int32_t Enable);

struct SHMSlotResult {
  void* SHMBase;
  uint32_t MappedSize;
};
SHMSlotResult AllocateSHMSlots(void* SHMBase, uint32_t MapSize, uint32_t MaxSize);
void DeleteSHMStatsFile();
} // namespace FEX::Windows::UnixLib
