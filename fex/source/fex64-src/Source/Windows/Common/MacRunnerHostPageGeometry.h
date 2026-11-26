// SPDX-License-Identifier: MIT
// Copyright (c) 2026 MacRunner contributors. Part of HyperBridge (FEX-based).
#pragma once
#include <cstdint>
namespace FEX::Windows {
// MacRunner's native Darwin ARM64 runtime has 16 KiB protection units.
#if defined(MACRUNNER_PROT_4K) && MACRUNNER_PROT_4K
inline constexpr uint64_t ProtectionPageSize = 4096;
#elif defined(FEX_WINE_DARWIN)
inline constexpr uint64_t ProtectionPageSize = 16384;
#else
inline constexpr uint64_t ProtectionPageSize = 4096;
#endif
inline constexpr uint64_t ProtectionPageMask = ~(ProtectionPageSize - 1);
}
