// SPDX-License-Identifier: MIT
#pragma once
#include <cstdlib>
#include <atomic>
#include <cstdint>
namespace FEXCore::Winctx {
// Virtual AMD-compatible MXCSR: MM17 is implemented and advertised together.
inline constexpr uint32_t MXCSRMask = 0x2ffffu;
// Architectural FCW image after all user-mode x87 restore forms.  Reserved
// bit6 reads one; bits7/13..15 read zero.  Keep exception masks, PC/RC and IC.
// Measured on AMD by cw-load81 and cw-siblings85; Intel qualification pending.
inline constexpr uint16_t ControlWordMask = 0x1f3f;
inline constexpr uint16_t ControlWordFixedBits = 0x0040;
inline constexpr uint16_t CanonicalControlWord(uint16_t Value) {
  return (Value & ControlWordMask) | ControlWordFixedBits;
}
// Private synchronous-fault cause, not a hardware #GP selector/error code.
// Windows reports vector alignment #GP as ACCESS_VIOLATION, unlike HLT/#GP.
inline constexpr unsigned AlignmentGPError = 0x4000;
// Private native-return transport, mirrored by the versioned FEX/Wine ABI.
inline constexpr unsigned ReturnFlagsReadyOffset = 0xf20;
inline constexpr unsigned ReturnPFAFOffset = 0xf24;
inline constexpr unsigned ReturnNZCVOffset = 0xf2c;
// Initialized at context creation, before translation/execution and signals.
// SoftFloat helpers read this byte; no getenv or lazy initialization per op.
inline std::atomic<bool> Enabled {false};
inline void Initialize() {
  const char* Value = std::getenv("MACRUNNER_WINCTX_EXACT");
  Enabled.store(Value && Value[0] == '1' && !Value[1], std::memory_order_relaxed);
}
}
