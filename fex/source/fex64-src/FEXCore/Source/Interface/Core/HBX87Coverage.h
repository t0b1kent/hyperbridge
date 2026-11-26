// SPDX-License-Identifier: MIT
// Diagnostic only: native shared counters, never enabled in timing runs.
#pragma once
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include "HBX87Stats.h"

namespace FEXCore::HBX87::Coverage {
constexpr uint64_t Magic = UINT64_C(0x31564f4337385848); // HX87COV1, little endian
constexpr unsigned Opcodes = 2048, Classes = 8, Outcomes = 12;
// FCW classes, in priority order: PC64, RC, unmasked, reserved PC,
// disabled PC24; otherwise PC53 or PC24. Class 7 is reserved.
enum FCWClass : unsigned { PC53, PC24, PC64, RC, Unmasked, ReservedPC, DisabledPC24, Reserved };
enum Outcome : unsigned {
 Hit53, Hit24, RejectPC64, RejectRC, RejectUnmasked, RejectReservedPC,
 RejectDisabledPC24, RejectInputDomain, RejectFPCR, RejectRange, CvtHit, CvtReject
};
struct alignas(64) Storage {
 uint64_t magic, version, pid, bytes;
 uint64_t backend; // 0 native/synthetic, 1 WOW64, 2 ARM64EC
 uint64_t reserved[3];
 alignas(64) uint64_t instructions[Opcodes][Classes];
 alignas(64) uint64_t outcomes[Outcomes];
 alignas(64) uint64_t stats[Stats::Count];
};
static_assert(offsetof(Storage, instructions) == 64);
inline Storage* Shared {};
inline bool Enabled() {
 static const bool enabled = [] {
  const char* p = std::getenv("MACRUNNER_HB_X87_COVERAGE");
  return p && p[0] == '1' && p[1] == 0;
 }();
 return enabled;
}
}
