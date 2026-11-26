// SPDX-License-Identifier: MIT
#pragma once

#include <FEXCore/fextl/memory.h>

namespace FEXCore {
class CPUIDEmu;
struct HostFeatures;
} // namespace FEXCore

namespace FEXCore::IR {
class Pass;

fextl::unique_ptr<Pass> CreateDeadFlagCalculationEliminination(bool Is64Bit = false);
fextl::unique_ptr<Pass> CreateMRSlotForwardPass(unsigned Level, bool Is64Bit = false); // CALLRET4 / FEX64: stack slot forwarding
fextl::unique_ptr<Pass> CreateHB64Tier2OptPass(); // FEX64 Round-13 HB64 Tier 2: GVN + LICM + DCE + DeadFlags + Dynamic YMM/XMM
fextl::unique_ptr<Pass> CreateRegisterAllocationPass(const CPUIDEmu* CPUID);
fextl::unique_ptr<Pass> CreateX87StackOptimizationPass(const HostFeatures&, OpSize GPROpSize);

namespace Validation {
  fextl::unique_ptr<Pass> CreateIRValidation();
} // namespace Validation

namespace Debug {
  fextl::unique_ptr<Pass> CreateIRDumper();
}
} // namespace FEXCore::IR
