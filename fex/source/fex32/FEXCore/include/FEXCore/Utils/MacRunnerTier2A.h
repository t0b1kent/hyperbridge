// SPDX-License-Identifier: MIT
// Modifications (c) 2026 MacRunner contributors, MIT
// ★ TIER2A (20.11.2026) MACRUNNER_FEX32_TIER2A=1 (default 0): the second tier. For two hot Engine.dll functions the unit's entry point is a
// pre-generated ARM64 blob (artifacts/.../t2/, blobs/) instead of the first tier's code; the first tier's code of the same unit stays in the
// buffer and is the fallback (the blob jumps to it on any unexpected entry state: FCW, tags, live FPSR record). MACRUNNER_FEX32_TIER2A_FAST=1
// selects the f32 (PC24) variants. Contract with the engine: artifacts/claude-lanes-20261120-tier2a/CONTRACT.md.
//   - loader: Arm64JITCore::CompileCode (JIT.cpp), after the unit's code, before the tail; guest bytes are compared with the blob's;
//   - faults of a guest access inside a blob: BTCpuResetToConsistentStateImpl (Module.cpp) puts PC on the access's recovery stub
//     (canonical state, exit to the dispatcher at the instruction's RIP: the first tier repeats it and faults as usual);
//   - suspension: the suspender stores 1 at InterruptFaultPage+64 before making the page read-only (blob polls read that flag);
//     HandleSuspendInterrupt clears it.
#pragma once
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <cstring>

namespace FEXCore::Utils::Tier2A {
struct Tier2AFault { uint32_t Insn, Stub; };
struct Tier2APoll { uint32_t Insn, Stub; };
struct Tier2AFip { uint32_t Insn, GuestFip; };
struct Tier2ARun { int32_t Off; uint32_t Len; const uint8_t* Data; };

// L4 chain contract bitmask (stored in Tier2ABlob::ChainFlags)
inline constexpr uint32_t ChainFlagFpsr       = 1u << 0; // L4-1: FPSR/SAVED only at chain boundary
inline constexpr uint32_t ChainFlagFcwByte    = 1u << 1; // L4-2: CoreState+0x4b3 maintained by Tier 1
inline constexpr uint32_t ChainFlagDirectBl   = 1u << 2; // L4-3: direct bl/ret inside TIER2A chain
inline constexpr uint32_t ChainFlagLiveEflags = 1u << 3; // L4-4: interproc live_out EFLAGS
inline constexpr uint32_t ChainFlagLazyFip    = 1u << 4; // L4-5: lazy FIP via host_pc -> guest_fip table
inline constexpr uint32_t ChainFlagGuardPoll  = 1u << 5; // L4-6: guard-page store poll (InterruptFaultPage+80)

struct Tier2ABlob {
  uint32_t Rip, Fast, Words;
  const uint32_t* Code;
  uint32_t Fallback, NPoll;
  const uint32_t* Poll;
  uint32_t Publish, NFault;
  const Tier2AFault* Fault;
  uint32_t NRuns;
  const Tier2ARun* Runs;
  uint32_t GuestLen;
  // Multi-module ASLR + version gate + L4 metadata (zero-initialized for legacy engine-only .inc entries)
  const char* ModuleName;
  uint32_t PreferredBase;
  uint32_t Rva;
  uint32_t PcMode; // 24 or 53
  uint32_t NGuard;
  const uint32_t* Guard;
  uint32_t NFip;
  const Tier2AFip* Fip;
  uint32_t NRelocAbs;
  const uint32_t* RelocAbs;
  uint32_t ChainFlags;
  uint32_t NPollMap;
  const Tier2APoll* PollMap;
  // TIER2A s8: offset of the `b` that ends the fault/deopt exits whose RIP == the function's entry (the loader patches it to the unit's first-tier
  // entry, like Fallback; the dispatcher would find the blob again at that RIP = endless loop). 0xffffffff = none.
  uint32_t EntryBr;
  // TIER2A s8: byte offset of the function's entry block inside the blob (the blob is laid out in block order; entry != 0 for 1b55800, 1ce8ad0,
  // fb29670, fb29e10). The loader entered the blob at offset 0 = the wrong block for those; it now branches to Code + EntryOff after the header store.
  uint32_t EntryOff;
};
#include "MacRunnerTier2ABlobs.inc"
inline constexpr size_t NumBlobs = sizeof(Tier2ABlobs) / sizeof(Tier2ABlobs[0]);

// 0 = off, 1 = strict, 2 = fast
inline int Mode() {
  static const int V = [] {
    const char* A = getenv("MACRUNNER_FEX32_TIER2A");
    if (!A || A[0] != '1') {
      return 0;
    }
    const char* F = getenv("MACRUNNER_FEX32_TIER2A_FAST");
    return (F && F[0] == '1') ? 2 : 1;
  }();
  return V;
}
inline constexpr size_t FlagFaultPageOffset = 64;   // the suspender's flag inside InterruptFaultPage
inline constexpr size_t GuardPollFaultOffset = 80;  // L4-6: str xzr, [x28, #page+80] faults on PAGE_READONLY
inline constexpr size_t PublishedFaultOffset = 16;  // == FEXCore::Utils::PublishedSuspendFaultOffset

// L4 opt-in feature gates (all default OFF = 0)
inline bool EnvFlag(const char* Name) {
  const char* V = getenv(Name);
  return V && V[0] == '1';
}
inline bool L4FpsrChain()   { static const bool V = EnvFlag("MACRUNNER_FEX32_TIER2A_L4_FPSR"); return V; }
inline bool L4FcwFlag()     { static const bool V = EnvFlag("MACRUNNER_FEX32_TIER2A_L4_FCW_FLAG"); return V; }
inline bool L4DirectBl()    { static const bool V = EnvFlag("MACRUNNER_FEX32_TIER2A_L4_DIRECT_BL"); return V; }
inline bool L4LiveEflags()  { static const bool V = EnvFlag("MACRUNNER_FEX32_TIER2A_L4_LIVE_EFLAGS"); return V; }
inline bool L4LazyFip()     { static const bool V = EnvFlag("MACRUNNER_FEX32_TIER2A_L4_LAZY_FIP"); return V; }
inline bool L4GuardPoll()   { static const bool V = EnvFlag("MACRUNNER_FEX32_TIER2A_L4_GUARD_POLL"); return V; }

inline uint32_t EnabledL4Mask() {
  return (L4FpsrChain() ? ChainFlagFpsr : 0u) |
         (L4FcwFlag() ? ChainFlagFcwByte : 0u) |
         (L4DirectBl() ? ChainFlagDirectBl : 0u) |
         (L4LiveEflags() ? ChainFlagLiveEflags : 0u) |
         (L4LazyFip() ? ChainFlagLazyFip : 0u) |
         (L4GuardPoll() ? ChainFlagGuardPoll : 0u);
}

// L4-2: compute CoreState+0x4b3 byte from x87 FCW:
//   bit 0 = 1 iff (FCW & 0x0F3F) != 0x003F (pc24 non-standard)
//   bit 1 = 1 iff (FCW & 0x0F3F) != 0x023F (pc53 non-standard)
inline constexpr uint8_t FcwNonstdByte(uint16_t Fcw) {
  const uint16_t M = static_cast<uint16_t>(Fcw & 0x0F3Fu);
  return static_cast<uint8_t>((M != 0x003Fu ? 1u : 0u) | (M != 0x023Fu ? 2u : 0u));
}

// WOW64 frontend (Module.cpp) registers NtQueryVirtualMemory-based module base resolver here (no kernel32 in WOW64 CPU-DLL).
using ResolveBaseFn = uint64_t (*)(uint64_t);
inline ResolveBaseFn ResolveModuleBaseHook = nullptr;
using ResolveSizeFn = uint32_t (*)(uint64_t);
inline ResolveSizeFn ResolveModuleSizeHook = nullptr;

inline uint64_t ResolveModuleBase(uint64_t Entry) {
  if (Entry < 0x10000ULL || Entry >= 0x100000000ULL || !ResolveModuleBaseHook) {
    return 0;
  }
  return ResolveModuleBaseHook(Entry);
}

inline uint32_t ResolveModuleSize(uint64_t ModBase) {
  if (ModBase < 0x10000ULL || ModBase >= 0x100000000ULL || !ResolveModuleSizeHook) {
    return 0;
  }
  return ResolveModuleSizeHook(ModBase);
}

// s28g: remember guest RIPs whose TIER2A blob was rejected (e.g. reason=1/2) so Core.cpp caches them normally in LookupCache.
inline constexpr size_t MaxRejected = 64;
inline std::atomic<uint64_t> RejectedRips[MaxRejected] {};

inline void MarkRejected(uint64_t GuestRip) {
  if (!GuestRip) {
    return;
  }
  for (size_t i = 0; i < MaxRejected; ++i) {
    uint64_t Cur = RejectedRips[i].load(std::memory_order_relaxed);
    if (Cur == GuestRip) {
      return;
    }
    if (Cur == 0 && RejectedRips[i].compare_exchange_strong(Cur, GuestRip, std::memory_order_release, std::memory_order_relaxed)) {
      return;
    }
  }
}

inline bool IsRejected(uint64_t GuestRip) {
  if (!GuestRip) {
    return false;
  }
  for (size_t i = 0; i < MaxRejected; ++i) {
    const uint64_t Cur = RejectedRips[i].load(std::memory_order_acquire);
    if (Cur == 0) {
      return false;
    }
    if (Cur == GuestRip) {
      return true;
    }
  }
  return false;
}

inline std::atomic<uint64_t> Stats[8]; // 0 loaded, 1 bytes mismatch, 2 not eligible, 3 faults redirected, 4 registry full, 5 flag set, 6 skipped by L4 mask

inline const Tier2ABlob* Find(uint64_t Rip, uint64_t ModBase = 0) {
  const int M = Mode();
  if (!M) {
    return nullptr;
  }
  const uint32_t L4Mask = EnabledL4Mask();
  const Tier2ABlob* Pc53Fallback = nullptr;
  for (const auto& B : Tier2ABlobs) {
    if ((B.ChainFlags & ~L4Mask) != 0) {
      Stats[6].fetch_add(1, std::memory_order_relaxed);
      continue; // blob requires an L4 contract key that is currently disabled
    }
    const bool RipMatch = (B.Rip == Rip) || (ModBase != 0 && B.Rva != 0 && (Rip - ModBase) == B.Rva);
    if (!RipMatch) {
      continue;
    }
    if (B.Fast == (M == 2 ? 1u : 0u)) {
      return &B;
    }
    // physxcore.dll blobs are pc53 (Fast == 0) and remain valid when MACRUNNER_FEX32_TIER2A_FAST=1
    if (M == 2 && B.PcMode == 53 && B.Fast == 0) {
      Pc53Fallback = &B;
    }
  }
  return Pc53Fallback;
}

// Registry of loaded blobs (host address of the blob's code, size, descriptor). A marker of 16 bytes just before the code is checked on every
// lookup: a code buffer that was reused leaves a stale entry whose marker no longer matches.
inline constexpr uint32_t MarkerMagic = 0x31413254; // 'T2A1' (not a valid instruction)
struct Loaded {
  uint64_t Code;      // first byte of the blob's code (after the optional prologue)
  uint64_t Marker;    // 16 bytes: magic, index of the descriptor, low and high of Code
  const Tier2ABlob* D;
  int64_t AslrDelta;  // runtime ModBase - PreferredBase (for lazy FIP & ASLR)
};
inline constexpr size_t MaxLoaded = 64;
inline Loaded Registry[MaxLoaded];
inline std::atomic<uint32_t> RegistryCount {0};
inline std::atomic<bool> RegistryLock {false};
inline std::atomic<bool> Active {false};

inline void Register(uint64_t Code, uint64_t Marker, const Tier2ABlob* D, int64_t AslrDelta = 0) {
  while (RegistryLock.exchange(true, std::memory_order_acquire)) {
  }
  uint32_t N = RegistryCount.load(std::memory_order_relaxed);
  if (N >= MaxLoaded) { // drop the oldest half
    for (uint32_t i = 0; i < MaxLoaded / 2; ++i) {
      Registry[i] = Registry[i + MaxLoaded / 2];
    }
    N = MaxLoaded / 2;
    Stats[4].fetch_add(1, std::memory_order_relaxed);
  }
  Registry[N] = {Code, Marker, D, AslrDelta};
  RegistryCount.store(N + 1, std::memory_order_release);
  Active.store(true, std::memory_order_release);
  RegistryLock.store(false, std::memory_order_release);
}

// A guest access of a blob faulted at host PC Pc: the PC of its recovery stub (0 = Pc is not such an access).
inline uint64_t FaultStub(uint64_t Pc) {
  if (!Active.load(std::memory_order_acquire)) {
    return 0;
  }
  while (RegistryLock.exchange(true, std::memory_order_acquire)) {
  }
  uint64_t Result = 0;
  const uint32_t N = RegistryCount.load(std::memory_order_acquire);
  for (uint32_t i = 0; i < N && !Result; ++i) {
    const auto& E = Registry[i];
    const uint64_t Size = uint64_t(E.D->Words) * 4;
    if (Pc < E.Code || Pc >= E.Code + Size) {
      continue;
    }
    const uint32_t* M = reinterpret_cast<const uint32_t*>(E.Marker);
    if (M[0] != MarkerMagic || M[2] != uint32_t(E.Code) || M[3] != uint32_t(E.Code >> 32)) {
      continue; // stale: the buffer was reused
    }
    const uint32_t Off = static_cast<uint32_t>(Pc - E.Code);
    for (uint32_t k = 0; k < E.D->NFault; ++k) {
      if (E.D->Fault[k].Insn == Off) {
        Result = E.Code + E.D->Fault[k].Stub;
        break;
      }
    }
  }
  RegistryLock.store(false, std::memory_order_release);
  if (Result) {
    Stats[3].fetch_add(1, std::memory_order_relaxed);
  }
  return Result;
}


// GUARD_POLL (+80): redirect guard-page store fault inside a registered blob to its poll recovery stub.
inline uint64_t PollStub(uint64_t Pc) {
  if (!Active.load(std::memory_order_acquire)) {
    return 0;
  }
  while (RegistryLock.exchange(true, std::memory_order_acquire)) {
  }
  uint64_t Result = 0;
  const uint32_t N = RegistryCount.load(std::memory_order_acquire);
  for (uint32_t i = 0; i < N && !Result; ++i) {
    const auto& E = Registry[i];
    if (!E.D->NPollMap || !E.D->PollMap) {
      continue;
    }
    const uint64_t Size = uint64_t(E.D->Words) * 4;
    if (Pc < E.Code || Pc >= E.Code + Size) {
      continue;
    }
    const uint32_t* M = reinterpret_cast<const uint32_t*>(E.Marker);
    if (M[0] != MarkerMagic || M[2] != uint32_t(E.Code) || M[3] != uint32_t(E.Code >> 32)) {
      continue;
    }
    const uint32_t Off = static_cast<uint32_t>(Pc - E.Code);
    for (uint32_t k = 0; k < E.D->NPollMap; ++k) {
      if (E.D->PollMap[k].Insn == Off) {
        Result = E.Code + E.D->PollMap[k].Stub;
        break;
      }
    }
  }
  RegistryLock.store(false, std::memory_order_release);
  return Result;
}

// Pc lies in a registered, intact blob (diagnostic counter of suspensions that stopped inside one).
inline bool InBlob(uint64_t Pc) {
  if (!Active.load(std::memory_order_acquire)) {
    return false;
  }
  while (RegistryLock.exchange(true, std::memory_order_acquire)) {
  }
  bool R = false;
  const uint32_t N = RegistryCount.load(std::memory_order_acquire);
  for (uint32_t i = 0; i < N && !R; ++i) {
    const auto& E = Registry[i];
    const uint32_t* M = reinterpret_cast<const uint32_t*>(E.Marker);
    R = Pc >= E.Code && Pc < E.Code + uint64_t(E.D->Words) * 4 && M[0] == MarkerMagic && M[2] == uint32_t(E.Code) && M[3] == uint32_t(E.Code >> 32);
  }
  RegistryLock.store(false, std::memory_order_release);
  return R;
}

// L4-5: Resolve lazy x87 FIP from host PC inside a registered blob (adjusted by ASLR delta).
inline bool ResolveLazyFip(uint64_t Pc, uint32_t& OutFip) {
  if (!Active.load(std::memory_order_acquire)) {
    return false;
  }
  while (RegistryLock.exchange(true, std::memory_order_acquire)) {
  }
  bool Found = false;
  const uint32_t N = RegistryCount.load(std::memory_order_acquire);
  for (uint32_t i = 0; i < N && !Found; ++i) {
    const auto& E = Registry[i];
    if (!E.D->NFip || !E.D->Fip) {
      continue;
    }
    const uint64_t Size = uint64_t(E.D->Words) * 4;
    if (Pc < E.Code || Pc >= E.Code + Size) {
      continue;
    }
    const uint32_t* M = reinterpret_cast<const uint32_t*>(E.Marker);
    if (M[0] != MarkerMagic || M[2] != uint32_t(E.Code) || M[3] != uint32_t(E.Code >> 32)) {
      continue;
    }
    const uint32_t Off = static_cast<uint32_t>(Pc - E.Code);
    // Find the latest FIP entry with Insn <= Off
    for (uint32_t k = E.D->NFip; k > 0; --k) {
      if (E.D->Fip[k - 1].Insn <= Off) {
        OutFip = static_cast<uint32_t>(int64_t(E.D->Fip[k - 1].GuestFip) + E.AslrDelta);
        Found = true;
        break;
      }
    }
  }
  RegistryLock.store(false, std::memory_order_release);
  return Found;
}
} // namespace FEXCore::Utils::Tier2A
