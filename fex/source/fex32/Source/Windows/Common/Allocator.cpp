// SPDX-License-Identifier: MIT
#include <FEXCore/Utils/AllocatorHooks.h>
#include <FEXCore/Utils/TypeDefines.h>
#include "Windows/Common/FEXUnixLib.h"
#include "Windows/Common/Logging.h"

#include "Allocator.h"
#include <array>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <libloaderapi.h>
#include <sysinfoapi.h>
#include <synchapi.h>
#include <windef.h>
#include <winbase.h>
#include <processthreadsapi.h>
#include <winternl.h>
#include <winnt.h>
#include <wine/debug.h>

// ★★★ MacRunner N2b 2026-09-07 — СОСТОЯНИЕ СКОБКИ ЗАПИСИ ЖИВЁТ ЗДЕСЬ, А НЕ В FEXCore.
//
// Причина названа числом в FEXCore/Source/Utils/Allocator.cpp: у PE-модулей FEX каталог
// данных TLS пуст (rva 0, size 0), потому что своя минимальная CRT не заводит ни секции
// `.tls`, ни каталога. `thread_local` там — гарантированный отказ доступа на первом же
// обращении. Слот Win32 TLS этой беды не имеет: его выдаёт ntdll, а не CRT модуля.
//
// Кодирование значения слота выбрано так, чтобы НОЛЬ (что видит новый поток по умолчанию)
// означал «поток скобку ещё не проходил»: бит 0 — признак пройденного ThreadInit,
// остальные биты — глубина вложенности.
extern std::atomic<uint64_t> MacRunnerHookSuppressed[7], MacRunnerHookMaxDepth;                         // Core.cpp (HookGuard)
extern std::atomic<uint64_t> MacRunnerHookGuardScopes[3], MacRunnerHookSuppressedByPath[3];          // Core.cpp (HookGuard, HG2)
extern std::atomic<uint32_t> MacRunnerModuleAliasState;
extern std::atomic<uint64_t> MacRunnerModuleAliasCount, MacRunnerModuleAliasUtc100ns, MacRunnerModuleAliasQpc;

namespace {
constexpr uintptr_t JITWriteReadyBit = 1;
DWORD JITWriteTlsIndex = TLS_OUT_OF_INDEXES;
DWORD HookGuardTlsIndex = TLS_OUT_OF_INDEXES; // ★ MacRunner 30.09: глубина областей HookGuard; слот заводится ТОЛЬКО при MACRUNNER_FEX_HOOK_GUARD=1
// ★ Гейт читается ОДИН раз в SetupHooks (среда CRT к тому времени готова) и хранится простым bool. НЕЛЬЗЯ читать getenv лениво из хука: хук стреляет уже из
//   rpmalloc_initialize (первая строка InitCRTProcess), а `Env` PE-CRT заполняет InitEnv (.CRT$FEXB) ПОЗЖЕ — getenv тогда разыменует нулевой указатель.
bool HookGuardOn = false;
std::atomic<bool> ModuleAutoReady {false};
bool ModuleAutoAllowed = false;
std::atomic<unsigned> PendingModule {0};

bool ModuleNameEquals(std::string_view Value, std::string_view Expected) {
  if (Value.size() != Expected.size()) return false;
  for (size_t i = 0; i < Value.size(); ++i) {
    char C = Value[i];
    if (C >= 'A' && C <= 'Z') C += 'a' - 'A';
    if (C != Expected[i]) return false;
  }
  return true;
}

char* WriteNumber(char* Out, uint64_t Number) {
  char Digits[20];
  unsigned Count = 0;
  do { Digits[Count++] = '0' + Number % 10; Number /= 10; } while (Number);
  while (Count) *Out++ = Digits[--Count];
  return Out;
}

void ArmModule(unsigned Module) {
  if (!Module || !ModuleAutoReady.load(std::memory_order_acquire) || !ModuleAutoAllowed) return;
  uint32_t Expected = 0;
  if (!MacRunnerModuleAliasState.compare_exchange_strong(Expected, 1, std::memory_order_acq_rel)) return;
  FILETIME Time {};
  LARGE_INTEGER Qpc {};
  GetSystemTimeAsFileTime(&Time);
  QueryPerformanceCounter(&Qpc);
  const uint64_t Utc = (static_cast<uint64_t>(Time.dwHighDateTime) << 32) | Time.dwLowDateTime;
  MacRunnerModuleAliasUtc100ns.store(Utc, std::memory_order_relaxed);
  MacRunnerModuleAliasQpc.store(Qpc.QuadPart, std::memory_order_relaxed);
  MacRunnerModuleAliasCount.store(1, std::memory_order_relaxed);
  MacRunnerModuleAliasState.store(2, std::memory_order_release);
  // Fixed stack buffer and Raw: PE fprintf/printf terminate the custom CRT.
  char Line[256];
  const char* Prefix = Module == 1 ? "macrunner-fex-alias-arm: reason=module name=coreclr.dll pid=" :
                                     "macrunner-fex-alias-arm: reason=module name=clrjit.dll pid=";
  char* Out = Line;
  memcpy(Out, Prefix, strlen(Prefix)); Out += strlen(Prefix);
  Out = WriteNumber(Out, GetCurrentProcessId());
  constexpr char UtcLabel[] = " utc_filetime_100ns=";
  memcpy(Out, UtcLabel, sizeof(UtcLabel) - 1); Out += sizeof(UtcLabel) - 1;
  Out = WriteNumber(Out, Utc);
  constexpr char QpcLabel[] = " qpc=";
  memcpy(Out, QpcLabel, sizeof(QpcLabel) - 1); Out += sizeof(QpcLabel) - 1;
  Out = WriteNumber(Out, Qpc.QuadPart);
  *Out++ = '\n'; *Out = 0;
  FEX::Windows::Logging::Raw(Line);
}

uintptr_t JITWriteSlotGet() {
  if (JITWriteTlsIndex == TLS_OUT_OF_INDEXES) {
    return 0;
  }
  return reinterpret_cast<uintptr_t>(TlsGetValue(JITWriteTlsIndex));
}

void JITWriteSlotSet(uintptr_t Value) {
  if (JITWriteTlsIndex != TLS_OUT_OF_INDEXES) {
    TlsSetValue(JITWriteTlsIndex, reinterpret_cast<LPVOID>(Value));
  }
}
} // namespace

namespace FEX::Windows::Allocator {
void SetupHooks(HMODULE ntdll) {
  if (JITWriteTlsIndex == TLS_OUT_OF_INDEXES) {
    JITWriteTlsIndex = TlsAlloc();
  }
  FEXCore::Allocator::HookPtrs Ptrs {};

  Ptrs = {
    .VirtualName = UnixLib::VirtualName,
    .VirtualTHPControl = UnixLib::VirtualTHPControl,
// MacRunner N2b: обработчики 6 и 7 подключаются ТОЛЬКО в дарвиновской сборке.
// В апстримовой указатели остаются НУЛЕВЫМИ — и скобка записи становится буквально
// ничем, без единого лишнего вызова. Это и есть разница между «выключено» и
// «включено, но всегда врёт false»: первое ничего не стоит и ни с чем не путается.
#ifdef FEX_WINE_DARWIN
    .MarkJITMemory = UnixLib::MarkJITMemory,
    .EnableJITExec = UnixLib::EnableJITExec,
#endif
  };

  SYSTEM_INFO system_info {};
  GetSystemInfo(&system_info);
  FEXCore::Allocator::SetupHooks(system_info.dwPageSize, Ptrs);
  // Слот HookGuard — ПОСЛЕ слота JITWrite: его индекс не меняется ни при каком значении гейта.
  {
    const char* Value = getenv("MACRUNNER_FEX_HOOK_GUARD");
    HookGuardOn = Value && Value[0] == '1' && !Value[1];
#ifdef FEX_WINE_DARWIN
    const char* Auto = getenv("MACRUNNER_FEX_ALIAS_AUTO");
    ModuleAutoAllowed = !(Auto && Auto[0] == '0' && !Auto[1]);
    HookGuardOn = false; // Darwin policy is automatic; legacy app-profile vars do not select it.
    if (!ModuleAutoAllowed) MacRunnerModuleAliasState.store(3, std::memory_order_release);
#endif
    if ((HookGuardOn || ModuleAutoAllowed) && HookGuardTlsIndex == TLS_OUT_OF_INDEXES) {
      HookGuardTlsIndex = TlsAlloc();
    }
    if ((HookGuardOn || ModuleAutoAllowed) && HookGuardTlsIndex == TLS_OUT_OF_INDEXES) {
      Logging::Raw("macrunner-fex-alias-arm: TLS allocation failed\n");
      NtTerminateProcess(NtCurrentProcess(), STATUS_NO_MEMORY);
      __fastfail(0);
    }
    ModuleAutoReady.store(true, std::memory_order_release);
    ArmModule(PendingModule.load(std::memory_order_acquire));
  }
}
} // namespace FEX::Windows::Allocator

namespace FEX::Windows::HookGuard {
bool Enabled() {
  // Bookkeeping on compilation/invalidation only. Preallocate the TLS slot and
  // retain open scopes before a module arrives; generated hot code is unchanged.
  return HookGuardOn || ModuleAutoAllowed;
}

uintptr_t Depth() {
  if (HookGuardTlsIndex == TLS_OUT_OF_INDEXES) {
    return 0;
  }
  return reinterpret_cast<uintptr_t>(TlsGetValue(HookGuardTlsIndex));
}

namespace {
constexpr uintptr_t PathByteMask = 0xFF;
uintptr_t PathDepth(uintptr_t Value, unsigned P) {
  return (Value >> (8 * P)) & PathByteMask;
}
uintptr_t TotalDepth(uintptr_t Value) {
  return PathDepth(Value, 0) + PathDepth(Value, 1) + PathDepth(Value, 2);
}
} // namespace

void Enter(Path P) {
  if (HookGuardTlsIndex == TLS_OUT_OF_INDEXES) {
    return;
  }
  const unsigned Index = static_cast<unsigned>(P);
  uintptr_t Value = Depth();
  if (PathDepth(Value, Index) == PathByteMask) {
    return; // байт полон: вложенность 255 недостижима; счёт не ломаем
  }
  Value += (uintptr_t {1} << (8 * Index));
  TlsSetValue(HookGuardTlsIndex, reinterpret_cast<LPVOID>(Value));
  MacRunnerHookGuardScopes[Index].fetch_add(1, std::memory_order_relaxed);
  const uint64_t Total = TotalDepth(Value);
  for (uint64_t Max = MacRunnerHookMaxDepth.load(std::memory_order_relaxed);
       Total > Max && !MacRunnerHookMaxDepth.compare_exchange_weak(Max, Total, std::memory_order_relaxed);) {
  }
}

void Leave(Path P) {
  if (HookGuardTlsIndex == TLS_OUT_OF_INDEXES) {
    return;
  }
  const unsigned Index = static_cast<unsigned>(P);
  uintptr_t Value = Depth();
  if (PathDepth(Value, Index)) {
    Value -= (uintptr_t {1} << (8 * Index));
    TlsSetValue(HookGuardTlsIndex, reinterpret_cast<LPVOID>(Value));
  }
}

bool Suppress(Kind K) {
  if (!HookGuardOn && !AliasPolicy::Armed()) {
    return false;
  }
  const uintptr_t Value = Depth();
  if (!Value) {
    return false;
  }
  MacRunnerHookSuppressed[static_cast<unsigned>(K)].fetch_add(1, std::memory_order_relaxed);
  // К самому вложенному пути: смена буфера кода живёт внутри компиляции, та — отдельно от инвалидации.
  const unsigned Attributed = PathDepth(Value, 2) ? 2u : (PathDepth(Value, 1) ? 1u : 0u);
  MacRunnerHookSuppressedByPath[Attributed].fetch_add(1, std::memory_order_relaxed);
  return true;
}
} // namespace FEX::Windows::HookGuard

namespace FEX::Windows::AliasPolicy {
bool Armed() {
  return MacRunnerModuleAliasState.load(std::memory_order_acquire) == 2;
}
void ImageMapped(std::string_view Name) {
#ifdef FEX_WINE_DARWIN
  const unsigned Module = ModuleNameEquals(Name, "coreclr.dll") ? 1 : ModuleNameEquals(Name, "clrjit.dll") ? 2 : 0;
  if (!Module) return;
  unsigned Expected = 0;
  PendingModule.compare_exchange_strong(Expected, Module, std::memory_order_acq_rel);
  ArmModule(PendingModule.load(std::memory_order_acquire));
#else
  (void)Name;
#endif
}
} // namespace FEX::Windows::AliasPolicy

// Реализация объявлений из FEXCore/Utils/AllocatorHooks.h для ветви _WIN32.
namespace FEXCore::Allocator {
void JITWriteThreadInit() {
  JITWriteSlotSet(JITWriteReadyBit);
  if (EnableJITExec) {
    // Режим «исполнять» назначается ЯВНО на каждом потоке: умолчание ядра для нового
    // потока мы не мерили, а гейт, активность которого не доказана, считается выключенным.
    EnableJITExec(1);
  }
}

void JITWriteEnter() {
  if (!EnableJITExec) {
    return;
  }
  uintptr_t Slot = JITWriteSlotGet();
  if (!(Slot & JITWriteReadyBit)) {
    // Поток пишет код, ни разу не пройдя JITWriteThreadInit. Это НЕ безобидно: значит есть
    // вход в JIT мимо ProcessInit/ThreadInit (у ARM64EC такой вход есть прямо в
    // Module.S:39,52). Сообщаем один раз на поток и лечим здесь же.
    Slot |= JITWriteReadyBit;
    FEX::Windows::Logging::Raw("macrunner-fex-jitwrite-МИМО-INIT: первая запись без ThreadInit\n");
  }
  const uintptr_t Depth = Slot >> 1;
  JITWriteSlotSet(((Depth + 1) << 1) | JITWriteReadyBit);
  if (Depth == 0) {
    EnableJITExec(0);
  }
}

void JITWriteLeave() {
  if (!EnableJITExec) {
    return;
  }
  const uintptr_t Slot = JITWriteSlotGet();
  const uintptr_t Depth = Slot >> 1;
  if (Depth == 0) {
    // Договор нарушен — ЯВНЫЙ отказ, а не молчаливое обнуление: молчаливое обнуление
    // включило бы исполнение посреди чужой записи, и отказ вылез бы далеко от причины.
    FEX::Windows::Logging::Raw("macrunner-fex-jitwrite-ДОГОВОР: Leave при глубине 0\n");
    return;
  }
  JITWriteSlotSet(((Depth - 1) << 1) | (Slot & JITWriteReadyBit));
  if (Depth == 1) {
    EnableJITExec(1);
  }
}

void JITWriteResetForResume(bool WantExec) {
  if (!EnableJITExec) {
    return;
  }
  const uintptr_t Slot = JITWriteSlotGet();
  if ((Slot >> 1) != 0) {
    FEX::Windows::Logging::Raw("macrunner-fex-jitwrite-РАЗРЫВ: возобновление при ненулевой глубине\n");
  }
  JITWriteSlotSet(JITWriteReadyBit);
  EnableJITExec(WantExec ? 1 : 0);
}

uint32_t JITWriteCurrentDepth() {
  return static_cast<uint32_t>(JITWriteSlotGet() >> 1);
}
} // namespace FEXCore::Allocator
