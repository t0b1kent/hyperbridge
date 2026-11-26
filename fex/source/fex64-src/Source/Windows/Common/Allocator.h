// SPDX-License-Identifier: MIT
#pragma once
#include <winternl.h>

namespace FEX::Windows::Allocator {
void SetupHooks(HMODULE ntdll);
}

#include <cstdint>
#include <string_view>

namespace FEX::Windows::AliasPolicy {
bool Armed();
void ImageMapped(std::string_view Name);
}

// ★ MacRunner (30.09.2026) — MACRUNNER_FEX_HOOK_GUARD=1 (по умолчанию ВЫКЛЮЧЕН, поведение прежнее).
//   Дефект (доказан снимком спанов wxh-spans-r3-m1, 30.09): аллокатор FEX (rpmalloc) внутри инвалидации, под ЭКСКЛЮЗИВНЫМ CodeInvalidationMutex,
//   возвращает ОС кусок памяти (VirtualFree -> NtFreeVirtualMemory). Обёртка NtFreeVirtualMemory в ARM64EC ntdll зовёт хук NotifyMemoryFree, если не выставлен
//   InSyscallCallback (он защищает только от ВЛОЖЕННЫХ хуков, а вызов из кода эмулятора вне хука проходит) -> InvalidateAlignedInterval(Free=true) ->
//   InvalidateIntervalInternal -> тот же эксклюзивный замок, который этот же поток уже держит; WritePriorityMutex не рекурсивен -> самоблокировка.
//   Область Scope увеличивает счётчик глубины в слоте Win32 TLS (thread_local в PE-модулях FEX запрещён: каталог TLS пуст, см. Allocator.cpp) и на её время
//   хуки Notify* ЭТОГО потока возвращаются сразу: не берут ThreadCreationMutex и не зовут трекер. Пропускается только то, что делает поток внутри области, а он
//   там исполняет лишь код FEX; память гостя в области не освобождается и не защищается. Другие потоки оповещают как обычно.
//   Счётчики пропусков по видам хука и наибольшая глубина — в строке macrunner-fex-jit (hs_free/hs_alloc/hs_protect/hs_map/hs_unmap/hs_depth_max).
namespace FEX::Windows::HookGuard {
enum class Kind : unsigned { Free, Alloc, Protect, Map, Unmap, Flush, Dirty, Count }; // HG3: Flush (NtFlushInstructionCache) и Dirty (NotifyMemoryDirty) — тоже двери в трекер
// HG2: путь, на котором поднята область (для счётчиков): инвалидация (трекер), компиляция и смена буфера кода (Core.cpp через SyscallHandler::EnterRuntimeSection).
// Глубина по путям — три байта одного значения слота TLS: биты 0-7 инвалидация, 8-15 компиляция, 16-23 смена буфера кода.
enum class Path : unsigned { Invalidation, Compile, ClearCodeCache, Count };
bool Enabled();              // MACRUNNER_FEX_HOOK_GUARD=1, читается ОДИН раз в SetupHooks (не лениво: хук стреляет раньше, чем готова среда CRT)
uintptr_t Depth();           // суммарная глубина областей ЭТОГО потока (0 при выключенном гейте)
void Enter(Path P = Path::Invalidation);
void Leave(Path P = Path::Invalidation);
bool Suppress(Kind K);       // истина (и счёт по виду и по самому вложенному пути), если поток внутри области: оповещение пропустить целиком

class Scope {
public:
  explicit Scope(Path P = Path::Invalidation) : Active {Enabled()}, ScopePath {P} {
    if (Active) {
      Enter(ScopePath);
    }
  }
  ~Scope() {
    if (Active) {
      Leave(ScopePath);
    }
  }
  Scope(const Scope&) = delete;
  Scope& operator=(const Scope&) = delete;

private:
  bool Active;
  Path ScopePath;
};
} // namespace FEX::Windows::HookGuard
