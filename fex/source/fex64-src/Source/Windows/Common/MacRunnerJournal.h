// SPDX-License-Identifier: MIT
// MacRunner CLAUDE-EXC 11.10.2026: PE-половина полного журнала (ключ MACRUNNER_API_JOURNAL=1). Формат — journal/macrunner_journal.h (CLAUDE-WW), типы 40-45.
// Без ключа: на каждом хуке ОДНА проверка флага `MRJournal::On`; вся работа вынесена в cold-функции. На пути записи нет ни печати, ни выделений, ни загрузчика
// (в PE нет fprintf — __fastfail при Init): только обычные store в отображённую память и один fetch_add. Кольцо получено ОДИН раз вызовом
// NtQuerySystemInformation(класс 0x4d524301) в ProcessInit; unix-часть без ключа вернёт ошибку — тогда журнал просто не включается.
#pragma once
#include <cstdint>
#include <cstring>
#include "macrunner_journal.h"

namespace FEXCore::Core { struct InternalThreadState; }

namespace FEX::Windows::MRJournal {

inline mrj_ring Ring {};
inline volatile uint32_t ExcOriginOn {}; // diagnostic, default off; initialized before guest entry
inline volatile uint32_t On {};          // единственная проверка на горячем пути
inline uint32_t Serial {};               // глобальный серийный номер исключений (fetch_add)
inline uint64_t CostTicks {}, CostCount {};   // цена записей PE-половины: тики CNTVCT внутри Write*/ApplyDone и их число (выдаются в MARK: p3 = тики, aux = число)
inline uint64_t CurAccess {};            // вид доступа отказа (ExceptionInformation[0]); ставит Module.cpp под ThreadCreationMutex перед HandleRWXAccessViolation

// TEB.ClientId.UniqueThread: смещение 0x48 одинаково в x64 и ARM64 TEB (в минимальном _TEB MinGW поля ClientId нет).
inline uint32_t Tid() { return static_cast<uint32_t>(*reinterpret_cast<const uint64_t*>(reinterpret_cast<const uint8_t*>(NtCurrentTeb()) + 0x48)); }

// Регистрация кольца. env — значение MACRUNNER_API_JOURNAL. Возвращает true, если журнал включён.
bool Init(const char* Env);

// ---- образ контекста (256 байт). Заполняют две функции: из x64 CONTEXT программы и из состояния переводчика.
struct ThreadView { FEXCore::Core::InternalThreadState* Thread; };

inline uint32_t NextSerial() { return __atomic_add_fetch(&Serial, 1, __ATOMIC_RELAXED); }

void WriteExc(const EXCEPTION_RECORD& Rec, const ThreadView& View, uint32_t Serial, bool First);
void WriteOrigin(uint32_t Kind, uint32_t Flags, uint64_t FaultBits, uint64_t GuestRip, uint64_t Rax, uint32_t Serial);
void WriteGetFP(uint32_t Mxcsr, uint32_t Fcw, uint32_t Fsw, uint32_t Ftw, const uint8_t (*X87)[10], const ThreadView& View);
void WriteAbsorb(uint32_t Reason, uint64_t FaultAddress, uint64_t GuestRip, uint32_t Protect, uint32_t Access, uint32_t Decision);
void Mark(const char* Tag16, uint32_t Code, bool Sync);
void Snapshot(mrj_ctx64& Out, FEXCore::Core::InternalThreadState* T);
// 0110: сравнить State.mxcsr потока с прежним наблюдением и счётчиком записей гостя; при изменении — запись X64_MXCSR. Causes — см. macrunner_journal.h.
void NoteMxcsr(FEXCore::Core::InternalThreadState* T, uint32_t Cause);
void ApplyDone(const mrj_ctx64& Before, const CONTEXT& Given, uint32_t FlagsIn, FEXCore::Core::InternalThreadState* T);

}  // namespace FEX::Windows::MRJournal
