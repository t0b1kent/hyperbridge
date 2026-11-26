// SPDX-License-Identifier: MIT
#pragma once

namespace FEX::Windows::Logging {
void Init();
// Mapping invokes Wine notifications; call only after CTX and both trackers exist.
void InitCoverage();

// ★★★ MacRunner N2b 2026-09-07 — ЕДИНСТВЕННЫЙ ГОДНЫЙ КАНАЛ ДИАГНОСТИКИ ИЗ PE-ПОЛОВИНЫ.
//
// ЗАЧЕМ ОН ЕСТЬ. В PE-сборке FEX `fprintf` — это НЕ печать. Common/CRT/IO.cpp:388
// объявляет его UNIMPLEMENTED(), а Common/Priv.h:59 раскрывает UNIMPLEMENTED в
//     NtTerminateProcess(NtCurrentProcess(), 0); __fastfail(0);
// то есть любой fprintf из PE УБИВАЕТ ПРОЦЕСС. `stderr` там же — нулевой указатель
// (__acrt_iob_func возвращает nullptr, IO.cpp:432). Замерено: прогон с fprintf'ом
// первой строкой BTCpuProcessInit дал exit=0 и НИ ОДНОЙ строки в журнале.
//
// Raw() пишет через `__wine_dbg_write` с явной длиной: без фиксированного thread-local
// буфера `__wine_dbg_output` и его STATUS_BUFFER_OVERFLOW. Работает ДО Init(), потому
// что разрешает символ сам и ничего от конфигурации не ждёт.
void Raw(const char* Message);
} // namespace FEX::Windows::Logging
