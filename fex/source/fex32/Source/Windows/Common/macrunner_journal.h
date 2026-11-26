/*
 * MacRunner API journal — общий заголовок формата полного журнала (версия 1), 10.10.2026, CLAUDE-WW.
 * Подключается ОДНИМ файлом и unix-частью ntdll (C), и PE-переводчиком xtajit64 (C++ ARM64EC): только <stdint.h>, никаких зависимостей от Wine/Windows.
 *
 * ЖУРНАЛ = файл-кольцо в каталоге MACRUNNER_API_JOURNAL_DIR, отображённый в память MAP_SHARED:
 *   journal-<pid>-<имя образа>.ring ; 16 КБ заголовка (struct mrj_file) + кольцо из 2^k слотов по 64 байта.
 *   Запись — обычные store в отображённую память + один атомарный счётчик: ни печати, ни системных вызовов. Данные принадлежат страничному кешу ядра,
 *   поэтому ПЕРЕЖИВАЮТ падение и kill -9 процесса; сброс на диск делает ядро, отдельный поток раз в N секунд только просит msync(MS_ASYNC), при выходе/NoExec — MS_SYNC.
 *   Кольцо хранит последние nslots*64 байт; head — живой указатель, поэтому файл разбирается в любой момент.
 * ЗАПИСЬ состоит из 1..255 слотов; первый слот начинается с struct mrj_rec (32 байта заголовка + 32 байта данных p[4]); остальные слоты — сырые 64 байта e[8].
 * Записи не пересекают конец кольца «целиком»: слот k записи лежит в (idx+k) & mask (оборот допустим внутри записи).
 * ПУБЛИКАЦИЯ: пишущий делает fetch_add(head, n), заполняет ВСЕ слоты (неиспользуемые слова — нулём), и ПОСЛЕДНИМ release-ом пишет commit = idx+1 в первом слоте.
 * Читатель принимает запись, только если commit == idx+1 (иначе запись не опубликована или перезаписана следующим оборотом).
 */
#ifndef MACRUNNER_JOURNAL_H
#define MACRUNNER_JOURNAL_H
#include <stdint.h>

#define MRJ_VERSION     1u
#define MRJ_SLOT        64u
#define MRJ_FILE_HDR    16384u
#define MRJ_MAGIC       0x31524a52434d524dULL   /* "MRCMRJR1" в порядке little-endian */

/* Протокол между половинами (через NtQuerySystemInformation с номером класса, как у переписи; без ключа unix-часть вернёт STATUS_INVALID_INFO_CLASS) */
#define MRJ_CLASS_REGISTER 0x4d524301u   /* PE -> unix: получить кольцо; struct mrj_register */
#define MRJ_CLASS_SYNC     0x4d524302u   /* PE -> unix: msync(MS_SYNC) сейчас (NoExec / фатальный путь); info — необязательная метка (struct mrj_sync) */

struct mrj_file {                        /* 16 КБ в начале файла */
    uint64_t magic;
    uint32_t version, slot_size;         /* MRJ_VERSION, 64 */
    uint64_t nslots;                     /* число слотов кольца, степень двойки */
    uint64_t head;                       /* ЖИВОЙ указатель: индекс следующего слота; обновлять только __atomic_fetch_add */
    uint64_t cntfrq;                     /* частота CNTVCT_EL0, Гц */
    uint64_t t0_cntvct;                  /* CNTVCT_EL0 при создании кольца */
    uint64_t t0_unix_ns;                 /* время Unix (нс) при создании кольца */
    uint32_t pid, ring_offset;           /* ring_offset = MRJ_FILE_HDR */
    uint64_t halves;                     /* биты: 1 — писала unix-часть, 2 — PE-половина (ставит каждая при регистрации) */
    uint64_t dropped;                    /* записи, потерянные из-за недоступного кольца */
    char     proc[64];                   /* имя образа процесса */
    uint8_t  pad[MRJ_FILE_HDR - 144];    /* до 16 КБ (размер проверяется ниже) */
};

struct mrj_register {                    /* ответ unix-части на MRJ_CLASS_REGISTER (PE выделяет и передаёт) */
    uint64_t file_base;                  /* адрес struct mrj_file в этом же процессе (PE пишет в кольцо сам, без вызовов) */
    uint64_t nslots, mask;
    uint32_t version, tid_is_windows;
};
struct mrj_sync { char tag[16]; uint32_t code, pad; };

struct mrj_rec {                         /* первый слот записи, 64 байта */
    uint64_t commit;                     /* idx+1; пишется ПОСЛЕДНИМ (release) */
    uint64_t t;                          /* CNTVCT_EL0 */
    uint32_t tid;                        /* Windows TID потока (TEB->ClientId.UniqueThread) */
    int32_t  status;                     /* NTSTATUS результата (0 — успех; для событий без результата 0) */
    uint16_t type;                       /* MRJ_T_* */
    uint8_t  nslots;                     /* число слотов записи, включая этот */
    uint8_t  flags;                      /* MRJ_F_* */
    uint32_t aux;                        /* зависит от типа (pid цели, серийный номер исключения, ...) */
    uint64_t p[4];                       /* данные типа (см. таблицу) */
};
#define MRJ_F_SELF   0x01   /* вызов в СВОЙ процесс / поток */
#define MRJ_F_PE     0x80   /* записала PE-половина (иначе unix-часть ntdll) */
#define MRJ_F_FIRST  0x02   /* первый шанс (для исключений) */

/* Образ контекста x64: ровно 256 байт, одинаков для Get/Set/Continue/исключений. Заполняет PE-половина (там лежит x64-состояние гостя). */
struct mrj_ctx64 {
    uint32_t flags, mxcsr;
    uint16_t cs, ds, es, fs, gs, ss; uint32_t eflags;
    uint64_t dr0, dr1, dr2, dr3, dr6, dr7;
    uint64_t rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15, rip;
    uint16_t x87_cw, x87_sw; uint8_t x87_tw, x87_pad; uint16_t x87_errop; uint32_t x87_erroff; uint16_t x87_errsel, x87_pad2; uint32_t x87_dataoff; uint16_t x87_datasel, x87_pad3;
    uint64_t xmm_fp;                     /* CRC32C-отпечаток XMM0-15 (256 байт) */
    uint64_t st_fp;                      /* отпечаток ST0-7 (8 x 10 байт) */
    uint64_t ymm_fp;                     /* отпечаток верхних половин YMM0-15, 0 если AVX-состояния нет */
};

/*  ТИПЫ ЗАПИСЕЙ. p0..p3 — данные первого слота, e[k] — сырые слоты после первого (8 слов). «in» — на входе, «out» — на выходе.
 *  --- unix-часть ntdll (флаг PE снят) ---
 *   1 PROTECT   (2 слота)  p0 base_in p1 size_in p2 new_prot|old_prot<<32 p3 size_out ; e0[0] base_out, e0[1] target pid (0 — свой)
 *   2 ALLOC     (2)        p0 base_in p1 size_in(RegionSize) p2 type|prot<<32 p3 zero_bits ; e0[0] base_out e0[1] size_out e0[2] target pid
 *   3 FREE      (1)        p0 base p1 size p2 type p3 base_out ; aux = size_out низ 32
 *   4 QVM       (2 если class 0, иначе 1) p0 addr p1 class|len<<32 p2 retlen ; class 0: e0[0] BaseAddress e0[1] AllocationBase e0[2] RegionSize e0[3] AllocProtect|State<<32 e0[4] Protect|Type<<32
 *   5 GETCTX    (1)        p0 target_tid p1 flags_in|flags_out<<32 p2 pc_arm64 p3 sp_arm64 ; F_SELF — свой поток
 *   6 SETCTX    (1)        то же (контекст — ARM64 хоста; полный x64 пишет PE-половина записью 41)
 *   7 CONTINUE  (1)        p0 flags|test_alert<<32 p1 pc p2 sp
 *   8 RVM       (1)        p0 addr p1 size p2 retsize          aux = pid цели (0 — свой)
 *   9 WVM       (1)        то же
 *  10 FLUSH     (1)        p0 addr p1 size
 *  11 QIP 12 QIT 13 SIT 14 QSI 15 QSX (1)  p0 class p1 len p2 retlen p3 handle_or_tid
 *  16 CREATE_THREAD (1)    p0 start p1 param p2 flags p3 new_tid
 *  17 SUSPEND 18 RESUME (1) p0 target_tid p1 prev_count
 *  19 CLOSE_ERR (1)        p0 handle                           (status — в заголовке)
 *  20 RAISE     (4)        p0 first_chance p1 context_ptr ; e0.. = EXCEPTION_RECORD (152 байт) копией
 *  21 MAP 22 UNMAP (2)     p0 handle p1 base_in p2 size_in p3 prot ; e0[0] base_out e0[1] size_out
 *  23 HOSTSIG   (1)        p0 sig|code<<32 p1 fault_addr p2 pc p3 esr          (хозяйский сигнал в листовом обработчике unix)
 *  24 ABSORB_U  (1)        p0 reason p1 fault_addr p2 pc p3 guest_vprot|access<<32 ; aux = решение (0 поглощено, 1 передано дальше)
 *      reason: 1 cw_write 2 cw_exec 3 jit_wx 4 stack 5 write_watch 6 fwd_smc 7 fwd_av 8 guard_violation
 *  25 SYSCALL_FAULT(1)     резерв
 *  --- PE-половина (переводчик xtajit64; флаг PE взведён); типы 40-59, согласованы с CLAUDE-EXC ---
 *  40 X64_GETCTX (5)       p0 target_tid p1 flags_in|flags_out<<32 ; e0.. = mrj_ctx64 ПОСЛЕ вызова (то, что получила программа)
 *  41 X64_SETCTX (9)       p0 target_tid p1 flags_in ; e0.. = mrj_ctx64 ДО (состояние потока), затем mrj_ctx64 ПОСЛЕ (применённое)
 *  42 X64_EXC    (8)       p0 code|flags<<32 p1 address p2 nparams p3 info0 ; aux = серийный номер исключения потока ; e0.. = EXCEPTION_RECORD (152) + mrj_ctx64 как отдан обработчику
 *  43 X64_CONT   (5)       aux = серийный номер исключения ; e0.. = mrj_ctx64, с которым исполнение ПРОДОЛЖЕНО
 *  44 ABSORB_P   (2)       p0 reason(t_*) p1 fault_addr p2 guest_rip p3 guest_prot_4k|access<<32 ; aux — решение; e0.. резерв
 *      reason: 1 smc 2 smc_inline 3 suspend_trap 4 suspend 5 callret 6 jitguard 7 unaligned 8 overcommit 9 pass(повторный визит)
 *  46 X64_MXCSR  (1)       p0 cause|trace_kind<<8|seq_changed<<16|control_bits_changed<<17|trace_new<<32 ; p1 old (прежнее наблюдение State.mxcsr) ; p2 new (State.mxcsr сейчас) ; p3 rip последней записи MXCSR кодом гостя (0 — нет) ; aux = trace_old (значение до последней записи гостя)
 *      cause: 1 до применения контекста 2 после применения 3 системный вызов 4 поглощение (ABSORB_P) 5 исключение 6 GetThreadContext 7 первое наблюдение потока; trace_kind: 1 ldmxcsr 2 fxrstor 3 xrstor (MACRUNNER_MXCSR_TRACE=1)
 *  45 MARK       (1)       p0..p1 = метка ASCII 16 байт (NOEXEC, FATAL, ...) p2 код ; пишут обе половины
 *  Разбор: tools journal_extract.py (census/journal/). Все адреса — как есть; журнал остаётся на машине.
 */
enum mrj_type {
    MRJ_T_PROTECT = 1, MRJ_T_ALLOC, MRJ_T_FREE, MRJ_T_QVM, MRJ_T_GETCTX, MRJ_T_SETCTX, MRJ_T_CONTINUE, MRJ_T_RVM, MRJ_T_WVM, MRJ_T_FLUSH,
    MRJ_T_QIP, MRJ_T_QIT, MRJ_T_SIT, MRJ_T_QSI, MRJ_T_QSX, MRJ_T_CREATE_THREAD, MRJ_T_SUSPEND, MRJ_T_RESUME, MRJ_T_CLOSE_ERR, MRJ_T_RAISE,
    MRJ_T_MAP, MRJ_T_UNMAP, MRJ_T_HOSTSIG, MRJ_T_ABSORB_U,
    MRJ_T_X64_GETCTX = 40, MRJ_T_X64_SETCTX, MRJ_T_X64_EXC, MRJ_T_X64_CONT, MRJ_T_ABSORB_P, MRJ_T_MARK, MRJ_T_X64_MXCSR, MRJ_T_X64_ORIGIN = 47
};

struct mrj_ring { struct mrj_file *f; uint8_t *slots; uint64_t mask; };

static inline uint64_t mrj_now(void)
{
#if defined(__aarch64__) || defined(_M_ARM64) || defined(__arm64ec__)
    uint64_t v; __asm__ volatile("mrs %0, cntvct_el0" : "=r"(v)); return v;
#else
    return 0;
#endif
}
static inline struct mrj_rec *mrj_slot0(const struct mrj_ring *r, uint64_t idx) { return (struct mrj_rec *)(r->slots + (idx & r->mask) * MRJ_SLOT); }
static inline uint64_t *mrj_ext(const struct mrj_ring *r, uint64_t idx, unsigned k) { return (uint64_t *)(r->slots + ((idx + k) & r->mask) * MRJ_SLOT); }
/* занять n слотов; возвращает индекс первого */
static inline uint64_t mrj_claim(const struct mrj_ring *r, unsigned n) { return __atomic_fetch_add(&r->f->head, (uint64_t)n, __ATOMIC_RELAXED); }
/* обнулить все слова слота (кроме commit первого слота — его пишет mrj_commit) */
static inline void mrj_zero(const struct mrj_ring *r, uint64_t idx, unsigned n)
{
    unsigned k, w;
    for (k = 0; k < n; k++) { uint64_t *s = (uint64_t *)(r->slots + ((idx + k) & r->mask) * MRJ_SLOT); for (w = 0; w < 8; w++) s[w] = 0; }
}
static inline void mrj_commit(const struct mrj_ring *r, uint64_t idx) { __atomic_store_n(&mrj_slot0(r, idx)->commit, idx + 1, __ATOMIC_RELEASE); }
/* заголовок записи: после него заполнить p[]/e[] и вызвать mrj_commit */
static inline struct mrj_rec *mrj_begin(const struct mrj_ring *r, uint64_t idx, unsigned type, unsigned nslots, unsigned flags, uint32_t tid, int32_t status, uint32_t aux)
{
    struct mrj_rec *q = mrj_slot0(r, idx);
    mrj_zero(r, idx, nslots);
    q->t = mrj_now(); q->tid = tid; q->status = status; q->type = (uint16_t)type; q->nslots = (uint8_t)nslots; q->flags = (uint8_t)flags; q->aux = aux;
    return q;
}
/* отпечаток CRC32C для XMM/ST: 2 независимые цепочки, 64 бита */
static inline uint64_t mrj_fp(const void *p, unsigned bytes)
{
#if defined(__ARM_FEATURE_CRC32)
    const uint64_t *w = (const uint64_t *)p; uint32_t a = 0xffffffffu, b = 0x9e3779b9u; unsigned i;
    for (i = 0; i < bytes / 8; i++) { a = __builtin_arm_crc32cd(a, w[i]); b = __builtin_arm_crc32cd(b, w[i] ^ 0x5851f42d4c957f2dULL); }
    return ((uint64_t)a << 32) | b;
#else
    const uint64_t *w = (const uint64_t *)p; uint64_t h = 1469598103934665603ULL; unsigned i;
    for (i = 0; i < bytes / 8; i++) { h ^= w[i]; h *= 1099511628211ULL; }
    return h;
#endif
}
#ifdef __cplusplus
static_assert(sizeof(struct mrj_rec) == 64, "mrj_rec != 64");
static_assert(sizeof(struct mrj_ctx64) == 256, "mrj_ctx64 != 256");
static_assert(sizeof(struct mrj_file) == MRJ_FILE_HDR, "mrj_file != 16 KiB");
#else
_Static_assert(sizeof(struct mrj_rec) == 64, "mrj_rec != 64");
_Static_assert(sizeof(struct mrj_ctx64) == 256, "mrj_ctx64 != 256");
_Static_assert(sizeof(struct mrj_file) == MRJ_FILE_HDR, "mrj_file != 16 KiB");
#endif
#endif
