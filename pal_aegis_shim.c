/*
 * PalAegis In-Process Micro-Hook Shim (libpal_aegis_shim.so)
 * Architecture: x86_64 Linux ELF (Target: PalServer-Linux-Shipping via Box64)
 *
 * Phase 3 Capabilities:
 * - Constructor-based process filter (PalServer only)
 * - Dynamic _ZTV7UObject resolution & 15-byte Detour JMP Hook installation
 * - ProcessEvent interception with zero-allocation fast path
 * - Real-time call rate telemetry & UDS streaming
 * - Crash-resilient safety checks
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/mman.h>
#include <sys/uio.h>
#include <dlfcn.h>
#include <errno.h>
#include <time.h>
#include <sys/stat.h>
#include <stdint.h>
#include <signal.h>
#include <fcntl.h>
#include <math.h>
#include <stdarg.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <execinfo.h>
#include <ucontext.h>

#define PAL_AEGIS_VERSION "1.5.1"
#define DEFAULT_SOCK_PATH "/palworld/security/pal_aegis.sock"
#define FALLBACK_SOCK_PATH "/tmp/pal_aegis.sock"

#ifndef AEGIS_CRASH_TELEMETRY_VERIFIED
#define AEGIS_CRASH_TELEMETRY_VERIFIED 0
#endif

static int is_readable_memory(const void* ptr, size_t len);
static inline int is_valid_ptr(const void* ptr);
static int raid_safe_copy(void* dst, const void* src, size_t len);

/* Crash Telemetry Handler (SIGSEGV / SIGBUS / SIGABRT) */
static void aegis_crash_handler(int sig, siginfo_t* si, void* ctx_ptr) {
    ucontext_t* uc = (ucontext_t*)ctx_ptr;
#if defined(__x86_64__)
    uint64_t rip = uc ? uc->uc_mcontext.gregs[REG_RIP] : 0;
    uint64_t rax = uc ? uc->uc_mcontext.gregs[REG_RAX] : 0;
    uint64_t rbx = uc ? uc->uc_mcontext.gregs[REG_RBX] : 0;
    uint64_t rcx = uc ? uc->uc_mcontext.gregs[REG_RCX] : 0;
    uint64_t rdx = uc ? uc->uc_mcontext.gregs[REG_RDX] : 0;
    uint64_t rdi = uc ? uc->uc_mcontext.gregs[REG_RDI] : 0;
    uint64_t rsi = uc ? uc->uc_mcontext.gregs[REG_RSI] : 0;
    uint64_t rbp = uc ? uc->uc_mcontext.gregs[REG_RBP] : 0;
    uint64_t rsp = uc ? uc->uc_mcontext.gregs[REG_RSP] : 0;
#else
    (void)uc;
    uint64_t rip = 0, rax = 0, rbx = 0, rcx = 0, rdx = 0;
    uint64_t rdi = 0, rsi = 0, rbp = 0, rsp = 0;
#endif

    char crash_msg[512];
    int len = snprintf(crash_msg, sizeof(crash_msg),
             "\n🚨🚨🚨 [PalAegis CRASH TELEMETRY] Caught Signal %d at addr=%p, RIP=0x%016lx 🚨🚨🚨\n"
             "   RAX=0x%016lx RBX=0x%016lx RCX=0x%016lx RDX=0x%016lx\n"
             "   RDI=0x%016lx RSI=0x%016lx RBP=0x%016lx RSP=0x%016lx\n",
             sig, si ? si->si_addr : NULL, (unsigned long)rip,
             (unsigned long)rax, (unsigned long)rbx, (unsigned long)rcx, (unsigned long)rdx,
             (unsigned long)rdi, (unsigned long)rsi, (unsigned long)rbp, (unsigned long)rsp);
    if (len > 0) {
        write(2, crash_msg, (size_t)len);
    }

    int fd = open("/tmp/pal_aegis_crash.log", O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0600);
    if (fd >= 0 && len > 0) {
        size_t crash_write_len = (size_t)len < sizeof(crash_msg) ? (size_t)len : sizeof(crash_msg) - 1;
        write(fd, crash_msg, crash_write_len);
    }

    if (rsp && is_readable_memory((void*)rsp, 256)) {
        char stack_msg[2048];
        uint64_t* s = (uint64_t*)rsp;
        size_t off = 0;
        int n_hdr = snprintf(stack_msg + off, sizeof(stack_msg) - off, "   EXTENDED STACK DUMP (RSP=0x%016lx):\n", (unsigned long)rsp);
        if (n_hdr > 0) {
            off += (size_t)n_hdr < (sizeof(stack_msg) - off) ? (size_t)n_hdr : (sizeof(stack_msg) - off - 1);
        }
        for (int i = 0; i < 32 && off + 1 < sizeof(stack_msg); i += 2) {
            int n_line = snprintf(stack_msg + off, sizeof(stack_msg) - off,
                                  "     [rsp+0x%02x]=0x%016lx [rsp+0x%02x]=0x%016lx\n",
                                  i * 8, s[i], (i + 1) * 8, s[i + 1]);
            if (n_line > 0) {
                off += (size_t)n_line < (sizeof(stack_msg) - off) ? (size_t)n_line : (sizeof(stack_msg) - off - 1);
            }
        }
        if (off > 0) {
            write(2, stack_msg, off);
            if (fd >= 0) write(fd, stack_msg, off);
        }
    }

    void* bt[64];
    int n = backtrace(bt, 64);
    backtrace_symbols_fd(bt, n, 2);
    if (fd >= 0) {
        backtrace_symbols_fd(bt, n, fd);
        close(fd);
    }
    _exit(128 + sig);
}

static void install_crash_handlers(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = aegis_crash_handler;
    sa.sa_flags = SA_SIGINFO | SA_NODEFER | SA_RESETHAND;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
    sigaction(SIGABRT, &sa, NULL);
}

static int crash_telemetry_enabled(void) {
    const char* enabled = getenv("PAL_AEGIS_CRASH_TELEMETRY");
    return AEGIS_CRASH_TELEMETRY_VERIFIED && enabled && strcmp(enabled, "1") == 0;
}

typedef void (*ProcessEvent_t)(void* Context, void* Function, void* Parms);

/* Unreal Engine 5.1 Object & FName Layout */
typedef struct {
    uint32_t ComparisonIndex;
    uint32_t Number;
} UE_FName;

typedef struct {
    void**   VTable;         /* 0x00 */
    int32_t  ObjectFlags;    /* 0x08 */
    int32_t  InternalIndex;  /* 0x0C */
    void*    ClassPrivate;   /* 0x10 */
    UE_FName NamePrivate;    /* 0x18 */
    void*    OuterPrivate;   /* 0x20 */
} UE_UObject;

/* Configurable threshold limits (synchronized from core or defaults) */
static volatile int32_t g_max_damage_threshold = 3000000;
static volatile int32_t g_pvp_pal_damage_max = 1000;
static volatile int32_t g_pvp_building_damage_max = 100;
static volatile uint32_t g_min_attack_interval_ms = 20;
static volatile int g_protect_palbox = 1;
static volatile uint32_t g_kill_aura_max_targets = 16;
static volatile uint32_t g_max_dismantle_per_sec = 8;
static volatile uint32_t g_chat_max_len = 256;
static volatile float g_pickup_dist_max = 1500.0f;
static volatile float g_treasure_dist_max = 1500.0f;
static volatile float g_interaction_dist_max = 5000.0f;
static volatile uint32_t g_foliage_cooldown_ms = 25;
static char g_admin_pw[64] = "";

static pthread_t g_ipc_thread;
static volatile int g_running = 1;
static int g_sock_fd = -1;
static int g_initialized = 0;
static int g_hook_installed = 0;

static ProcessEvent_t g_orig_process_event = NULL;
static uint8_t g_pe_trampoline[64] __attribute__((aligned(4096)));
static ProcessEvent_t g_orig_uobject_process_event = NULL;
static uint8_t g_pe_uobject_trampoline[64] __attribute__((aligned(4096)));
static int g_uobject_pe_hook_installed = 0;
static void UObject_ProcessEvent_Hook(void* Context, void* Function, void* Parms);
static int install_uobject_pe_hook(void);
static volatile uint64_t g_pe_call_count = 0;
static volatile uint64_t g_uobject_pe_call_count = 0;
static volatile uint64_t g_pe_prev_count = 0;
static volatile uint64_t g_rpc_drop_count = 0;
static volatile uint64_t g_damage_drop_count = 0;
static volatile uint64_t g_rapid_drop_count = 0;
static volatile uint64_t g_killaura_drop_count = 0;
static volatile uint64_t g_dismantle_drop_count = 0;
static volatile uint64_t g_chat_drop_count = 0;
static volatile uint64_t g_pal_drop_count = 0;
static volatile uint64_t g_booth_drop_count = 0;
static volatile int g_block_pal_drop = 1;
static volatile int g_booth_defense_active = 1;
static volatile int32_t g_pal_absolute_min_price = 1000;
static volatile float g_item_min_price_rate = 1.0f;

/* Per-Attacker Tracking Table (prevents cross-player collision & supports multi-pellet/shotgun) */
#define AEGIS_ATTACKER_TABLE_SIZE 64
typedef struct {
    void* attacker_ptr;
    uint64_t last_hit_ms;
    uint64_t window_start_ms;
    uint32_t hits_in_window;
} AegisAttackerSlot;

static AegisAttackerSlot g_attacker_table[AEGIS_ATTACKER_TABLE_SIZE];

static inline AegisAttackerSlot* get_attacker_slot(void* ptr) {
    uintptr_t v = (uintptr_t)ptr;
    uint32_t base_idx = (uint32_t)((v >> 4) ^ (v >> 9)) % AEGIS_ATTACKER_TABLE_SIZE;
    AegisAttackerSlot* oldest_slot = &g_attacker_table[base_idx];
    for (uint32_t probe = 0; probe < 4; probe++) {
        uint32_t idx = (base_idx + probe) % AEGIS_ATTACKER_TABLE_SIZE;
        AegisAttackerSlot* slot = &g_attacker_table[idx];
        if (slot->attacker_ptr == ptr) {
            return slot;
        }
        if (slot->attacker_ptr == NULL) {
            slot->attacker_ptr = ptr;
            slot->last_hit_ms = 0;
            slot->window_start_ms = 0;
            slot->hits_in_window = 0;
            return slot;
        }
        if (slot->last_hit_ms < oldest_slot->last_hit_ms) {
            oldest_slot = slot;
        }
    }
    oldest_slot->attacker_ptr = ptr;
    oldest_slot->last_hit_ms = 0;
    oldest_slot->window_start_ms = 0;
    oldest_slot->hits_in_window = 0;
    return oldest_slot;
}

/* Per-Player Dismantle Tracking Table (prevents cross-player dismantle locking) */
#define AEGIS_DISMANTLE_TABLE_SIZE 32
typedef struct {
    void* controller_ptr;
    uint64_t sec;
    uint32_t count;
} AegisDismantleSlot;

static AegisDismantleSlot g_dismantle_table[AEGIS_DISMANTLE_TABLE_SIZE];

static inline AegisDismantleSlot* get_dismantle_slot(void* ptr) {
    uintptr_t v = (uintptr_t)ptr;
    uint32_t base_idx = (uint32_t)((v >> 4) ^ (v >> 9)) % AEGIS_DISMANTLE_TABLE_SIZE;
    AegisDismantleSlot* oldest_slot = &g_dismantle_table[base_idx];
    for (uint32_t probe = 0; probe < 4; probe++) {
        uint32_t idx = (base_idx + probe) % AEGIS_DISMANTLE_TABLE_SIZE;
        AegisDismantleSlot* slot = &g_dismantle_table[idx];
        if (slot->controller_ptr == ptr) {
            return slot;
        }
        if (slot->controller_ptr == NULL) {
            slot->controller_ptr = ptr;
            slot->sec = 0;
            slot->count = 0;
            return slot;
        }
        if (slot->sec < oldest_slot->sec) {
            oldest_slot = slot;
        }
    }
    oldest_slot->controller_ptr = ptr;
    oldest_slot->sec = 0;
    oldest_slot->count = 0;
    return oldest_slot;
}

/* --- Native APalPlayerController Pal Drop Functions (v1.0.4.102642) --- */
#define ADDR_REQUEST_DROP_OTOMO_PAL_TO_SERVER           0x06eecaf0ULL
#define ADDR_REQUEST_DROP_OTOMO_REMOVE_SLOT             0x06eeceb9ULL
#define ADDR_DROP_CHARACTER_SERVER_INTERNAL             0x076c4190ULL
#define ADDR_DROP_CHARACTER_POST_VALIDATION             0x076c42d7ULL
#define ADDR_DROP_CHARACTER_SAVE_PARAM_SERVER_INTERNAL  0x076c5d70ULL
#define ADDR_DROP_CHAR_PARAMS_CIRC_SERVER_INTERNAL      0x076c62e0ULL
#define ADDR_DROP_CHARS_CIRC_SERVER_INTERNAL            0x076c5800ULL

/* Pal Drop Native Function Trampolines (4096-byte aligned for mprotect) */
static uint8_t g_drop_char_save_param_tramp[64] __attribute__((aligned(4096), unused));
static uint8_t g_drop_char_params_circ_tramp[64] __attribute__((aligned(4096), unused));
static uint8_t g_drop_chars_circ_tramp[64] __attribute__((aligned(4096), unused));

typedef void (*DropCharacterSaveParameter_t)(void*, void*, void*, void*, void*, void*);
typedef void (*DropCharacterSaveParametersCircularly_t)(void*, void*, void*, void*, void*);
typedef void (*DropCharactersCircularly_t)(void*, void*, void*, void*, void*);

static DropCharacterSaveParameter_t g_orig_drop_character_save_param = NULL;
static DropCharacterSaveParametersCircularly_t g_orig_drop_char_params_circ = NULL;
static DropCharactersCircularly_t g_orig_drop_chars_circ = NULL;
static int g_pal_drop_hooks_installed = 0;
enum {
    PAL_DROP_HOOK_UNINSTALLED = 0,
    PAL_DROP_HOOK_INSTALLED = 1,
    PAL_DROP_HOOK_FAILED_CLEAN = 2,
    PAL_DROP_HOOK_FAILED_DIRTY = 3,
};
static volatile int g_pal_drop_hook_state = PAL_DROP_HOOK_UNINSTALLED;

enum {
    DETOUR_TEST_FAIL_RWX          = 1u << 0,
    DETOUR_TEST_CORRUPT_WRITE     = 1u << 1,
    DETOUR_TEST_FAIL_FINAL_RX     = 1u << 2,
    DETOUR_TEST_FAIL_ROLLBACK_RX  = 1u << 3,
    DETOUR_TEST_CORRUPT_ROLLBACK  = 1u << 4,
};
static volatile unsigned g_detour_test_faults = 0;

static int begin_pal_drop_hook_install(void) {
    if (g_pal_drop_hooks_installed || g_pal_drop_hook_state == PAL_DROP_HOOK_INSTALLED) {
        return 0;
    }
    if (g_pal_drop_hook_state == PAL_DROP_HOOK_FAILED_DIRTY) {
        return -2;
    }
    return 1;
}

static int finish_pal_drop_hook_install(int rc) {
    if (rc == 0) {
        g_pal_drop_hooks_installed = 1;
        g_pal_drop_hook_state = PAL_DROP_HOOK_INSTALLED;
        return 0;
    }
    if (rc == -2) {
        g_pal_drop_hooks_installed = 0;
        g_pal_drop_hook_state = PAL_DROP_HOOK_FAILED_DIRTY;
        return -2;
    }
    g_pal_drop_hooks_installed = 0;
    g_pal_drop_hook_state = PAL_DROP_HOOK_FAILED_CLEAN;
    return -1;
}

static inline uint64_t aegis_get_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
}

/* Log helper */
static void aegis_log(const char* level, const char* msg) {
    time_t now = time(NULL);
    struct tm tm_buf;
    localtime_r(&now, &tm_buf);
    char time_str[32];
    strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M:%S", &tm_buf);
    fprintf(stdout, "[%s] [%s] [PalAegis-Shim] %s\n", time_str, level, msg);
    fflush(stdout);
}

/* Connect to UDS with retry */
static int connect_to_core(void) {
    const char* sock_path = getenv("PAL_AEGIS_SOCK");
    if (!sock_path || strlen(sock_path) == 0) {
        if (access(DEFAULT_SOCK_PATH, F_OK) == 0) {
            sock_path = DEFAULT_SOCK_PATH;
        } else {
            sock_path = FALLBACK_SOCK_PATH;
        }
    }

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, sock_path, sizeof(addr.sun_path) - 1);

    if (connect(fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }

    return fd;
}

static pthread_mutex_t g_ipc_send_mutex = PTHREAD_MUTEX_INITIALIZER;

/* --- High-Performance SPSC Lock-Free Event Ring Buffer --- */
enum AegisRingEventType {
    AEGIS_EVT_NONE = 0,
    AEGIS_EVT_PAL_DROP_BLOCKED = 1,
    AEGIS_EVT_BOOTH_UNDERPRICE_BLOCKED = 2,
    AEGIS_EVT_CHAT_MESSAGE = 3,
    AEGIS_EVT_DAMAGE_HACK_BLOCKED = 4,
    AEGIS_EVT_DISMANTLE_FLOOD_BLOCKED = 5,
    AEGIS_EVT_CHAT_BLOCKED = 6,
    AEGIS_EVT_RAID_START = 7,
    AEGIS_EVT_RAID_END = 8,
    AEGIS_EVT_RAID_AIRBORNE = 9,
    AEGIS_EVT_INCIDENT_CLEANUP = 10,
    AEGIS_EVT_RAID_WAVE2 = 11,
    AEGIS_EVT_RAID_REQUESTED = 12,
    AEGIS_EVT_RAID_REGISTERED = 13,
    AEGIS_EVT_RAID_SPAWN_CONFIRMED = 14,
    AEGIS_EVT_RAID_FIGHTING = 15,
    AEGIS_EVT_RAID_CLEANED = 16,
    AEGIS_EVT_RAID_ATTACK_ATTEMPT = 17,
    AEGIS_EVT_RAID_REQUEST_RETURNED = 18,
    AEGIS_EVT_RAID_PENDING_OBSERVED = 19,
    AEGIS_EVT_RAID_SETUP_ENTERED = 20,
    AEGIS_EVT_RAID_SETUP_RETURNED = 21,
    AEGIS_EVT_RAID_OBSERVATION_LIMIT = 22,
    AEGIS_EVT_RAID_REQUEST_CLEANUP_OBSERVED = 23,
    AEGIS_EVT_RAID_PATHFIND_COMPLETE_OBSERVED = 24,
    AEGIS_EVT_RAID_STARTPOINT_REGISTERED_OBSERVED = 25,
    AEGIS_EVT_RAID_STARTPOINT_REMOVED_OBSERVED = 26,
    AEGIS_EVT_RAID_STARTPOINT_FILTER_SURVEY = 27,
    AEGIS_EVT_RAID_PATH_REQUEST_SUBMITTED_OBSERVED = 28,
    AEGIS_EVT_INCIDENT_INVALID_OBSERVED = 29,
    AEGIS_EVT_RAID_PATH_CALLBACK_OBSERVED = 30,
    AEGIS_EVT_RAID_ENHANCEMENT_APPLIED = 31,
    AEGIS_EVT_RAID_TRACKING_RETIRED = 32,
};

typedef struct {
    uint32_t event_type;
    uint32_t category;
    uint64_t ts;
    int32_t  slot;
    int32_t  trade_price;
    int32_t  fair_price;
    int64_t  damage;
    float    coord_x;
    float    coord_y;
    float    coord_z;
    int32_t  pawn_count;
    uint8_t  raid_id[16];
    uint8_t  base_guid[16];
    char     sender[64];
    char     player_uid[64];
    char     message[1024];
    char     details[256];
} AegisRingEvent;

#define AEGIS_RING_CAPACITY 512
#define AEGIS_RING_MASK (AEGIS_RING_CAPACITY - 1)

typedef struct {
    AegisRingEvent buffer[AEGIS_RING_CAPACITY];
    volatile uint32_t head; /* Producer index (Game Thread) */
    volatile uint32_t tail; /* Consumer index (Worker Thread) */
} AegisRingBuffer;

static AegisRingBuffer g_event_ring;
static volatile int g_event_ring_lock = 0;

static inline void ring_enqueue(const AegisRingEvent* evt) {
    while (__atomic_test_and_set(&g_event_ring_lock, __ATOMIC_ACQUIRE)) {
#if defined(__x86_64__)
        __builtin_ia32_pause();
#endif
    }
    uint32_t head = g_event_ring.head;
    uint32_t tail = __atomic_load_n(&g_event_ring.tail, __ATOMIC_ACQUIRE);
    if ((head - tail) >= AEGIS_RING_CAPACITY) {
        __atomic_clear(&g_event_ring_lock, __ATOMIC_RELEASE);
        return; /* Ring full, drop to protect game loop tick rate */
    }
    g_event_ring.buffer[head & AEGIS_RING_MASK] = *evt;
    __atomic_store_n(&g_event_ring.head, head + 1, __ATOMIC_RELEASE);
    __atomic_clear(&g_event_ring_lock, __ATOMIC_RELEASE);
}

static void format_guid_bytes(const uint8_t guid[16], char out[37]) {
    static const char hex[] = "0123456789abcdef";
    int out_pos = 0;
    for (int i = 0; i < 16; i++) {
        if (i == 4 || i == 6 || i == 8 || i == 10) out[out_pos++] = '-';
        out[out_pos++] = hex[guid[i] >> 4];
        out[out_pos++] = hex[guid[i] & 0x0f];
    }
    out[out_pos] = '\0';
}

/* Known static UFunction cache addresses and ComparisonIndices in PalServer-Linux-Shipping (v1.0.4.102642) */
#define PAL_FN_BROADCAST_CHAT_ADDR        0x0bfcc2a8
#define PAL_FN_SERVER_NOTICE_ADDR         0x0bfcc2b0

/* Pal Character Dropping CIDs (v1.0.4.102642) */
#define PAL_FN_DROP_CHAR_SERVER_INT_CID              0x004514fc /* DropCharacter_ServerInternal */
#define PAL_FN_DROP_CHAR_SAVE_PARAM_INT_CID          0x0045150b /* DropCharacterSaveParameter_ServerInternal */
#define PAL_FN_DROP_CHAR_PARAMS_CIRC_INT_CID         0x00451521 /* DropCharacterSaveParametersCircularly_ServerInternal */
#define PAL_FN_DROP_CHARS_CIRC_INT_CID               0x0045153c /* DropCharactersCircularly_ServerInternal */
#define PAL_FN_REQUEST_DROP_OTOMO_CID                0x0000e668 /* RequestDropOtomoPal_ToServer */
#define PAL_FN_REQUEST_DROP_TO_SERVER_CID            0x0000ddca /* RequestDrop_ToServer */

/* Trade Booth CIDs (v1.0.4.102642) */
#define PAL_FN_BOOTH_CREATE_TRADE_CID                0x00446709 /* RequestCreateTradeInfo */
#define PAL_FN_BOOTH_CREATE_TRADE_INT_CID            0x00446715 /* RequestCreateTradeInfo_ServerInternal */
#define PAL_FN_BOOTH_CHANGE_TRADE_CID                0x004466e9 /* RequestChangeTradeInfo */
#define PAL_FN_BOOTH_CHANGE_TRADE_INT_CID            0x004466f5 /* RequestChangeTradeInfo_ServerInternal */
#define PAL_CLASS_ITEM_BOOTH_MODEL_CID               0x00446679 /* PalMapObjectItemBoothModel */
#define PAL_CLASS_PAL_BOOTH_MODEL_CID                0x004472d7 /* PalMapObjectPalBoothModel */

/* Chat / Notice CIDs (v1.0.4.102642) */
#define PAL_FN_SEND_SYSTEM_CHAT_CID                  0x00452aa0 /* SendSystemToPlayerChat */
#define PAL_FN_SEND_SYSTEM_CHAT_LOC_CID              0x00452aac /* SendSystemToPlayerChat_Localize */
#define PAL_FN_SEND_CHAT_CID                         0x005f3659 /* SendChat */
#define PAL_FN_DISPLAY_SERVER_NOTICE_CID             0x01950850 /* DisplayServerNotice */
#define PAL_FN_ON_RECEIVED_SERVER_NOTICE_CID         0x0195088e /* OnReceivedServerNotice */
#define PAL_FN_BROADCAST_CHAT_CID                    0x0000bc40 /* BroadcastChatMessage */
#define PAL_FN_SERVER_NOTICE_CID                     0x0000bc4f /* ServerNotice */
#define PAL_FN_ENTER_CHAT_CID                        0x0000faed /* EnterChat_Receive */

/* Combat / Damage CIDs (v1.0.4.102642) */
#define PAL_FN_DAMAGE_TO_NPC_CID                     0x0000f7b8 /* DamageReactionComponent_ProcessDamage_ToServer_ToNPC */
#define PAL_FN_DAMAGE_TO_PLAYER_CID                  0x0000f799 /* DamageReactionComponent_ProcessDamage_ToServer_ToEnemyPlayer */
#define PAL_FN_ON_DAMAGE_INTERNAL_CID                0x004458da /* OnDamage_ServerInternal; distinct map-object schema */
#define PAL_FN_BP_APPLY_DAMAGE_CID                   0x0000b7d4 /* BP_ApplyDamageOrKill_Server */

/* Building / Foliage CIDs (v1.0.4.102642) */
#define PAL_FN_DISMANTLE_OBJECT_CID                  0x0000e249 /* RequestDismantleObject_ToServer */
#define PAL_FN_DAMAGE_FOLIAGE_CID                    0x0000e214 /* RequestDamageFoliage_ToServer */
#define PAL_FN_DAMAGE_MAPOBJECT_CID                  0x0000e224 /* RequestDamageMapObject_ToServer */

/* Raid / Invader CIDs (v1.0.4.102642) */
#define PAL_FN_BROADCAST_INVADER_START_CID           0x0000c258 /* BroadcastInvaderStart */
#define PAL_FN_BROADCAST_INVADER_END_CID             0x0000c24d /* BroadcastInvaderEnd */

#define FNAME_BLOCKS_ADDR                            0x0c0b24c0
#define FNAME_MAX_BLOCKS                             512

/* Dynamic FName ComparisonIndex (CID) State */
static uint32_t g_dyn_cid_booth_create_trade         = PAL_FN_BOOTH_CREATE_TRADE_CID;
static uint32_t g_dyn_cid_booth_create_trade_int     = PAL_FN_BOOTH_CREATE_TRADE_INT_CID;
static uint32_t g_dyn_cid_booth_change_trade         = PAL_FN_BOOTH_CHANGE_TRADE_CID;
static uint32_t g_dyn_cid_booth_change_trade_int     = PAL_FN_BOOTH_CHANGE_TRADE_INT_CID;
static uint32_t g_dyn_cid_item_booth_model           = PAL_CLASS_ITEM_BOOTH_MODEL_CID;
static uint32_t g_dyn_cid_pal_booth_model            = PAL_CLASS_PAL_BOOTH_MODEL_CID;
static uint32_t g_dyn_cid_send_chat                  = PAL_FN_SEND_CHAT_CID;
static uint32_t g_dyn_cid_enter_chat                 = PAL_FN_ENTER_CHAT_CID;
static uint32_t g_dyn_cid_broadcast_chat             = PAL_FN_BROADCAST_CHAT_CID;
static uint32_t g_dyn_cid_server_notice              = PAL_FN_SERVER_NOTICE_CID;
static uint32_t g_dyn_cid_damage_to_npc              = PAL_FN_DAMAGE_TO_NPC_CID;
static uint32_t g_dyn_cid_damage_to_player           = PAL_FN_DAMAGE_TO_PLAYER_CID;
static uint32_t g_dyn_cid_on_damage_internal         = PAL_FN_ON_DAMAGE_INTERNAL_CID;
static uint32_t g_dyn_cid_bp_apply_damage            = PAL_FN_BP_APPLY_DAMAGE_CID;
static uint32_t g_dyn_cid_dismantle_object           = PAL_FN_DISMANTLE_OBJECT_CID;
static uint32_t g_dyn_cid_damage_foliage             = PAL_FN_DAMAGE_FOLIAGE_CID;
static uint32_t g_dyn_cid_damage_mapobject           = PAL_FN_DAMAGE_MAPOBJECT_CID;
static uint32_t g_dyn_cid_broadcast_invader_start   = PAL_FN_BROADCAST_INVADER_START_CID;
static uint32_t g_dyn_cid_broadcast_invader_end     = PAL_FN_BROADCAST_INVADER_END_CID;

/* ========================================================================= */
/* --- AOB (Array of Bytes) Dynamic Signature Scanner & Resilient Cache --- */
/* ========================================================================= */

enum AegisAOBIndex {
    AOB_IS_STARTPOINT_VALID = 0,
    AOB_INVADER_PATHFIND_COMPLETE,
    AOB_SETUP_INCIDENT,
    AOB_REQUEST_INCIDENT_ENEMY,
    AOB_INVADER_MANAGER_TICK,
    AOB_SPAWN_LOCATION,
    AOB_GET_SQUAD_MEMBERS,
    AOB_FIND_BASE_CAMP_MODEL,
    AOB_BASE_CAMP_COMPONENT,
    AOB_GET_BASE_CAMP_MODEL,
    AOB_TARGET_COUNT
};

/* Global resolved virtual addresses */
static uintptr_t g_aob_addrs[AOB_TARGET_COUNT] = {
    0x072b72a0ULL, /* AOB_IS_STARTPOINT_VALID */
    0x072b6990ULL, /* AOB_INVADER_PATHFIND_COMPLETE */
    0x072b7720ULL, /* AOB_SETUP_INCIDENT */
    0x072b6660ULL, /* AOB_REQUEST_INCIDENT_ENEMY */
    0x072b4c00ULL, /* AOB_INVADER_MANAGER_TICK */
    0x074fb37cULL, /* AOB_SPAWN_LOCATION */
    0x074fc950ULL, /* AOB_GET_SQUAD_MEMBERS */
    0x074edad0ULL, /* AOB_FIND_BASE_CAMP_MODEL */
    0x074fecd0ULL, /* AOB_BASE_CAMP_COMPONENT */
    0x072aee90ULL  /* AOB_GET_BASE_CAMP_MODEL */
};

/* Variables for dynamic inline asm jumps in SpawnLocation detour */
__attribute__((used, visibility("hidden"))) volatile uintptr_t g_spawn_location_resume_addr   = 0x074fb3e6ULL;
__attribute__((used, visibility("hidden"))) volatile uintptr_t g_spawn_location_next_addr     = 0x074fb38cULL;
__attribute__((used, visibility("hidden"))) volatile uintptr_t g_base_camp_comp_addr          = 0x074fecd0ULL;
__attribute__((used, visibility("hidden"))) volatile uintptr_t g_spawn_location_vanilla_call2 = 0x069caec0ULL;

#define ADDR_PAL_INVADER_MANAGER_TICK                g_aob_addrs[AOB_INVADER_MANAGER_TICK]
#define ADDR_INVADER_PATHFIND_COMPLETE               g_aob_addrs[AOB_INVADER_PATHFIND_COMPLETE]
#define ADDR_REQUEST_INCIDENT_INVADER_ENEMY_NATIVE   g_aob_addrs[AOB_REQUEST_INCIDENT_ENEMY]
#define ADDR_INVADER_SETUP_INCIDENT                  g_aob_addrs[AOB_SETUP_INCIDENT]
#define ADDR_SETUP_INCIDENT                          g_aob_addrs[AOB_SETUP_INCIDENT]
#define ADDR_IS_STARTPOINT_VALID                     g_aob_addrs[AOB_IS_STARTPOINT_VALID]
#define ADDR_SPAWN_LOCATION                          g_aob_addrs[AOB_SPAWN_LOCATION]
#define ADDR_GET_SQUAD_MEMBERS                       g_aob_addrs[AOB_GET_SQUAD_MEMBERS]
#define ADDR_FIND_BASE_CAMP_MODEL                    g_aob_addrs[AOB_FIND_BASE_CAMP_MODEL]
#define ADDR_BASE_CAMP_COMPONENT                     g_aob_addrs[AOB_BASE_CAMP_COMPONENT]
#define ADDR_GET_BASE_CAMP_MODEL                     g_aob_addrs[AOB_GET_BASE_CAMP_MODEL]

typedef struct {
    const char* name;
    const uint8_t* pattern;
    const char* mask;
    size_t pattern_len;
    int hook_offset;
    uintptr_t fallback_addr;
    size_t expected_prologue_len;
    const uint8_t* expected_prologue;
} AegisAOBEntry;

static const uint8_t PAT_IS_STARTPOINT_VALID[] = {
    0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x53, 0x48, 0x83, 0xec, 0x38, 0x0f, 0xb7,
    0x8f, 0x98, 0x00, 0x00, 0x00, 0xf6, 0xc1, 0x02
};
static const uint8_t PROLOGUE_IS_STARTPOINT_VALID[] = {
    0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x53, 0x48, 0x83, 0xec, 0x38
};

static const uint8_t PAT_INVADER_PATHFIND_COMPLETE[] = {
    0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x53, 0x48, 0x81, 0xec, 0xc8, 0x00, 0x00,
    0x00, 0x48, 0x89, 0x54, 0x24, 0x38, 0x89, 0xf5, 0x48, 0x89, 0xfb
};
static const uint8_t PROLOGUE_INVADER_PATHFIND_COMPLETE[] = {
    0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x53, 0x48, 0x81, 0xec, 0xc8, 0x00, 0x00, 0x00
};

static const uint8_t PAT_SETUP_INCIDENT[] = {
    0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x53, 0x48, 0x81, 0xec, 0xe8, 0x00, 0x00,
    0x00, 0x49, 0x89, 0xd4, 0x48, 0x89, 0xf5, 0x48, 0x89, 0xfb, 0xe8, 0x00, 0x00, 0x00, 0x00
};
static const uint8_t PROLOGUE_SETUP_INCIDENT[] = {
    0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x53, 0x48, 0x81, 0xec, 0xe8, 0x00, 0x00,
    0x00, 0x49, 0x89, 0xd4, 0x48, 0x89, 0xf5, 0x48, 0x89, 0xfb
};

static const uint8_t PAT_REQUEST_INCIDENT_ENEMY[] = {
    0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x54, 0x53, 0x48, 0x81, 0xec, 0xb0, 0x00, 0x00, 0x00, 0x8b,
    0x87, 0xe0, 0x01, 0x00, 0x00, 0x3b, 0x87, 0x0c, 0x02, 0x00, 0x00, 0x7e
};
static const uint8_t PROLOGUE_REQUEST_INCIDENT_ENEMY[] = {
    0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x54, 0x53, 0x48, 0x81, 0xec, 0xb0, 0x00, 0x00, 0x00
};

static const uint8_t PAT_INVADER_MANAGER_TICK[] = {
    0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x53, 0x48, 0x81, 0xec, 0x88, 0x01, 0x00,
    0x00, 0x66, 0x0f, 0x7e, 0x44, 0x24, 0x3c, 0x49, 0x89, 0xfc
};
static const uint8_t PROLOGUE_INVADER_MANAGER_TICK[] = {
    0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x53, 0x48, 0x81, 0xec, 0x88, 0x01, 0x00, 0x00
};

static const uint8_t PAT_SPAWN_LOCATION[] = {
    0x48, 0x8d, 0xb3, 0xac, 0x01, 0x00, 0x00, 0x48, 0x89, 0xdf, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x48,
    0x89, 0xc7, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x48, 0x89, 0xc5
};
static const uint8_t PROLOGUE_SPAWN_LOCATION[] = {
    0x48, 0x89, 0xc7
};

static const uint8_t PAT_GET_SQUAD_MEMBERS[] = {
    0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x53, 0x50, 0x49, 0x89, 0xf5, 0x49, 0x89,
    0xfe, 0xc7, 0x46, 0x08, 0x00, 0x00, 0x00, 0x00, 0x83, 0x7e, 0x0c, 0x00, 0x74
};
static const uint8_t PROLOGUE_GET_SQUAD_MEMBERS[] = {
    0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x53, 0x50, 0x49, 0x89, 0xf5, 0x49, 0x89, 0xfe
};

static const uint8_t PAT_FIND_BASE_CAMP_MODEL[] = {
    0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x53, 0x50, 0x49, 0x89, 0xf6, 0x48, 0x89,
    0xfe, 0x48, 0x8b, 0x3d, 0x00, 0x00, 0x00, 0x00, 0xba, 0x01, 0x00, 0x00, 0x00, 0xe8, 0x00, 0x00,
    0x00, 0x00, 0x48, 0x85, 0xc0, 0x74
};
static const uint8_t PROLOGUE_FIND_BASE_CAMP_MODEL[] = {
    0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x53, 0x50, 0x49, 0x89, 0xf6, 0x48, 0x89, 0xfe
};

static const uint8_t PAT_BASE_CAMP_COMPONENT[] = {
    0x41, 0x56, 0x53, 0x50, 0x48, 0x8b, 0x9f, 0x08, 0x03, 0x00, 0x00, 0x48, 0x85, 0xdb, 0x74, 0x06,
    0xf6, 0x43, 0x0b, 0x60, 0x74, 0x0d, 0x31, 0xdb, 0x48, 0x89, 0xd8, 0x48, 0x83, 0xc4, 0x08, 0x5b
};
static const uint8_t PROLOGUE_BASE_CAMP_COMPONENT[] = {
    0x41, 0x56, 0x53, 0x50, 0x48, 0x8b, 0x9f, 0x08, 0x03, 0x00, 0x00, 0x48, 0x85, 0xdb, 0x74, 0x06
};

static const uint8_t PAT_GET_BASE_CAMP_MODEL[] = {
    0x41, 0x56, 0x53, 0x50, 0x49, 0x89, 0xfe, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x48, 0x85, 0xc0, 0x74,
    0x29, 0x48, 0x89, 0xc3, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x48, 0x8b, 0x4b, 0x10, 0x48, 0x63, 0x50,
    0x38, 0x3b, 0x51, 0x38, 0x7f, 0x14, 0x48, 0x83, 0xc0, 0x30, 0x48, 0x8b, 0x49, 0x30, 0x48, 0x39,
    0x04, 0xd1, 0x75, 0x06, 0xf6, 0x43, 0x0b, 0x60, 0x74, 0x0a, 0x31, 0xc0, 0x48, 0x83, 0xc4, 0x08,
    0x5b, 0x41, 0x5e, 0xc3, 0x4c, 0x89, 0xf7, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x48, 0x89, 0xc7, 0xe8,
    0x00, 0x00, 0x00, 0x00, 0x48, 0x85, 0xc0
};
static const uint8_t PROLOGUE_GET_BASE_CAMP_MODEL[] = {
    0x41, 0x56, 0x53, 0x50, 0x49, 0x89, 0xfe
};

static const AegisAOBEntry g_aob_targets[AOB_TARGET_COUNT] = {
    { "IsStartPointValid", PAT_IS_STARTPOINT_VALID, "xxxxxxxxxxxxxxxxxxxxxxxx", sizeof(PAT_IS_STARTPOINT_VALID), 0, 0x072b72a0ULL, sizeof(PROLOGUE_IS_STARTPOINT_VALID), PROLOGUE_IS_STARTPOINT_VALID },
    { "InvaderPathFindComplete", PAT_INVADER_PATHFIND_COMPLETE, "xxxxxxxxxxxxxxxxxxxxxxxxxxxx", sizeof(PAT_INVADER_PATHFIND_COMPLETE), 0, 0x072b6990ULL, sizeof(PROLOGUE_INVADER_PATHFIND_COMPLETE), PROLOGUE_INVADER_PATHFIND_COMPLETE },
    { "SetupIncident", PAT_SETUP_INCIDENT, "xxxxxxxxxxxxxxxxxxxxxxxxxx????", sizeof(PAT_SETUP_INCIDENT), 0, 0x072b7720ULL, sizeof(PROLOGUE_SETUP_INCIDENT), PROLOGUE_SETUP_INCIDENT },
    { "RequestIncidentInvaderEnemyNative", PAT_REQUEST_INCIDENT_ENEMY, "xxxxxxxxxxxxxxxxxxxxxxxxxxxx", sizeof(PAT_REQUEST_INCIDENT_ENEMY), 0, 0x072b6660ULL, sizeof(PROLOGUE_REQUEST_INCIDENT_ENEMY), PROLOGUE_REQUEST_INCIDENT_ENEMY },
    { "InvaderManager_Tick", PAT_INVADER_MANAGER_TICK, "xxxxxxxxxxxxxxxxxxxxxxxxx", sizeof(PAT_INVADER_MANAGER_TICK), 0, 0x072b4c00ULL, sizeof(PROLOGUE_INVADER_MANAGER_TICK), PROLOGUE_INVADER_MANAGER_TICK },
    { "SpawnLocation", PAT_SPAWN_LOCATION, "xxxxxxxxxxx????xxxx????xxx", sizeof(PAT_SPAWN_LOCATION), 15, 0x074fb37cULL, sizeof(PROLOGUE_SPAWN_LOCATION), PROLOGUE_SPAWN_LOCATION },
    { "GetSquadMembers", PAT_GET_SQUAD_MEMBERS, "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", sizeof(PAT_GET_SQUAD_MEMBERS), 0, 0x074fc950ULL, sizeof(PROLOGUE_GET_SQUAD_MEMBERS), PROLOGUE_GET_SQUAD_MEMBERS },
    { "FindBaseCampModel", PAT_FIND_BASE_CAMP_MODEL, "xxxxxxxxxxxxxxxxxxxx????xxxxxx????xxxx", sizeof(PAT_FIND_BASE_CAMP_MODEL), 0, 0x074edad0ULL, sizeof(PROLOGUE_FIND_BASE_CAMP_MODEL), PROLOGUE_FIND_BASE_CAMP_MODEL },
    { "BaseCampComponent", PAT_BASE_CAMP_COMPONENT, "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", sizeof(PAT_BASE_CAMP_COMPONENT), 0, 0x074fecd0ULL, sizeof(PROLOGUE_BASE_CAMP_COMPONENT), PROLOGUE_BASE_CAMP_COMPONENT },
    { "GetBaseCampModel", PAT_GET_BASE_CAMP_MODEL, "xxxxxxxx????xxxxxxxxx????xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx????xxxx????xxx", sizeof(PAT_GET_BASE_CAMP_MODEL), 0, 0x072aee90ULL, sizeof(PROLOGUE_GET_BASE_CAMP_MODEL), PROLOGUE_GET_BASE_CAMP_MODEL }
};

#define AEGIS_AOB_CACHE_MAGIC 0x47454150ULL /* "PAEG" in uint64 */
#define AEGIS_AOB_CACHE_VERSION 1
#define AEGIS_AOB_CACHE_FILE1 "/palworld/security/palaegis_aob_cache.bin"
#define AEGIS_AOB_CACHE_FILE2 "/dev/shm/palaegis_aob_cache.bin"

typedef struct {
    uint64_t magic;
    uint32_t version;
    uint32_t count;
    uint64_t exe_size;
    uint64_t exe_mtime;
    uint64_t addrs[AOB_TARGET_COUNT];
} AegisAOBCacheHeader;

typedef struct {
    uintptr_t start;
    uintptr_t end;
} AegisMemSegment;

#define MAX_CODE_SEGMENTS 64

static int aegis_get_rx_segments(AegisMemSegment* segs, int max_segs) {
    FILE* fp = fopen("/proc/self/maps", "r");
    if (!fp) return 0;
    char line[512];
    int count = 0;
    while (fgets(line, sizeof(line), fp) && count < max_segs) {
        if (!strstr(line, "r-xp")) continue;
        if (!strstr(line, "PalServer")) continue;

        uintptr_t start = 0, end = 0;
        if (sscanf(line, "%lx-%lx", &start, &end) == 2) {
            segs[count].start = start;
            segs[count].end = end;
            count++;
        }
    }
    fclose(fp);
    return count;
}

static uintptr_t aegis_scan_single_pattern(const AegisMemSegment* segs, int seg_count,
                                           const uint8_t* pat, const char* mask,
                                           size_t pat_len, int offset) {
    if (!segs || seg_count <= 0 || !pat || !mask || pat_len == 0) return 0;
    uintptr_t match_va = 0;
    int match_count = 0;

    for (int s = 0; s < seg_count; s++) {
        uintptr_t start = segs[s].start;
        uintptr_t end = segs[s].end;
        if (end <= start || (end - start) < pat_len) continue;

        const uint8_t* buf = (const uint8_t*)start;
        size_t limit = (end - start) - pat_len;

        for (size_t i = 0; i <= limit; i++) {
            if (mask[0] == 'x' && buf[i] != pat[0]) continue;

            int matched = 1;
            for (size_t j = 1; j < pat_len; j++) {
                if (mask[j] == 'x' && buf[i + j] != pat[j]) {
                    matched = 0;
                    break;
                }
            }
            if (matched) {
                match_count++;
                match_va = start + i + offset;
            }
        }
    }
    return (match_count == 1) ? match_va : 0;
}

static void aegis_save_aob_cache(const char* path, uint64_t exe_size, uint64_t exe_mtime) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0600);
    if (fd < 0) return;
    AegisAOBCacheHeader header;
    memset(&header, 0, sizeof(header));
    header.magic = AEGIS_AOB_CACHE_MAGIC;
    header.version = AEGIS_AOB_CACHE_VERSION;
    header.count = AOB_TARGET_COUNT;
    header.exe_size = exe_size;
    header.exe_mtime = exe_mtime;
    for (int i = 0; i < AOB_TARGET_COUNT; i++) {
        header.addrs[i] = (uint64_t)g_aob_addrs[i];
    }
    ssize_t w = write(fd, &header, sizeof(header));
    (void)w;
    close(fd);
}

static int aegis_try_load_aob_cache(const char* path, uint64_t exe_size, uint64_t exe_mtime) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    AegisAOBCacheHeader header;
    ssize_t r = read(fd, &header, sizeof(header));
    close(fd);
    if (r != sizeof(header)) return 0;
    if (header.magic != AEGIS_AOB_CACHE_MAGIC ||
        header.version != AEGIS_AOB_CACHE_VERSION ||
        header.count != AOB_TARGET_COUNT ||
        header.exe_size != exe_size ||
        header.exe_mtime != exe_mtime) {
        return 0;
    }

    /* Verify prologues of all cached targets */
    for (int i = 0; i < AOB_TARGET_COUNT; i++) {
        uintptr_t addr = (uintptr_t)header.addrs[i];
        if (!addr) return 0;
        const AegisAOBEntry* e = &g_aob_targets[i];
        if (!is_readable_memory((const void*)addr, e->expected_prologue_len)) return 0;
        if (memcmp((const void*)addr, e->expected_prologue, e->expected_prologue_len) != 0) return 0;
    }

    for (int i = 0; i < AOB_TARGET_COUNT; i++) {
        g_aob_addrs[i] = (uintptr_t)header.addrs[i];
    }
    return 1;
}

static void aegis_init_aob_scanner(void) {
    struct stat st;
    uint64_t exe_size = 0, exe_mtime = 0;
    if (stat("/proc/self/exe", &st) == 0) {
        exe_size = (uint64_t)st.st_size;
        exe_mtime = (uint64_t)st.st_mtime;
    }

    /* 1. Try loading from cache files */
    if (aegis_try_load_aob_cache(AEGIS_AOB_CACHE_FILE1, exe_size, exe_mtime) ||
        aegis_try_load_aob_cache(AEGIS_AOB_CACHE_FILE2, exe_size, exe_mtime)) {
        aegis_log("INFO", "⚡ [PalAegis] AOB cache hit! Loaded 10 verified target addresses in 0ms.");
        goto update_derived;
    }

    aegis_log("INFO", "🔍 [PalAegis] AOB cache miss or stale. Initiating in-memory pattern scanning...");

    /* 2. Scan /proc/self/maps r-xp segments */
    AegisMemSegment segs[MAX_CODE_SEGMENTS];
    int seg_count = aegis_get_rx_segments(segs, MAX_CODE_SEGMENTS);
    int resolved_count = 0;

    for (int i = 0; i < AOB_TARGET_COUNT; i++) {
        const AegisAOBEntry* e = &g_aob_targets[i];
        uintptr_t found_va = aegis_scan_single_pattern(segs, seg_count, e->pattern, e->mask, e->pattern_len, e->hook_offset);

        if (found_va != 0) {
            /* Verify prologue */
            if (is_readable_memory((const void*)found_va, e->expected_prologue_len) &&
                memcmp((const void*)found_va, e->expected_prologue, e->expected_prologue_len) == 0) {
                g_aob_addrs[i] = found_va;
                resolved_count++;
                char msg[256];
                snprintf(msg, sizeof(msg), "  ✅ [AOB] %-30s -> 0x%08lx (Scanned)", e->name, (unsigned long)found_va);
                aegis_log("INFO", msg);
                continue;
            }
        }

        /* Fallback check */
        if (e->fallback_addr &&
            is_readable_memory((const void*)e->fallback_addr, e->expected_prologue_len) &&
            memcmp((const void*)e->fallback_addr, e->expected_prologue, e->expected_prologue_len) == 0) {
            g_aob_addrs[i] = e->fallback_addr;
            resolved_count++;
            char msg[256];
            snprintf(msg, sizeof(msg), "  ⚠️ [AOB] %-30s -> 0x%08lx (Fallback Verified)", e->name, (unsigned long)e->fallback_addr);
            aegis_log("WARN", msg);
        } else {
            g_aob_addrs[i] = 0;
            char msg[256];
            snprintf(msg, sizeof(msg), "  ❌ [AOB] %-30s -> RESOLUTION FAILED! Hook will be safely bypassed.", e->name);
            aegis_log("ERROR", msg);
        }
    }

    char summary[256];
    snprintf(summary, sizeof(summary), "🛡️ [PalAegis] AOB Scanner complete: %d/%d target hooks dynamically resolved.",
             resolved_count, AOB_TARGET_COUNT);
    aegis_log("INFO", summary);

    /* 3. Save cache if all 10 resolved */
    if (resolved_count == AOB_TARGET_COUNT && exe_size > 0) {
        aegis_save_aob_cache(AEGIS_AOB_CACHE_FILE1, exe_size, exe_mtime);
        aegis_save_aob_cache(AEGIS_AOB_CACHE_FILE2, exe_size, exe_mtime);
    }

update_derived:
    if (g_aob_addrs[AOB_SPAWN_LOCATION]) {
        uintptr_t spawn_va = g_aob_addrs[AOB_SPAWN_LOCATION];
        g_spawn_location_resume_addr = spawn_va + 0x6a;
        g_spawn_location_next_addr   = spawn_va + 16;
        if (spawn_va > 5 && is_readable_memory((const void*)(spawn_va - 5), 16)) {
            const uint8_t* p_call1 = (const uint8_t*)(spawn_va - 5);
            if (p_call1[0] == 0xE8) {
                int32_t rel1 = 0;
                memcpy(&rel1, p_call1 + 1, sizeof(rel1));
                g_base_camp_comp_addr = (uintptr_t)((intptr_t)spawn_va + (intptr_t)rel1);
            }
            const uint8_t* p_call2 = (const uint8_t*)(spawn_va + 3);
            if (p_call2[0] == 0xE8) {
                int32_t rel2 = 0;
                memcpy(&rel2, p_call2 + 1, sizeof(rel2));
                g_spawn_location_vanilla_call2 = (uintptr_t)((intptr_t)(spawn_va + 8) + (intptr_t)rel2);
            }
        }
    }
    if (g_aob_addrs[AOB_BASE_CAMP_COMPONENT]) {
        g_base_camp_comp_addr = g_aob_addrs[AOB_BASE_CAMP_COMPONENT];
    }
}

/* UPalInvaderManager Hook & Incident Watchdog Definitions */
#define ADDR_REMOVE_INVADER_INCIDENT                 0x072b6220ULL
#define ADDR_GET_INVADER_MANAGER                     0x076abdf0ULL
#define VTABLE_PAL_INVADER_MANAGER                   0x01a039c8ULL
#define VTABLE_UPAL_AI_COMBAT_MODULE_INVADER        0x013ca4d8ULL
#define ADDR_BROADCAST_INVADER_START                 0x072b7d70ULL
#define ADDR_BROADCAST_INVADER_END                   0x072b7d00ULL

typedef void (*BroadcastInvaderStart_t)(void* mgr, void* parms);
typedef void (*BroadcastInvaderEnd_t)(void* mgr, void* parms);

static BroadcastInvaderStart_t g_orig_broadcast_invader_start = (BroadcastInvaderStart_t)ADDR_BROADCAST_INVADER_START;
static BroadcastInvaderEnd_t   g_orig_broadcast_invader_end   = (BroadcastInvaderEnd_t)ADDR_BROADCAST_INVADER_END;

typedef void (*InvaderManager_Tick_t)(void* this_mgr, float delta_seconds);
typedef void (*RemoveInvaderIncident_t)(void* mgr, void* incident);
typedef void* (*GetInvaderManager_t)(const void* WorldContextObject);

static void* g_pal_invader_mgr = NULL;
static void* g_last_incident_ptr = NULL;
static uint64_t g_last_incident_start_ms = 0;
static uint64_t g_last_incident_watchdog_ms = 0;
static uint64_t g_last_incident_candidate_log_ms = 0;
static uint64_t g_stranded_guid_detect_ms = 0;
static int g_invader_tick_hook_installed = 0;

static uint8_t g_invader_tick_trampoline[64] __attribute__((aligned(4096)));
static InvaderManager_Tick_t g_orig_invader_manager_tick = NULL;

#define ADDR_INVADER_REQUEST_CLEANUP                 0x072ba9c0ULL
#define VTABLE_APAL_INVADER_STARTPOINT               0x0160c1b0ULL
#define ADDR_INVADER_STARTPOINT_REGISTER             0x072bb500ULL
#define ADDR_INVADER_STARTPOINT_REMOVE               0x072bb5e0ULL
#define ADDR_REQUEST_INCIDENT_INVADER_ENEMY_BP       0x06af45c0ULL
#define ADDR_CREATE_INCIDENT_DYNAMIC_PARAM           0x072b7c00ULL
#define ADDR_SET_HAS_INCIDENT                        0x072a3aa0ULL
#define ADDR_TMAP_EMPLACE                            0x072e12d0ULL
#define ADDR_UNREAL_WEAK_OBJ_GET                     0x07bd6510ULL
#define ADDR_GET_INVADER_SETTINGS                    0x076724f0ULL
#define ADDR_INVADER_PATH_REQUEST                    0x076d4940ULL
#define VTABLE_INVADER_PATH_DELEGATE                 0x01a044b8ULL
#define ADDR_INVADER_PATH_DELEGATE_EXECUTE           0x072e2be0ULL
#define ADDR_INVADER_PATH_DELEGATE_EXECUTE_SAFE      0x072e2c90ULL
typedef void (*InvaderPathFindComplete_t)(void* mgr, uint32_t bSuccess, void* param);
typedef int (*RequestIncidentInvaderEnemyNative_t)(void* mgr, const void* base_guid, void* observer);
typedef void* (*CreateIncidentDynamicParam_t)(void* mgr);
typedef void* (*RequestIncidentInvaderEnemyBP_t)(void* mgr, void* obs, void* param);
typedef int (*InvaderSetupIncident_t)(void* mgr, const void* base_guid, void* observer);
typedef void (*InvaderRequestCleanup_t)(void* request);
typedef void (*SetHasIncident_t)(void* obs, int bHas);
typedef void (*MapEmplace_t)(void* map, const void* pair, int extra);
typedef void* (*WeakObjGet_t)(void* weak_ptr);
typedef void (*InvaderStartPointLifecycle_t)(void* actor);
typedef void* (*GetInvaderSettings_t)(void* context);
/* The only verified caller at 0x72bb126 consumes AL. Keep the trampoline and
 * hook return contract byte-sized so undefined upper EAX bits are never
 * promoted into observation semantics. */
typedef uint8_t (*InvaderPathRequest_t)(void* context, const double* start,
                                        const double* end, void* delegate,
                                        void* option_a, void* option_b);
typedef void (*InvaderPathDelegateExecute_t)(void* delegate, void* unused,
                                             uint32_t result_code,
                                             const void* shared_path);
typedef uint8_t (*InvaderPathDelegateExecuteSafe_t)(void* delegate, void* unused,
                                                     uint32_t result_code,
                                                     const void* shared_path);

static InvaderPathFindComplete_t g_orig_invader_pathfind_complete = NULL;
static uint8_t g_invader_pathfind_trampoline[64] __attribute__((aligned(4096)));
static int g_invader_pathfind_hook_installed = 0;
static InvaderSetupIncident_t g_orig_invader_setup_incident = NULL;
static uint8_t g_invader_setup_trampoline[64] __attribute__((aligned(4096)));
static int g_invader_setup_hook_installed = 0;
static InvaderRequestCleanup_t g_orig_invader_request_cleanup = NULL;
static uint8_t g_invader_request_cleanup_trampoline[64] __attribute__((aligned(4096)));
static int g_invader_request_cleanup_hook_installed = 0;
static InvaderStartPointLifecycle_t g_orig_invader_startpoint_register = NULL;
static InvaderStartPointLifecycle_t g_orig_invader_startpoint_remove = NULL;
static GetInvaderManager_t g_get_invader_manager_for_startpoint =
    (GetInvaderManager_t)ADDR_GET_INVADER_MANAGER;
static int g_invader_startpoint_hooks_installed = 0;
static InvaderPathRequest_t g_orig_invader_path_request = NULL;
static uint8_t g_invader_path_request_trampoline[64] __attribute__((aligned(4096)));
static int g_invader_path_request_hook_installed = 0;
static InvaderPathDelegateExecute_t g_orig_invader_path_delegate_execute = NULL;
static InvaderPathDelegateExecuteSafe_t g_orig_invader_path_delegate_execute_safe = NULL;
static int g_invader_path_delegate_hooks_installed = 0;
static int install_invader_pathfind_hook(void);
static int install_invader_setup_observation_hook(void);
static int install_invader_request_cleanup_observation_hook(void);
static int install_invader_startpoint_observation_hooks(void);
static int install_invader_path_request_observation_hook(void);
static int install_invader_path_delegate_observation_hooks(void);
void Aegis_InvaderPathFindComplete_Hook(void* mgr, uint32_t bSuccess, void* param);
int Aegis_InvaderSetupIncident_ObservationHook(void* mgr, const void* base_guid, void* observer);
void Aegis_InvaderRequestCleanup_ObservationHook(void* request, void* compare_object);
void Aegis_InvaderRequestCleanup_ObservationEntry(void);


static void check_and_clean_stuck_incidents(void* mgr);
void Aegis_InvaderManager_Tick_Hook(void* this_mgr, float delta_seconds);
static int install_invader_tick_hook(void);
static int install_get_base_camp_model_hook(void);
void* Aegis_GetBaseCampModel_Hook(void* inc);
typedef int (*SetupIncident_t)(void* mgr, const void* base_guid, void* observer);
typedef int (*IsStartPointValid_t)(void* candidate, double opt_a, double opt_b);
static IsStartPointValid_t g_orig_is_startpoint_valid = NULL;
static uint8_t g_is_startpoint_valid_trampoline[64] __attribute__((aligned(4096)));
static int g_is_startpoint_valid_hook_installed = 0;
static volatile int g_airborne_fallback_active = 0;
static volatile int g_airborne_ingress_active = 0;
static double g_airborne_base_x = 0.0;
static double g_airborne_base_y = 0.0;
static double g_airborne_base_z = 0.0;
int Aegis_IsStartPointValid_Hook(void* candidate, double opt_a, double opt_b);
static int install_is_startpoint_valid_hook(void);
static int install_get_spawn_point_hook(void);
static int install_spawn_location_hook(void);
void Aegis_SpawnLocation_Detour(void);
void aegis_fill_spawn_coords(void* rsp_frame);
static int install_actor_helper_hook(void);
void Aegis_ActorHelper_Detour(void);
static int install_getsquadmembers_hook(void);
int32_t Aegis_GetSquadMembers_Detour(void* inc, void* out_members);
static int install_find_base_camp_hook(void);
void* Aegis_FindBaseCampModel_Detour(void* world_ctx, const void* guid);
static int install_base_camp_comp_hook(void);
void* Aegis_BaseCampComponent_Detour(void* model);

#define MAX_RAID_INVADERS 32

/* Hardcore Raid State Tracking */
typedef struct {
    volatile int active;
    int      tier;
    void*    manager_ptr;
    void*    incident_ptr;
    void*    base_camp_model;
    void*    observer_ptr;
    uint64_t start_ms;
    uint64_t last_observed_ms;
    double   base_x;
    double   base_y;
    double   base_z;
    float    base_radius;
    char     base_name[64];
    char     squad_name[64];
    char     leader_pal[64];
    int      enemy_level;
    uint32_t invader_cids[5];

    /* Squad Pawn Tracking */
    void*    invader_pawns[MAX_RAID_INVADERS];
    double   invader_spawn_x[MAX_RAID_INVADERS];
    double   invader_spawn_y[MAX_RAID_INVADERS];
    uint64_t invader_spawn_ms[MAX_RAID_INVADERS];
    int      invader_airborne_triggered[MAX_RAID_INVADERS];
    int      invader_count;
    void*    commander_pawn;

    /* Airborne Coordination */
    volatile int force_breach_requested;
    uint64_t last_airborne_announcement_ms;
    int      airborne_count;

    /* Hardcore Escalation Tracking */
    int      is_nightmare;
    int      wave2_spawned;
    uint64_t wave2_spawn_ms;
    int      boss_duo_index;
    int      fighting_observed;
    uint64_t enhancement_apply_count;
    uint64_t last_enhancement_event_ms;
    uint8_t  raid_id[16];
    uint8_t  base_guid[16];
    uint8_t  guild_guid[16];
} AegisRaidState;

static AegisRaidState g_active_raid = {0};
static volatile int g_raid_incident_identity_uncertain = 0;
static volatile int g_raid_incident_generation_conflict = 0;

typedef struct {
    volatile int active;
    void* manager;
    AegisRaidState raid;
} AegisPendingRaid;

static AegisPendingRaid g_pending_raid = {0};

typedef struct {
    int active;
    void* manager;
    void* request_ptr;
    AegisRaidState raid;
    uint64_t started_ms;
    uint64_t last_snapshot_ms;
    uint32_t setup_enter_count;
    uint32_t setup_return_count;
    char last_state[768];
} AegisIsolatedRaidObservation;

static AegisIsolatedRaidObservation g_isolated_raid_observation = {0};

typedef struct {
    uint8_t base_guid[16];
    uint8_t guild_guid[16];
    char guild_name[64];
    double x;
    double y;
    float gear_score;
    int lv80_pals;
    int tier;
} AegisNightmareBase;

static AegisNightmareBase g_nightmare_bases[32];
static int g_nightmare_base_count = 0;
/* Fail closed until the Go core and this exact native build have a verified
 * GUID/lifecycle adapter. Observe-only sync explicitly keeps this at zero. */
static volatile int g_raid_enhancement_verified = 0;
static volatile int g_raid_observation_verified = 0;
static volatile int g_isolated_observation_mode = 0;
static uint64_t g_raid_snapshot_generated_unix = 0;
static uint64_t g_raid_snapshot_expires_unix = 0;
#ifndef AEGIS_RAID_GUID_ADAPTER_VERIFIED
#define AEGIS_RAID_GUID_ADAPTER_VERIFIED 0
#endif
#ifndef AEGIS_RAID_OBSERVATION_ADAPTER_SUPPORTED
#define AEGIS_RAID_OBSERVATION_ADAPTER_SUPPORTED 1
#endif
#ifndef AEGIS_NATIVE_RAID_REQUEST_VERIFIED
#define AEGIS_NATIVE_RAID_REQUEST_VERIFIED 0
#endif
#ifndef AEGIS_NATIVE_RAID_RETURN_SEMANTICS_VERIFIED
#define AEGIS_NATIVE_RAID_RETURN_SEMANTICS_VERIFIED 0
#endif
#ifndef AEGIS_ISOLATED_RAID_REQUEST_VERIFIED
#define AEGIS_ISOLATED_RAID_REQUEST_VERIFIED 0
#endif
#ifndef AEGIS_ISOLATED_RAID_CLEANUP_PROBE
#define AEGIS_ISOLATED_RAID_CLEANUP_PROBE 0
#endif
#ifndef AEGIS_ISOLATED_RAID_STARTPOINT_PROBE
#define AEGIS_ISOLATED_RAID_STARTPOINT_PROBE 0
#endif
#define AEGIS_ISOLATED_STARTPOINT_STABLE_MS 10000ULL
#define AEGIS_ISOLATED_TRIGGER_MAX_WAIT_MS 120000ULL
#ifndef AEGIS_RAID_INCIDENT_BASE_LINK_VERIFIED
#define AEGIS_RAID_INCIDENT_BASE_LINK_VERIFIED 0
#endif
#ifndef AEGIS_RAID_HOOK_CONTRACT_VERIFIED
#define AEGIS_RAID_HOOK_CONTRACT_VERIFIED 0
#endif
#ifndef AEGIS_ISOLATED_DAMAGE_CONSUMER_OBSERVER
#define AEGIS_ISOLATED_DAMAGE_CONSUMER_OBSERVER 0
#endif
/* PalServer ELF 8d5c5cb6 / BuildID 3f719041 static APawn class producer. */
#define ADDR_PAWN_CLASS_SLOT 0x0c2c82c0ULL
#define ADDR_PAWN_CLASS_PRODUCER 0x0a72e350ULL
#define ADDR_VERIFIED_UCLASS_VTABLE 0x01a50e08ULL

static uint32_t g_dyn_cid_invader_police           = 0;
static uint32_t g_dyn_cid_invader_hunter_g5        = 0;
static uint32_t g_dyn_cid_request_incident_invader_enemy_bp = 0xc272;
static uint32_t g_dyn_cid_on_character_spawned     = 0x6280cb;
static uint32_t g_dyn_cid_on_all_character_spawned = 0x627f71;
static uint32_t g_dyn_cid_on_invader_arrived       = 0xc201;
static volatile int g_pending_raid_tier            = 0;

static int g_dev_null_fd = -1;

/* Fast monotonic time in milliseconds (< 2ns overhead) */
static inline uint64_t get_monotonic_time_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC_COARSE, &ts);
    return ((uint64_t)ts.tv_sec * 1000ULL) + ((uint64_t)ts.tv_nsec / 1000000ULL);
}

static int guid_hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int parse_canonical_guid(const char* text, uint8_t out[16]) {
    if (!text || !out || strlen(text) != 36 || text[8] != '-' || text[13] != '-' || text[18] != '-' || text[23] != '-') return 0;
    int out_idx = 0;
    for (int i = 0; i < 36;) {
        if (text[i] == '-') { i++; continue; }
        if (i + 1 >= 36) return 0;
        int high = guid_hex_nibble(text[i]);
        int low = guid_hex_nibble(text[i + 1]);
        if (high < 0 || low < 0 || out_idx >= 16) return 0;
        out[out_idx++] = (uint8_t)((high << 4) | low);
        i += 2;
    }
    if (out_idx != 16) return 0;
    uint8_t any = 0;
    for (int i = 0; i < 16; i++) any |= out[i];
    return any != 0;
}

static int find_nightmare_base_by_raw_guid(const uint8_t raw_guid[16]) {
    if (!raw_guid) return -1;
    for (int i = 0; i < g_nightmare_base_count; i++) {
        if (memcmp(g_nightmare_bases[i].base_guid, raw_guid, 16) == 0) return i;
    }
    return -1;
}

static void create_raid_id(const uint8_t base_guid[16], uint8_t raid_id[16]) {
    static volatile uint64_t sequence = 0;
    uint64_t seq = __atomic_add_fetch(&sequence, 1, __ATOMIC_RELAXED);
    uint64_t stamp = ((uint64_t)time(NULL) << 20) ^ get_monotonic_time_ms() ^ seq;
    for (int i = 0; i < 16; i++) {
        uint8_t mixed = (uint8_t)(stamp >> ((i & 7) * 8));
        raid_id[i] = base_guid[i] ^ mixed ^ (uint8_t)(seq * (uint64_t)(i + 17));
    }
    raid_id[6] = (uint8_t)((raid_id[6] & 0x0f) | 0x40);
    raid_id[8] = (uint8_t)((raid_id[8] & 0x3f) | 0x80);
}

static void enqueue_raid_lifecycle(uint32_t event_type, const AegisRaidState* raid, int pawn_count) {
    if (!raid) return;
    AegisRingEvent evt;
    memset(&evt, 0, sizeof(evt));
    evt.event_type = event_type;
    evt.ts = (uint64_t)time(NULL);
    evt.pawn_count = pawn_count;
    memcpy(evt.raid_id, raid->raid_id, 16);
    memcpy(evt.base_guid, raid->base_guid, 16);
    ring_enqueue(&evt);
}

static void enqueue_raid_observation(uint32_t event_type, const AegisRaidState* raid,
                                     const char* details) {
    if (!raid) return;
    AegisRingEvent evt;
    memset(&evt, 0, sizeof(evt));
    evt.event_type = event_type;
    evt.ts = (uint64_t)time(NULL);
    memcpy(evt.raid_id, raid->raid_id, sizeof(evt.raid_id));
    memcpy(evt.base_guid, raid->base_guid, sizeof(evt.base_guid));
    if (details) strncpy(evt.details, details, sizeof(evt.details) - 1);
    ring_enqueue(&evt);
}

typedef struct {
    uint32_t slots;
    uint32_t capacity;
    uint32_t live;
    uint32_t occupancy_bits;
} AegisSparseMapStats;

typedef struct {
    int valid;
    uint32_t slot;
    uint8_t key[16];
    double position[3];
    uint8_t flag;
} AegisStartPointPayload;

static void* g_isolated_startpoint_manager = NULL;
static uint32_t g_isolated_startpoint_live = 0;
static uint64_t g_isolated_startpoint_changed_ms = 0;

/* Exact-build TMap/TSparseArray layout observed in the native observer lookup
 * at 0x72b8723..0x72b8b13 for PalServer v1.0.4.102642:
 * data +0x00, physical slots +0x08, capacity +0x0c, inline allocation bits
 * +0x10, optional allocation-bit pointer +0x20, bit count +0x28, and free
 * count +0x34. The physical slot count is not the live element count. */
static int raid_sparse_map_stats(const void* map, AegisSparseMapStats* out) {
    if (!map || !out) return 0;
    uint32_t free_count = 0;
    memset(out, 0, sizeof(*out));
    if (!raid_safe_copy(&out->slots, (const uint8_t*)map + 0x08, sizeof(out->slots)) ||
        !raid_safe_copy(&out->capacity, (const uint8_t*)map + 0x0c, sizeof(out->capacity)) ||
        !raid_safe_copy(&out->occupancy_bits, (const uint8_t*)map + 0x28, sizeof(out->occupancy_bits)) ||
        !raid_safe_copy(&free_count, (const uint8_t*)map + 0x34, sizeof(free_count)) ||
        out->slots > out->capacity || out->capacity > 4096 ||
        out->occupancy_bits < out->slots || out->occupancy_bits > 4096 ||
        free_count > out->slots) {
        memset(out, 0, sizeof(*out));
        return 0;
    }
    out->live = out->slots - free_count;
    return 1;
}

static int isolated_startpoint_map_ready(void* mgr, AegisSparseMapStats* out) {
    if (!mgr || !out) return 0;
    if (!raid_sparse_map_stats((uint8_t*)mgr + 0x130, out) || out->live == 0) {
        return 0;
    }
    if (g_isolated_startpoint_changed_ms != 0) {
        if (g_isolated_startpoint_manager != mgr ||
            g_isolated_startpoint_live != out->live) {
            return 0;
        }
        return get_monotonic_time_ms() - g_isolated_startpoint_changed_ms >=
            AEGIS_ISOLATED_STARTPOINT_STABLE_MS;
    }
    return 1;
}

static int raid_sparse_map_slot_occupied(const void* map, uint32_t slot) {
    void* allocation_bits = NULL;
    uint32_t bit_count = 0;
    if (!map ||
        !raid_safe_copy(&bit_count, (const uint8_t*)map + 0x28, sizeof(bit_count)) ||
        slot >= bit_count ||
        !raid_safe_copy(&allocation_bits, (const uint8_t*)map + 0x20, sizeof(allocation_bits))) {
        return 0;
    }
    if (!allocation_bits) allocation_bits = (uint8_t*)map + 0x10;
    uint32_t word = 0;
    if (!raid_safe_copy(&word, (const uint8_t*)allocation_bits + (slot / 32U) * sizeof(word),
                        sizeof(word))) {
        return 0;
    }
    return (word & (1U << (slot % 32U))) != 0;
}

/* PalServer v1.0.4.102642 SetupIncident inserts a TPair<BaseGUID, Incident*>
 * into manager+0x1d8 at 0x72b7bb0..0x72b7bd0. The exact-build sparse-map
 * entry is 32 bytes: 16-byte BaseGUID followed by the incident pointer.
 * Duplicate exact keys are rejected instead of choosing an arbitrary actor. */
static void* resolve_exact_raid_incident(void* mgr, const uint8_t base_guid[16]) {
    AegisSparseMapStats stats = {0};
    void* entries = NULL;
    void* match = NULL;
    uint32_t matches = 0;
    const void* incident_map = mgr ? (const uint8_t*)mgr + 0x1d8 : NULL;
    if (!incident_map || !base_guid ||
        !raid_sparse_map_stats(incident_map, &stats) ||
        !raid_safe_copy(&entries, incident_map, sizeof(entries)) ||
        !entries || stats.live == 0) {
        return NULL;
    }
    for (uint32_t i = 0; i < stats.slots; i++) {
        uint8_t entry[32];
        void* incident = NULL;
        if (!raid_sparse_map_slot_occupied(incident_map, i) ||
            !raid_safe_copy(entry, (uint8_t*)entries + i * sizeof(entry), sizeof(entry)) ||
            memcmp(entry, base_guid, 16) != 0) {
            continue;
        }
        memcpy(&incident, entry + 16, sizeof(incident));
        if (!incident || !is_valid_ptr(incident) ||
            !is_readable_memory(incident, sizeof(void*))) {
            return NULL;
        }
        match = incident;
        matches++;
    }
    return matches == 1 ? match : NULL;
}

enum AegisIncidentMembership {
    AEGIS_INCIDENT_UNCERTAIN = 0,
    AEGIS_INCIDENT_PRESENT = 1,
    AEGIS_INCIDENT_GONE = 2,
};

/* Do not infer absence from an unreadable map, slot, or allocation bitmap. */
static enum AegisIncidentMembership inspect_active_raid_incident(void) {
    if (!g_active_raid.active || !g_active_raid.manager_ptr ||
        !g_active_raid.incident_ptr) return AEGIS_INCIDENT_UNCERTAIN;
    const uint8_t* map = (const uint8_t*)g_active_raid.manager_ptr + 0x1d8;
    AegisSparseMapStats stats = {0};
    void* entries = NULL;
    void* bits = NULL;
    if (!raid_sparse_map_stats(map, &stats) ||
        !raid_safe_copy(&entries, map, sizeof(entries)) ||
        !raid_safe_copy(&bits, map + 0x20, sizeof(bits))) {
        return AEGIS_INCIDENT_UNCERTAIN;
    }
    if (stats.slots == 0) return AEGIS_INCIDENT_GONE;
    if (!entries) return AEGIS_INCIDENT_UNCERTAIN;
    if (!bits) bits = (void*)(map + 0x10);

    uint32_t occupied = 0;
    uint32_t exact_matches = 0;
    void* exact_incident = NULL;
    for (uint32_t i = 0; i < stats.slots; i++) {
        uint32_t word = 0;
        if (!raid_safe_copy(&word, (const uint8_t*)bits +
                            (i / 32U) * sizeof(word), sizeof(word))) {
            return AEGIS_INCIDENT_UNCERTAIN;
        }
        if (!(word & (1U << (i % 32U)))) continue;
        occupied++;
        uint8_t entry[32];
        if (!raid_safe_copy(entry, (uint8_t*)entries + i * sizeof(entry),
                            sizeof(entry))) return AEGIS_INCIDENT_UNCERTAIN;
        if (memcmp(entry, g_active_raid.base_guid, 16) == 0) {
            memcpy(&exact_incident, entry + 16, sizeof(exact_incident));
            exact_matches++;
        }
    }
    if (occupied != stats.live) return AEGIS_INCIDENT_UNCERTAIN;
    if (exact_matches == 0) return AEGIS_INCIDENT_GONE;
    if (exact_matches != 1 || !exact_incident) return AEGIS_INCIDENT_UNCERTAIN;
    return exact_incident == g_active_raid.incident_ptr
        ? AEGIS_INCIDENT_PRESENT : AEGIS_INCIDENT_GONE;
}

static enum AegisIncidentMembership refresh_active_raid_incident(void) {
    if (!g_active_raid.active) return AEGIS_INCIDENT_UNCERTAIN;
    enum AegisIncidentMembership status = inspect_active_raid_incident();
    g_raid_incident_identity_uncertain = status == AEGIS_INCIDENT_UNCERTAIN;
    if (status == AEGIS_INCIDENT_GONE) {
        AegisRaidState ended = g_active_raid;
        /* This only retires PalAegis bookkeeping; it never mutates the game. */
        __atomic_store_n(&g_active_raid.active, 0, __ATOMIC_RELEASE);
        g_active_raid.incident_ptr = NULL;
        g_active_raid.manager_ptr = NULL;
        g_active_raid.invader_count = 0;
        memset(g_active_raid.invader_pawns, 0, sizeof(g_active_raid.invader_pawns));
        g_raid_incident_identity_uncertain = 0;
        g_raid_incident_generation_conflict = 0;
        enqueue_raid_observation(AEGIS_EVT_RAID_TRACKING_RETIRED, &ended,
                                 "exact_incident_map_membership_gone");
    }
    return status;
}

static void stage_pending_raid(void* mgr, const AegisRaidState* pending) {
    if (!mgr || !pending) return;
    __atomic_store_n(&g_pending_raid.active, 0, __ATOMIC_RELEASE);
    g_pending_raid.manager = mgr;
    memcpy(&g_pending_raid.raid, pending, sizeof(g_pending_raid.raid));
    __atomic_thread_fence(__ATOMIC_RELEASE);
    __atomic_store_n(&g_pending_raid.active, 1, __ATOMIC_RELEASE);
}

/* PalServer v1.0.4.102642 register path 0x72bb559..0x72bb5d3 passes a
 * 16-byte actor key, three doubles from actor component +0x260, the actor
 * +0x2b8 flag, and the actor pointer to the manager+0x80 map interface.
 * The resulting 64-byte map entry stores those fields at +0, +16, +40,
 * and +48. Require the stored actor pointer to match before reporting it. */
static int read_startpoint_payload(void* mgr, void* actor, AegisStartPointPayload* out) {
    AegisSparseMapStats stats = {0};
    void* entries = NULL;
    if (!mgr || !actor || !out ||
        !raid_sparse_map_stats((uint8_t*)mgr + 0x130, &stats) ||
        !raid_safe_copy(&entries, (uint8_t*)mgr + 0x130, sizeof(entries)) ||
        !entries) {
        return 0;
    }
    memset(out, 0, sizeof(*out));
    for (uint32_t i = 0; i < stats.slots; i++) {
        uint8_t entry[56];
        void* stored_actor = NULL;
        if (!raid_sparse_map_slot_occupied((uint8_t*)mgr + 0x130, i) ||
            !raid_safe_copy(entry, (uint8_t*)entries + i * 64U, sizeof(entry))) {
            continue;
        }
        memcpy(&stored_actor, entry + 48, sizeof(stored_actor));
        if (stored_actor != actor) continue;
        out->valid = 1;
        out->slot = i;
        memcpy(out->key, entry, sizeof(out->key));
        memcpy(out->position, entry + 16, sizeof(out->position));
        out->flag = entry[40];
        return 1;
    }
    return 0;
}

static void enqueue_startpoint_filter_survey(
        const AegisRaidState* raid, uint32_t live, const double target[3],
        int32_t min_radius, int32_t max_radius, uint32_t below_or_equal_min,
        uint32_t distance_window, uint32_t above_or_equal_max,
        uint32_t unreadable, uint32_t exact_base_key,
        const char closest_key[37], double closest_distance_sq,
        uint32_t flag1, uint32_t flag7, uint32_t flag10) {
    char distance_details[256];
    char nearest_details[256];
    snprintf(distance_details, sizeof(distance_details),
             "part=distance live=%u target=%.6g,%.6g,%.6g min=%d max=%d le=%u window=%u ge=%u unreadable=%u base_key=%u",
             live, target[0], target[1], target[2], min_radius, max_radius,
             below_or_equal_min, distance_window, above_or_equal_max,
             unreadable, exact_base_key);
    snprintf(nearest_details, sizeof(nearest_details),
             "part=nearest closest=%s closest_sq=%.6g flag1=%u flag7=%u flag10=%u",
             closest_key, closest_distance_sq, flag1, flag7, flag10);
    enqueue_raid_observation(AEGIS_EVT_RAID_STARTPOINT_FILTER_SURVEY,
                             raid, distance_details);
    enqueue_raid_observation(AEGIS_EVT_RAID_STARTPOINT_FILTER_SURVEY,
                             raid, nearest_details);
}

static void observe_startpoint_filter_survey(void* mgr, const AegisRaidState* raid) {
    AegisSparseMapStats stats = {0};
    void* entries = NULL;
    void* settings = NULL;
    double target[3] = {0};
    int32_t min_radius = 0;
    int32_t max_radius = 0;
    GetInvaderSettings_t get_settings = (GetInvaderSettings_t)ADDR_GET_INVADER_SETTINGS;
    if (!mgr || !raid || !raid->base_camp_model ||
        !raid_sparse_map_stats((uint8_t*)mgr + 0x130, &stats) ||
        !raid_safe_copy(&entries, (uint8_t*)mgr + 0x130, sizeof(entries)) || !entries ||
        !raid_safe_copy(target, (uint8_t*)raid->base_camp_model + 0xa0, sizeof(target)) ||
        !(settings = get_settings(mgr)) ||
        !raid_safe_copy(&min_radius, (uint8_t*)settings + 0x1208, sizeof(min_radius)) ||
        !raid_safe_copy(&max_radius, (uint8_t*)settings + 0x120c, sizeof(max_radius)) ||
        min_radius < 0 || max_radius <= min_radius) {
        enqueue_raid_observation(AEGIS_EVT_RAID_STARTPOINT_FILTER_SURVEY, raid,
                                 "valid=0 reason=unreadable_exact_build_inputs");
        return;
    }

    uint32_t below_or_equal_min = 0;
    uint32_t distance_window = 0;
    uint32_t above_or_equal_max = 0;
    uint32_t unreadable = 0;
    uint32_t exact_base_key = 0;
    double closest_distance_sq = -1.0;
    uint8_t closest_key[16] = {0};
    uint32_t flag_counts[16] = {0};
    double min_sq = (double)min_radius * (double)min_radius;
    double max_sq = (double)max_radius * (double)max_radius;
    for (uint32_t i = 0; i < stats.slots; i++) {
        uint8_t entry[56];
        if (!raid_sparse_map_slot_occupied((uint8_t*)mgr + 0x130, i) ||
            !raid_safe_copy(entry, (uint8_t*)entries + i * 64U, sizeof(entry))) {
            unreadable++;
            continue;
        }
        double position[2];
        memcpy(position, entry + 16, sizeof(position));
        double dx = position[0] - target[0];
        double dy = position[1] - target[1];
        double distance_sq = dx * dx + dy * dy;
        if (memcmp(entry, raid->base_guid, 16) == 0) exact_base_key++;
        if (closest_distance_sq < 0.0 || distance_sq < closest_distance_sq) {
            closest_distance_sq = distance_sq;
            memcpy(closest_key, entry, sizeof(closest_key));
        }
        if (distance_sq <= min_sq) below_or_equal_min++;
        else if (distance_sq >= max_sq) above_or_equal_max++;
        else distance_window++;
        if (entry[40] < 16) flag_counts[entry[40]]++;
    }

    char closest_key_text[37];
    format_guid_bytes(closest_key, closest_key_text);
    enqueue_startpoint_filter_survey(
        raid, stats.live, target, min_radius, max_radius, below_or_equal_min,
        distance_window, above_or_equal_max, unreadable, exact_base_key,
        closest_key_text, closest_distance_sq, flag_counts[1], flag_counts[7],
        flag_counts[10]);
}

static int stage_raid_request(void* parms, AegisRaidState* pending) {
    if (!parms || !pending) return 0;
    void* observer = NULL;
    void* dyn_param = NULL;
    if (!raid_safe_copy(&observer, parms, sizeof(observer)) ||
        !raid_safe_copy(&dyn_param, (uint8_t*)parms + 8, sizeof(dyn_param)) ||
        !observer || !dyn_param) return 0;

    uint8_t raw_guid[16];
    if (!raid_safe_copy(raw_guid, (uint8_t*)dyn_param + 0x30, sizeof(raw_guid))) return 0;
    int target_index = find_nightmare_base_by_raw_guid(raw_guid);
    if (target_index < 0) return 0;

    memset(pending, 0, sizeof(*pending));
    pending->tier = g_nightmare_bases[target_index].tier;
    pending->observer_ptr = observer;
    pending->start_ms = get_monotonic_time_ms();
    pending->last_observed_ms = pending->start_ms;
    memcpy(pending->base_guid, raw_guid, 16);
    memcpy(pending->guild_guid, g_nightmare_bases[target_index].guild_guid, 16);
    create_raid_id(pending->base_guid, pending->raid_id);

    if (!raid_safe_copy(&pending->base_camp_model, (uint8_t*)observer + 0x28, sizeof(void*)) ||
        !pending->base_camp_model) return 0;
    uint8_t model_guid[16];
    if (!raid_safe_copy(model_guid, (uint8_t*)pending->base_camp_model + 0xe4, sizeof(model_guid)) ||
        memcmp(model_guid, pending->guild_guid, 16) != 0) return 0;
    double coords[3];
    if (raid_safe_copy(coords, (uint8_t*)pending->base_camp_model + 0xa0, sizeof(coords))) {
        pending->base_x = coords[0];
        pending->base_y = coords[1];
        pending->base_z = coords[2];
    }
    enqueue_raid_lifecycle(AEGIS_EVT_RAID_REQUESTED, pending, 0);
    return 1;
}

static int publish_registered_raid(void* parms, AegisRaidState* pending) {
    if (!parms || !pending) return 0;
    void* incident = NULL;
    uint8_t model_guid[16];
    if (!raid_safe_copy(&incident, (uint8_t*)parms + 0x10, sizeof(incident)) || !incident ||
        !pending->base_camp_model ||
        !raid_safe_copy(model_guid, (uint8_t*)pending->base_camp_model + 0xe4, sizeof(model_guid)) ||
        memcmp(model_guid, pending->guild_guid, 16) != 0) {
        return 0;
    }
    /* A returned pointer plus matching guild model cannot distinguish two
     * bases owned by the same guild. Registration is published exclusively
     * by the exact SetupIncident post-call map lookup. */
    (void)incident;
    enqueue_raid_lifecycle(AEGIS_EVT_RAID_REQUEST_RETURNED, pending, 0);
    return 0;
}

static int raid_observation_ready(void) {
    return g_raid_observation_verified && g_raid_snapshot_expires_unix > (uint64_t)time(NULL);
}

static int is_verified_character_pawn(void* actor);

static int register_raid_pawn(void* incident, void* pawn) {
    if (!raid_observation_ready() || !g_active_raid.active ||
        refresh_active_raid_incident() != AEGIS_INCIDENT_PRESENT ||
        g_raid_incident_generation_conflict ||
        incident != g_active_raid.incident_ptr ||
        !pawn || !is_verified_character_pawn(pawn)) {
        static uint64_t last_reject_log_ms;
        uint64_t now_ms = get_monotonic_time_ms();
        if (incident == g_active_raid.incident_ptr && pawn &&
            now_ms - last_reject_log_ms >= 1000) {
            last_reject_log_ms = now_ms;
            aegis_log("WARN", "[PalAegis] Raid pawn registration rejected: exact incident or APawn proof unavailable.");
        }
        return 0;
    }
    for (int i = 0; i < g_active_raid.invader_count; i++) {
        if (g_active_raid.invader_pawns[i] == pawn) return 0;
    }
    if (g_active_raid.invader_count >= MAX_RAID_INVADERS) return 0;
    g_active_raid.invader_pawns[g_active_raid.invader_count++] = pawn;
    g_active_raid.last_observed_ms = get_monotonic_time_ms();
    enqueue_raid_lifecycle(AEGIS_EVT_RAID_SPAWN_CONFIRMED, &g_active_raid, g_active_raid.invader_count);
    return 1;
}

static int is_registered_raid_pawn(void* pawn) {
    if (!pawn || !g_active_raid.active) return 0;
    for (int i = 0; i < g_active_raid.invader_count; i++) {
        if (g_active_raid.invader_pawns[i] == pawn) return 1;
    }
    return 0;
}

static int32_t scale_verified_raid_damage(int32_t native_damage, int tier,
                                          int outgoing) {
    if (native_damage <= 0 || tier < 2) return native_damage;
    int64_t scaled;
    if (outgoing) {
        scaled = tier >= 3
            ? ((int64_t)native_damage * 135 + 99) / 100
            : ((int64_t)native_damage * 120 + 99) / 100;
        if (scaled > g_max_damage_threshold) scaled = g_max_damage_threshold;
    } else {
        scaled = tier >= 3
            ? ((int64_t)native_damage + 1) / 2
            : ((int64_t)native_damage * 2 + 2) / 3;
    }
    if (scaled < 1) scaled = 1;
    if (scaled > INT32_MAX) scaled = INT32_MAX;
    return (int32_t)scaled;
}

/* Fast 64-bit canonical pointer check (supporting up to 48/52-bit VA on ARM64 Box64) */
static inline int is_valid_ptr(const void* ptr) {
    uintptr_t a = (uintptr_t)ptr;
    return (a >= 0x10000 && a <= 0x00ffffffffffffffULL);
}

static int raid_safe_copy(void* dst, const void* src, size_t len) {
    if (!dst || !src || len == 0) return 0;
    struct iovec local = {.iov_base = dst, .iov_len = len};
    struct iovec remote = {.iov_base = (void*)src, .iov_len = len};
    ssize_t copied = process_vm_readv(getpid(), &local, 1, &remote, 1, 0);
    return copied == (ssize_t)len;
}

static int raid_safe_write(void* dst, const void* src, size_t len) {
    if (!dst || !src || len == 0) return 0;
    struct iovec local = {.iov_base = (void*)src, .iov_len = len};
    struct iovec remote = {.iov_base = dst, .iov_len = len};
    ssize_t copied = process_vm_writev(getpid(), &local, 1, &remote, 1, 0);
    return copied == (ssize_t)len;
}

/* Dynamic FName ComparisonIndex (CID) Resolution from FNamePool */
static uint32_t find_fname_cid_dynamic(const char* target_name) {
    if (!target_name || !*target_name) return 0;
    size_t target_len = strlen(target_name);
    const uintptr_t* blocks = (const uintptr_t*)FNAME_BLOCKS_ADDR;
    if (!is_valid_ptr(blocks) || !is_readable_memory(blocks, sizeof(uintptr_t) * FNAME_MAX_BLOCKS)) return 0;

    for (int b = 0; b < FNAME_MAX_BLOCKS; b++) {
        uintptr_t block = blocks[b];
        if (!block || !is_valid_ptr((const void*)block) || !is_readable_memory((const void*)block, 64)) break;

        const uint8_t* ptr = (const uint8_t*)block;
        uint32_t offset = 0;
        while (offset < 131070) {
            if (!is_readable_memory(ptr + offset, 2)) break;
            uint16_t header = *(const uint16_t*)(ptr + offset);
            if (header == 0) {
                offset += 2;
                continue;
            }
            uint32_t len = header >> 6;
            int is_wide = header & 1;
            if (len == 0) {
                offset += 2;
                continue;
            }
            uint32_t byte_len = is_wide ? (len * 2) : len;
            if (offset + 2 + byte_len > 131072) {
                break;
            }
            if (!is_wide && len == target_len) {
                if (is_readable_memory(ptr + offset + 2, len) &&
                    memcmp(ptr + offset + 2, target_name, len) == 0) {
                    return ((uint32_t)b << 16) | (offset / 2);
                }
            }
            offset += 2 + byte_len;
            if (offset % 2 != 0) offset += 1;
        }
    }
    return 0;
}

static void init_dynamic_cids(void) {
    uint32_t cid;
    if ((cid = find_fname_cid_dynamic("RequestCreateTradeInfo"))) g_dyn_cid_booth_create_trade = cid;
    if ((cid = find_fname_cid_dynamic("RequestCreateTradeInfo_ServerInternal"))) g_dyn_cid_booth_create_trade_int = cid;
    if ((cid = find_fname_cid_dynamic("RequestChangeTradeInfo"))) g_dyn_cid_booth_change_trade = cid;
    if ((cid = find_fname_cid_dynamic("RequestChangeTradeInfo_ServerInternal"))) g_dyn_cid_booth_change_trade_int = cid;
    if ((cid = find_fname_cid_dynamic("PalMapObjectItemBoothModel"))) g_dyn_cid_item_booth_model = cid;
    if ((cid = find_fname_cid_dynamic("PalMapObjectPalBoothModel"))) g_dyn_cid_pal_booth_model = cid;
    if ((cid = find_fname_cid_dynamic("SendChat"))) g_dyn_cid_send_chat = cid;
    if ((cid = find_fname_cid_dynamic("EnterChat_Receive"))) g_dyn_cid_enter_chat = cid;
    if ((cid = find_fname_cid_dynamic("BroadcastChatMessage"))) g_dyn_cid_broadcast_chat = cid;
    if ((cid = find_fname_cid_dynamic("ServerNotice"))) g_dyn_cid_server_notice = cid;
    if ((cid = find_fname_cid_dynamic("DamageReactionComponent_ProcessDamage_ToServer_ToNPC"))) g_dyn_cid_damage_to_npc = cid;
    if ((cid = find_fname_cid_dynamic("DamageReactionComponent_ProcessDamage_ToServer_ToEnemyPlayer"))) g_dyn_cid_damage_to_player = cid;
    if ((cid = find_fname_cid_dynamic("OnDamage_ServerInternal"))) g_dyn_cid_on_damage_internal = cid;
    if ((cid = find_fname_cid_dynamic("BP_ApplyDamageOrKill_Server"))) g_dyn_cid_bp_apply_damage = cid;
    if ((cid = find_fname_cid_dynamic("RequestDismantleObject_ToServer"))) g_dyn_cid_dismantle_object = cid;
    if ((cid = find_fname_cid_dynamic("RequestDamageFoliage_ToServer"))) g_dyn_cid_damage_foliage = cid;
    if ((cid = find_fname_cid_dynamic("BroadcastInvaderStart"))) g_dyn_cid_broadcast_invader_start = cid;
    if ((cid = find_fname_cid_dynamic("BroadcastInvaderEnd"))) g_dyn_cid_broadcast_invader_end = cid;
    if ((cid = find_fname_cid_dynamic("Invader_Group_NPC_Police"))) g_dyn_cid_invader_police = cid;
    if ((cid = find_fname_cid_dynamic("Invader_Group_NPC_Grade5_Hunter"))) g_dyn_cid_invader_hunter_g5 = cid;
    if ((cid = find_fname_cid_dynamic("OnCharacterSpawned"))) g_dyn_cid_on_character_spawned = cid;
    if ((cid = find_fname_cid_dynamic("OnAllCharacterSpawned"))) g_dyn_cid_on_all_character_spawned = cid;
    if ((cid = find_fname_cid_dynamic("OnInvaderArrived"))) g_dyn_cid_on_invader_arrived = cid;
    if ((cid = find_fname_cid_dynamic("RequestIncidentInvaderEnemy_BP"))) g_dyn_cid_request_incident_invader_enemy_bp = cid;

    char log_buf[512];
    snprintf(log_buf, sizeof(log_buf),
             "Dynamic CIDs resolved: Booth=(0x%x, 0x%x), Chat=(0x%x, 0x%x), Damage=(0x%x, 0x%x), Dismantle=0xe249, Foliage=0x%x, Raid=(0x%x, 0x%x), Squads=(0x%x, 0x%x), SpawnEvents=(0x%x, 0x%x, 0x%x), ReqIncEnemy=0x%x",
             g_dyn_cid_booth_create_trade, g_dyn_cid_item_booth_model,
             g_dyn_cid_send_chat, g_dyn_cid_enter_chat,
             g_dyn_cid_damage_to_npc, g_dyn_cid_damage_to_player,
             g_dyn_cid_damage_foliage,
             g_dyn_cid_broadcast_invader_start, g_dyn_cid_broadcast_invader_end,
             g_dyn_cid_invader_police, g_dyn_cid_invader_hunter_g5,
             g_dyn_cid_on_character_spawned, g_dyn_cid_on_all_character_spawned, g_dyn_cid_on_invader_arrived,
             g_dyn_cid_request_incident_invader_enemy_bp);
    aegis_log("INFO", log_buf);
}

/* Safely validate if a pointer and length can be read without causing SIGSEGV */
static int is_readable_memory(const void* ptr, size_t len) {
    if (!ptr || len == 0) return 0;
    if (!is_valid_ptr(ptr)) return 0;
    if (g_dev_null_fd < 0) {
        g_dev_null_fd = open("/dev/null", O_WRONLY | O_CLOEXEC);
    }
    if (g_dev_null_fd >= 0) {
        size_t check_len = len > 4096 ? 4096 : len;
        return (write(g_dev_null_fd, ptr, check_len) == (ssize_t)check_len);
    }
    return 0;
}

static int verify_raid_observation_contract(void) {
    static const uint8_t request_wrapper[24] = {
        0x53, 0x48, 0x83, 0xec, 0x20, 0x48, 0x89, 0xfb,
        0x48, 0xc7, 0x44, 0x24, 0x18, 0x00, 0x00, 0x00,
        0x00, 0x48, 0x89, 0x74, 0x24, 0x08, 0x48, 0x89,
    };
    static const uint8_t broadcast_start[16] = {
        0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x54, 0x53,
        0x48, 0x81, 0xec, 0x20, 0x01, 0x00, 0x00, 0x49,
    };
    const void* request_addr = (const void*)ADDR_REQUEST_INCIDENT_INVADER_ENEMY_BP;
    const void* start_addr = (const void*)ADDR_BROADCAST_INVADER_START;
    return AEGIS_RAID_OBSERVATION_ADAPTER_SUPPORTED &&
           is_readable_memory(request_addr, sizeof(request_wrapper)) &&
           is_readable_memory(start_addr, sizeof(broadcast_start)) &&
           memcmp(request_addr, request_wrapper, sizeof(request_wrapper)) == 0 &&
           memcmp(start_addr, broadcast_start, sizeof(broadcast_start)) == 0;
}

static int is_engine_mapped(void) {
    static const uint8_t weak_get_sig[4] = { 0x8b, 0x4f, 0x04, 0x85 };
    uint8_t probe[4];
    return raid_safe_copy(probe, (const void*)ADDR_UNREAL_WEAK_OBJ_GET, 4) &&
           memcmp(probe, weak_get_sig, 4) == 0;
}

static int verify_isolated_native_request_contract(void) {
    static const uint8_t native_request[27] = {
        0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x54, 0x53,
        0x48, 0x81, 0xec, 0xb0, 0x00, 0x00, 0x00, 0x8b,
        0x87, 0xe0, 0x01, 0x00, 0x00, 0x3b, 0x87, 0x0c,
        0x02, 0x00, 0x00,
    };
    static const uint8_t setup_incident[26] = {
        0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41,
        0x54, 0x53, 0x48, 0x81, 0xec, 0xe8, 0x00, 0x00,
        0x00, 0x49, 0x89, 0xd4, 0x48, 0x89, 0xf5, 0x48,
        0x89, 0xfb,
    };
    static const uint8_t request_cleanup[20] = {
        0x55, 0x41, 0x57, 0x41, 0x56, 0x53, 0x50, 0x49,
        0x89, 0xff, 0xc7, 0x87, 0xa0, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
    };
    const void* request_addr = (const void*)ADDR_REQUEST_INCIDENT_INVADER_ENEMY_NATIVE;
    const void* setup_addr = (const void*)ADDR_INVADER_SETUP_INCIDENT;
    const void* cleanup_addr = (const void*)ADDR_INVADER_REQUEST_CLEANUP;
    return is_readable_memory(request_addr, sizeof(native_request)) &&
           is_readable_memory(setup_addr, sizeof(setup_incident)) &&
           memcmp(request_addr, native_request, sizeof(native_request)) == 0 &&
           memcmp(setup_addr, setup_incident, sizeof(setup_incident)) == 0 &&
           (!AEGIS_ISOLATED_RAID_CLEANUP_PROBE ||
            (is_readable_memory(cleanup_addr, sizeof(request_cleanup)) &&
             memcmp(cleanup_addr, request_cleanup, sizeof(request_cleanup)) == 0));
}

/* Convert Unreal Engine UTF-16LE (char16_t) string to UTF-8 */
static int utf16le_to_utf8(const uint16_t* src, int src_len, char* dst, int dst_size) {
    if (!src || src_len <= 0 || !dst || dst_size <= 0) {
        if (dst && dst_size > 0) dst[0] = '\0';
        return 0;
    }
    int di = 0;
    for (int i = 0; i < src_len && src[i] != 0; i++) {
        uint32_t cp = src[i];
        if (cp >= 0xD800 && cp <= 0xDBFF && (i + 1) < src_len) {
            uint32_t low = src[i + 1];
            if (low >= 0xDC00 && low <= 0xDFFF) {
                cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                i++;
            }
        }
        if (cp < 0x80) {
            if (di + 1 >= dst_size) break;
            dst[di++] = (char)cp;
        } else if (cp < 0x800) {
            if (di + 2 >= dst_size) break;
            dst[di++] = (char)(0xC0 | (cp >> 6));
            dst[di++] = (char)(0x80 | (cp & 0x3F));
        } else if (cp < 0x10000) {
            if (di + 3 >= dst_size) break;
            dst[di++] = (char)(0xE0 | (cp >> 12));
            dst[di++] = (char)(0x80 | ((cp >> 6) & 0x3F));
            dst[di++] = (char)(0x80 | (cp & 0x3F));
        } else {
            if (di + 4 >= dst_size) break;
            dst[di++] = (char)(0xF0 | (cp >> 18));
            dst[di++] = (char)(0x80 | ((cp >> 12) & 0x3F));
            dst[di++] = (char)(0x80 | ((cp >> 6) & 0x3F));
            dst[di++] = (char)(0x80 | (cp & 0x3F));
        }
    }
    dst[di] = '\0';
    return di;
}

/* Escape string for safe JSON embedding */
static void escape_json_string(const char* src, char* dst, int dst_size) {
    if (!src || !dst || dst_size <= 0) return;
    int di = 0;
    for (int i = 0; src[i] && di < dst_size - 4; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"') { dst[di++] = '\\'; dst[di++] = '"'; }
        else if (c == '\\') { dst[di++] = '\\'; dst[di++] = '\\'; }
        else if (c == '\n') { dst[di++] = '\\'; dst[di++] = 'n'; }
        else if (c == '\r') { dst[di++] = '\\'; dst[di++] = 'r'; }
        else if (c == '\t') { dst[di++] = '\\'; dst[di++] = 't'; }
        else if (c < 32) { /* skip unprintable control characters */ }
        else { dst[di++] = (char)c; }
    }
    dst[di] = '\0';
}

/* Resolve FName ASCII string from UE5 FNamePool 2D Blocks array using zero syscalls (<2ns) */
static int get_fname_ansi(uint32_t cid, char* dst, size_t max_len) {
    if (cid == 0 || !dst || max_len == 0) {
        if (dst && max_len > 0) dst[0] = '\0';
        return 0;
    }
    uint32_t block_idx = cid >> 16;
    uint32_t offset = (cid & 0xFFFF) * 2;
    if (block_idx >= FNAME_MAX_BLOCKS) {
        dst[0] = '\0';
        return 0;
    }
    const uintptr_t* blocks = (const uintptr_t*)FNAME_BLOCKS_ADDR;
    uintptr_t block = blocks[block_idx];
    if (!block || !is_valid_ptr((const void*)block)) {
        dst[0] = '\0';
        return 0;
    }
    uintptr_t addr = block + offset;
    if (!is_readable_memory((const void*)addr, 4)) {
        dst[0] = '\0';
        return 0;
    }
    uint16_t header = *(const uint16_t*)addr;
    int is_wide = header & 1;
    uint32_t len = header >> 6;
    if (is_wide || len == 0 || len >= max_len) {
        dst[0] = '\0';
        return 0;
    }
    const char* src = (const char*)(addr + 2);
    if (!is_readable_memory(src, len)) {
        dst[0] = '\0';
        return 0;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
    return (int)len;
}

/* Invader Manager is captured via Tick Detour Hook & Broadcast hooks */
static inline void* scan_for_invader_manager(void) {
    return NULL;
}


/* Robust check if a victim pawn is an invader from the active raid */
static inline int is_raid_invader_pawn(void* pawn) {
    if (!pawn || !is_valid_ptr(pawn) || !is_readable_memory(pawn, 0x300)) return 0;

    /* 1. Component Array Scan (OwnedComponents / InstanceComponents at +0x188) */
    void** comp_data = *(void***)((const uint8_t*)pawn + 0x188);
    int32_t comp_count = *(const int32_t*)((const uint8_t*)pawn + 0x190);
    if (comp_data && is_valid_ptr(comp_data) && comp_count > 0 && comp_count < 64 && is_readable_memory(comp_data, comp_count * sizeof(void*))) {
        for (int i = 0; i < comp_count; i++) {
            void* comp = comp_data[i];
            if (comp && is_valid_ptr(comp) && is_readable_memory(comp, 8)) {
                if (*(uintptr_t*)comp == VTABLE_UPAL_AI_COMBAT_MODULE_INVADER) return 1;
            }
        }
    }

    /* 2. Check Controller's components (Controller at +0x288 / +0x290 / +0x298) */
    for (int off = 0x280; off <= 0x2b0; off += 8) {
        void* ctrl = *(void**)((const uint8_t*)pawn + off);
        if (ctrl && is_valid_ptr(ctrl) && is_readable_memory(ctrl, 0x200)) {
            void** ctrl_comps = *(void***)((const uint8_t*)ctrl + 0x188);
            int32_t ctrl_c_count = *(const int32_t*)((const uint8_t*)ctrl + 0x190);
            if (ctrl_comps && is_valid_ptr(ctrl_comps) && ctrl_c_count > 0 && ctrl_c_count < 64 && is_readable_memory(ctrl_comps, ctrl_c_count * sizeof(void*))) {
                for (int i = 0; i < ctrl_c_count; i++) {
                    void* comp = ctrl_comps[i];
                    if (comp && is_valid_ptr(comp) && is_readable_memory(comp, 8)) {
                        if (*(uintptr_t*)comp == VTABLE_UPAL_AI_COMBAT_MODULE_INVADER) return 1;
                    }
                }
            }
        }
    }

    /* 3. Fallback: Check FName of character / class */
    uint32_t name_cid = *(const uint32_t*)((const uint8_t*)pawn + 0x18);
    char name_buf[64] = {0};
    if (name_cid != 0 && get_fname_ansi(name_cid, name_buf, sizeof(name_buf))) {
        if (strcasestr(name_buf, "Invader") || strcasestr(name_buf, "RAID")) return 1;
    }

    void* uclass = *(void**)((const uint8_t*)pawn + 0x10);
    if (uclass && is_valid_ptr(uclass) && is_readable_memory(uclass, 0x20)) {
        uint32_t class_cid = *(const uint32_t*)((const uint8_t*)uclass + 0x18);
        char class_buf[64] = {0};
        if (class_cid != 0 && get_fname_ansi(class_cid, class_buf, sizeof(class_buf))) {
            if (strcasestr(class_buf, "Invader") || strcasestr(class_buf, "RAID")) return 1;
        }
    }

    return 0;
}

/* PalServer ELF 8d5c5cb6 / BuildID 3f719041: 0x74fbb4b calls the
 * APalCharacter class producer, then compares target depth at +0x38 and
 * target +0x30 with object.ClassPrivate ancestry[depth] at class+0x30.
 * This helper performs only guarded reads; neither names nor pointers alone
 * authorize a class relationship. */
static int raid_actor_is_child_of(void* actor, void* target_class) {
    UE_UObject object;
    int32_t target_depth = -1;
    int32_t actor_depth = -1;
    void* ancestry = NULL;
    void* ancestor = NULL;
    if (!actor || !target_class ||
        !raid_safe_copy(&object, actor, sizeof(object)) ||
        !object.ClassPrivate ||
        !raid_safe_copy(&target_depth, (uint8_t*)target_class + 0x38,
                        sizeof(target_depth)) ||
        !raid_safe_copy(&actor_depth, (uint8_t*)object.ClassPrivate + 0x38,
                        sizeof(actor_depth)) ||
        target_depth < 0 || actor_depth < target_depth || actor_depth > 256 ||
        !raid_safe_copy(&ancestry, (uint8_t*)object.ClassPrivate + 0x30,
                        sizeof(ancestry)) || !ancestry ||
        !raid_safe_copy(&ancestor, (uint8_t*)ancestry +
                        (size_t)target_depth * sizeof(ancestor), sizeof(ancestor))) {
        return 0;
    }
    return ancestor == (uint8_t*)target_class + 0x30;
}

#ifdef PAL_AEGIS_TESTING
static void* g_test_verified_pawn_class;
#endif

static void* resolve_verified_pawn_class(void) {
#ifdef PAL_AEGIS_TESTING
    if (g_test_verified_pawn_class) return g_test_verified_pawn_class;
#endif
    /* The APawn producer at 0xa72e350 loads slot 0xc2c82c0 and names the
     * class Pawn. Do not invoke its registration slow path from this hook. */
    static const uint8_t expected_prologue[9] = {
        0x50, 0x48, 0x8b, 0x05, 0x68, 0x9f, 0xb9, 0x01, 0x48
    };
    uint8_t actual_prologue[sizeof(expected_prologue)];
    void* pawn_class = NULL;
    void* fname_block = NULL;
    UE_UObject class_object;
    char class_name[64] = {0};
    if (!raid_safe_copy(actual_prologue, (const void*)ADDR_PAWN_CLASS_PRODUCER,
                        sizeof(expected_prologue)) ||
        memcmp(actual_prologue, expected_prologue, sizeof(expected_prologue)) != 0 ||
        !raid_safe_copy(&pawn_class, (const void*)ADDR_PAWN_CLASS_SLOT,
                        sizeof(pawn_class)) ||
        !pawn_class ||
        !raid_safe_copy(&class_object, pawn_class,
                        sizeof(class_object)) ||
        class_object.VTable != (void**)ADDR_VERIFIED_UCLASS_VTABLE ||
        class_object.NamePrivate.ComparisonIndex == 0 ||
        (class_object.NamePrivate.ComparisonIndex >> 16) >= FNAME_MAX_BLOCKS ||
        !raid_safe_copy(&fname_block,
                        (const uint8_t*)FNAME_BLOCKS_ADDR +
                        (class_object.NamePrivate.ComparisonIndex >> 16) * sizeof(fname_block),
                        sizeof(fname_block)) || !fname_block ||
        !get_fname_ansi(class_object.NamePrivate.ComparisonIndex,
                        class_name, sizeof(class_name)) ||
        strcmp(class_name, "Pawn") != 0) return NULL;
    return pawn_class;
}


static int is_verified_character_pawn(void* actor) {
    return raid_actor_is_child_of(actor, resolve_verified_pawn_class());
}

/* 0 leaves native damage untouched; positive/negative select outgoing/incoming. */
static int verified_raid_damage_direction_for_pawns(void* attacker, void* victim,
                                                    int attacker_verified,
                                                    int victim_verified) {
    if (!attacker_verified || !victim_verified) return 0;
    int attacker_is_raid = is_registered_raid_pawn(attacker);
    int victim_is_raid = is_registered_raid_pawn(victim);
    if (attacker_is_raid == victim_is_raid) return 0;
    return attacker_is_raid ? 1 : -1;
}

static int verified_raid_damage_direction(void* attacker, void* victim) {
    return verified_raid_damage_direction_for_pawns(
        attacker, victim, is_verified_character_pawn(attacker),
        is_verified_character_pawn(victim));
}

#ifdef PAL_AEGIS_TESTING
static int g_test_raid_damage_schema_verified;
#endif

static int raid_damage_layout_ready(void);
static int raid_damage_consumption_ready(void);
static int raid_ai_damage_route_ready(void);

static int raid_damage_cid_observed(uint32_t cid) {
    return cid == PAL_FN_DAMAGE_TO_NPC_CID || cid == g_dyn_cid_damage_to_npc ||
           cid == PAL_FN_DAMAGE_TO_PLAYER_CID || cid == g_dyn_cid_damage_to_player;
}

typedef struct {
    int32_t native_damage;
    void* attacker;
    void* defender;
    uint8_t apply_native_damage;
} AegisControllerDamage;

#ifdef PAL_AEGIS_TESTING
static int g_test_controller_damage_layout;
#endif

/* Exact PalPlayerController ToNPC/ToEnemyPlayer reflected ParmsSize=0x138.
 * Unsupported CIDs and unexpected function owners stay on the vanilla path. */
static int decode_controller_damage(void* context, void* function,
                                    uint32_t cid, void* parms,
                                    AegisControllerDamage* out) {
    if (!out || !context || !function || !parms ||
        !(cid == PAL_FN_DAMAGE_TO_NPC_CID || cid == g_dyn_cid_damage_to_npc ||
          cid == PAL_FN_DAMAGE_TO_PLAYER_CID || cid == g_dyn_cid_damage_to_player)) return 0;
    int owner_verified = 0;
#ifdef PAL_AEGIS_TESTING
    owner_verified = g_test_controller_damage_layout;
#endif
    if (!owner_verified) {
        UE_UObject function_object;
        UE_UObject function_class;
        UE_UObject owner_class;
        uint16_t parms_size = 0;
        char function_class_name[32];
        char owner_name[64];
        if (!raid_safe_copy(&function_object, function,
                            sizeof(function_object)) ||
            !function_object.ClassPrivate || !function_object.OuterPrivate ||
            !raid_safe_copy(&function_class, function_object.ClassPrivate,
                            sizeof(function_class)) ||
            !get_fname_ansi(function_class.NamePrivate.ComparisonIndex,
                            function_class_name,
                            sizeof(function_class_name)) ||
            strcmp(function_class_name, "Function") != 0 ||
            !raid_safe_copy(&owner_class, function_object.OuterPrivate,
                            sizeof(owner_class)) ||
            !get_fname_ansi(owner_class.NamePrivate.ComparisonIndex,
                            owner_name, sizeof(owner_name)) ||
            strcmp(owner_name, "PalPlayerController") != 0 ||
            !raid_actor_is_child_of(context, function_object.OuterPrivate) ||
            !raid_safe_copy(&parms_size, (uint8_t*)function + 0x58,
                            sizeof(parms_size)) || parms_size != 0x138) return 0;
    }
    return raid_safe_copy(&out->native_damage, parms, sizeof(out->native_damage)) &&
           raid_safe_copy(&out->attacker, (uint8_t*)parms + 0x48,
                          sizeof(out->attacker)) &&
           raid_safe_copy(&out->defender, (uint8_t*)parms + 0x130,
                          sizeof(out->defender)) &&
           raid_safe_copy(&out->apply_native_damage, (uint8_t*)parms + 0xdb,
                          sizeof(out->apply_native_damage));
}

static int raid_damage_schema_verified(uint32_t cid) {
    if (!(cid == PAL_FN_DAMAGE_TO_NPC_CID || cid == g_dyn_cid_damage_to_npc ||
          cid == PAL_FN_DAMAGE_TO_PLAYER_CID || cid == g_dyn_cid_damage_to_player)) return 0;
#ifdef PAL_AEGIS_TESTING
    return g_test_raid_damage_schema_verified;
#else
    return raid_damage_layout_ready() &&
           raid_damage_consumption_ready() &&
           raid_ai_damage_route_ready();
#endif
}

static int raid_damage_layout_ready(void) {
    return 1; /* Exact ELF and live CPF_Parm/FProperty chain, guarded per call. */
}

static int raid_damage_consumption_ready(void) {
    return 0; /* Native branch proven; final actor-state field not yet HP-proven. */
}

static int raid_ai_damage_route_ready(void) {
    return 0; /* No exact raid-AI incoming/outgoing route proof yet. */
}

static void raid_damage_observe_unscaled(const char* hook, uint32_t cid,
                                         void* context, void* parms,
                                         const char* reason) {
    static uint64_t last_log_ms;
    uint64_t now_ms = get_monotonic_time_ms();
    uint64_t previous = __atomic_load_n(&last_log_ms, __ATOMIC_RELAXED);
    if (now_ms - previous < 1000 ||
        !__atomic_compare_exchange_n(&last_log_ms, &previous, now_ms, 0,
                                     __ATOMIC_RELAXED, __ATOMIC_RELAXED)) return;
    char message[192];
    snprintf(message, sizeof(message),
             "[PalAegis] Raid damage unchanged hook=%s cid=%u reason=%s context_present=%d parms_present=%d",
             hook, cid, reason, context != NULL, parms != NULL);
    aegis_log("INFO", message);
}

/* Called once before the original from either ProcessEvent entry. */
static void apply_verified_raid_damage(const char* hook, void* context,
                                       void* function, uint32_t cid,
                                       void* parms) {
    if (!raid_damage_cid_observed(cid) || !g_raid_enhancement_verified ||
        g_raid_snapshot_expires_unix <= (uint64_t)time(NULL) ||
        !g_active_raid.active || g_active_raid.tier < 2) return;
    if (refresh_active_raid_incident() != AEGIS_INCIDENT_PRESENT ||
        g_raid_incident_generation_conflict) {
        raid_damage_observe_unscaled(hook, cid, context, parms,
                                     "incident_identity_unverified");
        return;
    }
    if (!raid_damage_schema_verified(cid)) {
        raid_damage_observe_unscaled(hook, cid, context, parms,
                                     "damage_schema_unverified");
        return;
    }
    AegisControllerDamage damage = {0};
    if (!decode_controller_damage(context, function, cid, parms, &damage) ||
        !damage.apply_native_damage || damage.native_damage <= 0) {
        raid_damage_observe_unscaled(hook, cid, context, parms,
                                     "damage_fields_unreadable_or_nonpositive");
        return;
    }
    int direction = verified_raid_damage_direction(damage.attacker,
                                                   damage.defender);
    if (!direction) {
        raid_damage_observe_unscaled(hook, cid, context, parms,
                                     "no_verified_pawn_direction");
        return;
    }
    int32_t scaled = scale_verified_raid_damage(
        damage.native_damage, g_active_raid.tier, direction > 0);
    if (scaled == damage.native_damage) return;
    if (!raid_safe_write(parms, &scaled, sizeof(scaled))) return;
    uint64_t now_ms = get_monotonic_time_ms();
    g_active_raid.enhancement_apply_count++;
    g_active_raid.last_observed_ms = now_ms;
    if (now_ms - g_active_raid.last_enhancement_event_ms >= 1000) {
        g_active_raid.last_enhancement_event_ms = now_ms;
        AegisRingEvent evt;
        memset(&evt, 0, sizeof(evt));
        evt.event_type = AEGIS_EVT_RAID_ENHANCEMENT_APPLIED;
        evt.ts = (uint64_t)time(NULL);
        evt.slot = g_active_raid.tier;
        evt.category = direction > 0 ? 1U : 0U;
        evt.damage = damage.native_damage;
        evt.trade_price = scaled;
        memcpy(evt.raid_id, g_active_raid.raid_id, 16);
        memcpy(evt.base_guid, g_active_raid.base_guid, 16);
        ring_enqueue(&evt);
    }
}

typedef struct {
    void* context;
    void* parms;
    uint32_t cid;
} AegisDamageDispatch;

static __thread AegisDamageDispatch g_damage_dispatch_in_flight;

static void dispatch_raid_damage_once(const char* hook, void* context,
                                      void* function, uint32_t cid, void* parms,
                                      ProcessEvent_t original) {
    AegisDamageDispatch prior = g_damage_dispatch_in_flight;
    int duplicate = prior.context == context && prior.parms == parms &&
                    prior.cid == cid && parms != NULL;
    if (!duplicate) apply_verified_raid_damage(hook, context, function,
                                               cid, parms);
    g_damage_dispatch_in_flight = (AegisDamageDispatch){context, parms, cid};
    if (original) original(context, function, parms);
    g_damage_dispatch_in_flight = prior;
}

/* Exact-ELF native 0x6e73ca0 observation candidate. Installation is
 * compile-flag, isolated-env and marker gated, at constructor time only.
 * Every entry, including redirects, calls its original once. */
typedef void (*AegisDamageConsumer_t)(void* component, const void* info);
static AegisDamageConsumer_t g_orig_damage_consumer;
static int g_damage_consumer_hook_installed;
static __thread unsigned int g_damage_consumer_depth;
static __thread void* g_damage_consumer_parent_component;
static __thread const void* g_damage_consumer_parent_info;
static uint64_t g_damage_consumer_observed_count;
static uint64_t g_damage_consumer_registered_count;
static uint64_t g_damage_consumer_log_suppressed;
static uint64_t g_damage_consumer_last_log_ms;

void Aegis_DamageConsumer_ObservationHook(void* component, const void* info) {
    AegisDamageConsumer_t original = g_orig_damage_consumer;
    if (!original) {
        aegis_log("ERROR", "[PalAegis] Native damage observer has no original; hook must remain uninstalled.");
        return;
    }
    uint8_t before[0x130];
    uint8_t after[0x130];
    int readable_before = raid_safe_copy(before, info, sizeof(before));
    void* attacker = NULL;
    void* owner_candidate = NULL;
    if (readable_before) memcpy(&attacker, before + 0x48, sizeof(attacker));
    raid_safe_copy(&owner_candidate,
                   component ? (uint8_t*)component + 0x20 : NULL,
                   sizeof(owner_candidate));
    int attacker_registered = is_registered_raid_pawn(attacker);
    uint64_t registered_ordinal = attacker_registered
        ? __atomic_add_fetch(&g_damage_consumer_registered_count, 1,
                             __ATOMIC_RELAXED) : 0;
    int attacker_pawn = is_verified_character_pawn(attacker);
    int owner_pawn = is_verified_character_pawn(owner_candidate);
    int32_t native_before = 0;
    if (readable_before) memcpy(&native_before, before, sizeof(native_before));
    char raid_id[37] = "00000000-0000-0000-0000-000000000000";
    char base_guid[37] = "00000000-0000-0000-0000-000000000000";
    void* incident_before = g_active_raid.incident_ptr;
    int raid_active_before = g_active_raid.active;
    int incident_uncertain_before = g_raid_incident_identity_uncertain;
    int generation_conflict_before = g_raid_incident_generation_conflict;
    if (raid_active_before) {
        format_guid_bytes(g_active_raid.raid_id, raid_id);
        format_guid_bytes(g_active_raid.base_guid, base_guid);
    }
    unsigned int depth = g_damage_consumer_depth;
    void* parent_component = g_damage_consumer_parent_component;
    const void* parent_info = g_damage_consumer_parent_info;
    g_damage_consumer_depth = depth + 1;
    g_damage_consumer_parent_component = component;
    g_damage_consumer_parent_info = info;
    original(component, info);
    g_damage_consumer_parent_component = parent_component;
    g_damage_consumer_parent_info = parent_info;
    g_damage_consumer_depth = depth;
    int readable_after = raid_safe_copy(after, info, sizeof(after));
    uint64_t observed_ordinal = __atomic_add_fetch(
        &g_damage_consumer_observed_count, 1, __ATOMIC_RELAXED);
    uint64_t now_ms = get_monotonic_time_ms();
    uint64_t last = __atomic_load_n(&g_damage_consumer_last_log_ms,
                                    __ATOMIC_RELAXED);
    if (!(attacker_registered && registered_ordinal <= 16) &&
        (now_ms - last < 1000 ||
         !__atomic_compare_exchange_n(&g_damage_consumer_last_log_ms,
                                      &last, now_ms, 0,
                                      __ATOMIC_RELAXED, __ATOMIC_RELAXED))) {
        __atomic_fetch_add(&g_damage_consumer_log_suppressed, 1,
                           __ATOMIC_RELAXED);
        return;
    }
    char message[512];
    snprintf(message, sizeof(message),
             "[PalAegis] Native damage observed raid=%s base=%s incident=%p entry_active=%d entry_uncertain=%d entry_generation_conflict=%d post_identity_changed=%d component=%p info=%p depth=%u same_parent_component=%d same_parent_info=%d attacker_registered=%d attacker_pawn=%d owner_candidate_pawn=%d victim_unverified=1 native_before=%d apply_native=%d info_readable=%d/%d info_changed_by_original=%d total=%llu registered_total=%llu suppressed=%llu",
             raid_id, base_guid, incident_before, raid_active_before,
             incident_uncertain_before, generation_conflict_before,
             incident_before != g_active_raid.incident_ptr ||
                 raid_active_before != g_active_raid.active,
             component, info, depth,
             component == parent_component, info == parent_info,
             attacker_registered, attacker_pawn, owner_pawn, native_before,
             readable_before ? before[0xdb] != 0 : 0,
             readable_before, readable_after,
             readable_before && readable_after &&
                 memcmp(before, after, sizeof(before)) != 0,
             (unsigned long long)observed_ordinal,
             (unsigned long long)__atomic_load_n(
                 &g_damage_consumer_registered_count, __ATOMIC_RELAXED),
             (unsigned long long)__atomic_load_n(
                 &g_damage_consumer_log_suppressed, __ATOMIC_RELAXED));
    aegis_log("INFO", message);
}

static int install_isolated_damage_consumer_observer(void) {
#if AEGIS_ISOLATED_DAMAGE_CONSUMER_OBSERVER
    const char* enabled = getenv("PAL_AEGIS_ISOLATED_DAMAGE_OBSERVER");
    if (!enabled || strcmp(enabled, "1") != 0 ||
        access("/palworld/security/isolated-damage-observation.marker", F_OK) != 0 ||
        g_damage_consumer_hook_installed) return 0;
    uint8_t* target = (uint8_t*)0x06e73ca0ULL;
    static const uint8_t expected[17] = {
        0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54,
        0x53, 0x48, 0x81, 0xec, 0x18, 0x03, 0x00, 0x00
    };
    if (!is_readable_memory(target, sizeof(expected)) ||
        memcmp(target, expected, sizeof(expected)) != 0) {
        aegis_log("ERROR", "[PalAegis] Isolated native damage prologue mismatch; no observer installed.");
        return -1;
    }
    size_t page_size = (size_t)getpagesize();
    void* target_page = (void*)((uintptr_t)target & ~(page_size - 1));
    void* trampoline_page = mmap(NULL, page_size, PROT_READ | PROT_WRITE,
                                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (trampoline_page == MAP_FAILED)
        return -1;
    memcpy(trampoline_page, expected, sizeof(expected));
    uint8_t resume[14] = {0xff, 0x25, 0, 0, 0, 0};
    uint64_t resume_address = (uint64_t)(target + sizeof(expected));
    memcpy(resume + 6, &resume_address, sizeof(resume_address));
    memcpy((uint8_t*)trampoline_page + sizeof(expected), resume,
           sizeof(resume));
    __builtin___clear_cache((char*)trampoline_page,
                            (char*)trampoline_page + 31);
    if (mprotect(trampoline_page, page_size, PROT_READ | PROT_EXEC) != 0) {
        munmap(trampoline_page, page_size);
        return -1;
    }
    if (mprotect(target_page, page_size, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        munmap(trampoline_page, page_size);
        return -1;
    }
    g_orig_damage_consumer = (AegisDamageConsumer_t)trampoline_page;
    uint8_t jump[17] = {0xff, 0x25, 0, 0, 0, 0};
    uint64_t hook_address = (uint64_t)Aegis_DamageConsumer_ObservationHook;
    memcpy(jump + 6, &hook_address, sizeof(hook_address));
    jump[14] = jump[15] = jump[16] = 0x90;
    memcpy(target, jump, sizeof(jump));
    __builtin___clear_cache((char*)target, (char*)target + sizeof(jump));
    if (mprotect(target_page, page_size, PROT_READ | PROT_EXEC) != 0) {
        aegis_log("ERROR", "[PalAegis] Isolated native damage target RX restore failed; terminating isolated process.");
        _exit(126);
    }
    g_damage_consumer_hook_installed = 1;
    aegis_log("INFO", "[PalAegis] Isolated native damage observer installed at constructor time.");
#endif
    return 0;
}

/* Execute safe breach drop on an invader pawn (must be called on Game Thread) */
static void apply_airborne_breach(void* pawn, int index) {
    if (!pawn || !is_valid_ptr(pawn) || !is_readable_memory(pawn, 0x1a8)) return;
    void* root_comp = *(void**)((const uint8_t*)pawn + 0x198);
    if (!root_comp || !is_valid_ptr(root_comp) || !is_readable_memory(root_comp, 0x140)) return;

    /* Airborne Paratrooper Drop: radius 1200~1800u (12~18m), angle offset by index, altitude +25m (2500u) */
    double angle = (double)index * 0.785398; /* 45 deg step */
    double radius = 1200.0 + (double)(index % 5) * 150.0;
    double target_x = g_active_raid.base_x + cos(angle) * radius;
    double target_y = g_active_raid.base_y + sin(angle) * radius;
    double target_z = g_active_raid.base_z + 2500.0; /* Airborne Drop (+25m) */

    *(double*)((uint8_t*)root_comp + 0x128) = target_x;
    *(double*)((uint8_t*)root_comp + 0x130) = target_y;
    *(double*)((uint8_t*)root_comp + 0x138) = target_z;
}


/* Search InvaderEnemyDataTable for row matching target squad group name */
static int find_datatable_row_and_key(void* dt, const char* target_squad_name, void** out_row_ptr, uint32_t* out_key_cid, uint32_t* out_squad_cid) {
    if (!dt || !is_valid_ptr(dt) || !target_squad_name) return 0;
    if (!is_readable_memory((const uint8_t*)dt + 0x60, 0x10)) return 0;
    void* data_ptr = *(void**)((const uint8_t*)dt + 0x30);
    int32_t count = *(const int32_t*)((const uint8_t*)dt + 0x38);
    void* bits_ptr = *(void**)((const uint8_t*)dt + 0x50);
    int32_t num_bits = *(const int32_t*)((const uint8_t*)dt + 0x58);
    if (!data_ptr || count <= 0 || !bits_ptr || num_bits <= 0) return 0;

    int bytes = (num_bits + 7) / 8;
    if (!is_readable_memory(bits_ptr, bytes)) return 0;
    const uint8_t* bitmask = (const uint8_t*)bits_ptr;

    char sq_buf[128];
    for (int i = 0; i < num_bits; i++) {
        int byte_idx = i / 8;
        int bit_idx = i % 8;
        if (byte_idx < bytes && (bitmask[byte_idx] & (1 << bit_idx))) {
            const uint8_t* elem = (const uint8_t*)data_ptr + i * 24;
            if (!is_readable_memory(elem, 24)) continue;
            void* row_ptr = *(void**)(elem + 8);
            if (row_ptr && is_valid_ptr(row_ptr) && is_readable_memory(row_ptr, 0xc8)) {
                uint32_t r_sq = *(const uint32_t*)((const uint8_t*)row_ptr + 8);
                if (r_sq != 0 && get_fname_ansi(r_sq, sq_buf, sizeof(sq_buf))) {
                    if (strcmp(sq_buf, target_squad_name) == 0) {
                        if (out_row_ptr) *out_row_ptr = row_ptr;
                        if (out_key_cid) *out_key_cid = *(const uint32_t*)elem;
                        if (out_squad_cid) *out_squad_cid = r_sq;
                        return 1;
                    }
                }
            }
        }
    }
    return 0;
}

/* Check and consume raid override flag file */
static int check_and_consume_raid_override(int* out_tier) {
    const char* paths[] = {
        "/palworld/security/palaegis_raid_override.json",
        "/palworld/palaegis_raid_override.json",
        "/dev/shm/palaegis_raid_override.json",
        NULL
    };
    for (int i = 0; paths[i] != NULL; i++) {
        FILE* fp = fopen(paths[i], "r");
        if (fp) {
            char buf[512] = {0};
            size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
            fclose(fp);
            unlink(paths[i]);
            if (n > 0) {
                char* t_ptr = strstr(buf, "\"tier\":");
                if (t_ptr) {
                    int t = atoi(t_ptr + 7);
                    if (t >= 1 && t <= 3) {
                        if (out_tier) *out_tier = t;
                        return 1;
                    }
                }
            }
        }
    }
    return 0;
}


/* Unreal Engine Game Engine Fair Base Price Table (Gold per unit) */
static int32_t get_item_engine_base_price(const char* name) {
    if (!name || name[0] == '\0') return 1;

    /* Raw common materials (1G ~ 5G) */
    if (strcasecmp(name, "Wood") == 0) return 1;
    if (strcasecmp(name, "Stone") == 0) return 1;
    if (strcasecmp(name, "Fiber") == 0) return 1;
    if (strcasecmp(name, "Berry") == 0 || strcasecmp(name, "Baked_Berry") == 0) return 2;
    if (strcasecmp(name, "Pal_crystal_s") == 0) return 5;
    if (strcasecmp(name, "Charcoal") == 0) return 3;
    if (strcasecmp(name, "Arrow") == 0) return 2;
    if (strcasecmp(name, "Bone") == 0) return 3;
    if (strcasecmp(name, "Horn") == 0) return 5;
    if (strcasecmp(name, "Leather") == 0) return 5;
    if (strcasecmp(name, "Wool") == 0) return 3;

    /* Intermediate materials (10G ~ 50G) */
    if (strcasecmp(name, "Ore") == 0) return 10;
    if (strcasecmp(name, "IronIngot") == 0 || strcasecmp(name, "CopperIngot") == 0) return 20;
    if (strcasecmp(name, "StealIngot") == 0) return 40;
    if (strcasecmp(name, "Cement") == 0) return 15;
    if (strcasecmp(name, "Gunpowder") == 0) return 20;
    if (strcasecmp(name, "Nail") == 0) return 20;
    if (strcasecmp(name, "Sulfur") == 0) return 15;
    if (strcasecmp(name, "Coal") == 0) return 15;

    /* Advanced materials (80G ~ 500G) */
    if (strcasecmp(name, "Polymer") == 0) return 80;
    if (strcasecmp(name, "PalMetalIngot") == 0) return 200;
    if (strcasecmp(name, "CarbonFiber") == 0) return 100;
    if (strcasecmp(name, "CircuitBoard") == 0) return 150;
    if (strcasecmp(name, "Ancient_Materials") == 0) return 300;
    if (strcasecmp(name, "MachineParts2") == 0) return 500;

    /* Sakurajima & Bulk Materials */
    if (strcasecmp(name, "CrudeOil") == 0) return 20;
    if (strcasecmp(name, "Plasteel") == 0) return 60;
    if (strcasecmp(name, "PalFluid") == 0) return 15;
    if (strcasecmp(name, "ElectricOrgan") == 0 || strcasecmp(name, "FlameOrgan") == 0 || strcasecmp(name, "IceOrgan") == 0) return 25;

    /* Spheres */
    if (strcasecmp(name, "PalSphere") == 0) return 100;
    if (strcasecmp(name, "PalSphere_Mega") == 0) return 400;
    if (strcasecmp(name, "PalSphere_Giga") == 0) return 800;
    if (strcasecmp(name, "PalSphere_Tera") == 0) return 1500;
    if (strcasecmp(name, "PalSphere_Master") == 0 || strcasecmp(name, "PalSphere_Ultra") == 0) return 5000;
    if (strcasecmp(name, "PalSphere_Legend") == 0) return 10000;
    if (strcasecmp(name, "PalSphere_Ultimate") == 0) return 20000;

    /* Ammo */
    if (strcasecmp(name, "RoughBullet") == 0) return 10;
    if (strcasecmp(name, "HandgunBullet") == 0) return 20;
    if (strcasecmp(name, "RifleBullet") == 0) return 50;
    if (strcasecmp(name, "ShotgunBullet") == 0) return 40;
    if (strcasecmp(name, "AssaultRifleBullet") == 0 || strcasecmp(name, "MachingunBullet") == 0) return 70;
    if (strcasecmp(name, "ExplosiveBullet") == 0 || strcasecmp(name, "RocketAmmo") == 0) return 500;
    if (strcasecmp(name, "EnergyAmmo") == 0) return 100;

    /* Weapons */
    if (strcasestr(name, "RocketLauncher")) return 50000;
    if (strcasestr(name, "LaserRifle")) return 60000;
    if (strcasestr(name, "AssaultRifle")) return 25000;
    if (strcasestr(name, "Shotgun")) return 15000;
    if (strcasestr(name, "Handgun")) return 5000;
    if (strcasestr(name, "Blueprint")) return 20000;

    /* Currency & Valuables */
    if (strcasecmp(name, "Money") == 0) return 1;
    if (strcasecmp(name, "DogCoin") == 0) return 1000;
    if (strcasecmp(name, "Ruby") == 0) return 2500;
    if (strcasecmp(name, "Sapphire") == 0) return 3500;
    if (strcasecmp(name, "Diamond") == 0) return 6000;

    /* Safe default floor for any unlisted item (1G to prevent blocking cheap items) */
    return 1;
}

/* Zero-Wait Non-blocking Send string packet to IPC core */
static int send_ipc_msg(int fd, const char* json_str) {
    if (fd < 0 || !json_str) return -1;

    /* Non-blocking trylock: never blocks the calling thread (crucial for game thread) */
    if (pthread_mutex_trylock(&g_ipc_send_mutex) != 0) {
        return -1;
    }

    char buf[6144];
    int written = snprintf(buf, sizeof(buf), "%s\n", json_str);
    int ret = -1;
    if (written > 0 && written < (int)sizeof(buf)) {
        ssize_t sent = send(fd, buf, (size_t)written, MSG_DONTWAIT | MSG_NOSIGNAL);
        ret = (sent > 0) ? 0 : -1;
    }

    pthread_mutex_unlock(&g_ipc_send_mutex);
    return ret;
}

/* Dispatch an event from the lock-free ring buffer over IPC (runs on background worker thread) */
static void dispatch_ring_event(int fd, const AegisRingEvent* evt) {
    if (fd < 0 || !evt) return;

    char json_pkt[5120];
    char sender_esc[128];
    char msg_esc[2048];
    escape_json_string(evt->sender, sender_esc, sizeof(sender_esc));
    escape_json_string(evt->message, msg_esc, sizeof(msg_esc));

    switch (evt->event_type) {
        case AEGIS_EVT_PAL_DROP_BLOCKED:
            snprintf(json_pkt, sizeof(json_pkt),
                "{\"event\":\"PAL_DROP_BLOCKED\",\"slot\":%d,\"sender\":\"%s\",\"ts\":%llu}",
                evt->slot, sender_esc, (unsigned long long)evt->ts);
            break;
        case AEGIS_EVT_BOOTH_UNDERPRICE_BLOCKED:
            snprintf(json_pkt, sizeof(json_pkt),
                "{\"event\":\"BOOTH_UNDERPRICE_BLOCKED\",\"sender\":\"%s\",\"trade_price\":%d,\"fair_price\":%d,\"details\":\"%s\",\"ts\":%llu}",
                sender_esc, evt->trade_price, evt->fair_price, evt->details, (unsigned long long)evt->ts);
            break;
        case AEGIS_EVT_CHAT_MESSAGE:
            snprintf(json_pkt, sizeof(json_pkt),
                "{\"event\":\"CHAT_MESSAGE\",\"category\":%u,\"sender\":\"%s\",\"player_uid\":\"%s\",\"message\":\"%s\",\"msg\":\"%s\",\"ts\":%llu}",
                evt->category, sender_esc, evt->player_uid, msg_esc, msg_esc, (unsigned long long)evt->ts);
            break;
        case AEGIS_EVT_DAMAGE_HACK_BLOCKED:
            snprintf(json_pkt, sizeof(json_pkt),
                "{\"event\":\"DAMAGE_EVENT\",\"sender\":\"%s\",\"damage\":%lld,\"details\":\"%s\",\"ts\":%llu}",
                sender_esc, (long long)evt->damage, evt->details, (unsigned long long)evt->ts);
            break;
        case AEGIS_EVT_DISMANTLE_FLOOD_BLOCKED:
            snprintf(json_pkt, sizeof(json_pkt),
                "{\"event\":\"DROP_EVENT\",\"type\":\"DISMANTLE_FLOOD\",\"sender\":\"%s\",\"details\":\"%s\",\"ts\":%llu}",
                sender_esc, evt->details, (unsigned long long)evt->ts);
            break;
        case AEGIS_EVT_CHAT_BLOCKED:
            snprintf(json_pkt, sizeof(json_pkt),
                "{\"event\":\"DROP_EVENT\",\"type\":\"CHAT_BLOCKED\",\"sender\":\"%s\",\"player_uid\":\"%s\",\"details\":\"%s\",\"ts\":%llu}",
                sender_esc, evt->player_uid, evt->details, (unsigned long long)evt->ts);
            break;
        case AEGIS_EVT_RAID_START: {
            char base_esc[128];
            char leader_esc[128];
            escape_json_string(evt->details, base_esc, sizeof(base_esc));
            escape_json_string(evt->message, leader_esc, sizeof(leader_esc));
            snprintf(json_pkt, sizeof(json_pkt),
                "{\"event\":\"RAID_START\",\"squad\":\"%s\",\"base_name\":\"%s\",\"leader\":\"%s\",\"enemy_level\":%d,\"base_x\":%.2f,\"base_y\":%.2f,\"base_z\":%.2f,\"ts\":%llu}",
                sender_esc, base_esc, leader_esc, evt->slot, evt->coord_x, evt->coord_y, evt->coord_z, (unsigned long long)evt->ts);
            break;
        }
        case AEGIS_EVT_RAID_END:
            snprintf(json_pkt, sizeof(json_pkt),
                "{\"event\":\"RAID_END\",\"squad\":\"%s\",\"ts\":%llu}",
                sender_esc, (unsigned long long)evt->ts);
            break;
        case AEGIS_EVT_RAID_AIRBORNE:
            snprintf(json_pkt, sizeof(json_pkt),
                "{\"event\":\"RAID_AIRBORNE\",\"details\":\"%s\",\"ts\":%llu}",
                evt->details, (unsigned long long)evt->ts);
            break;
        case AEGIS_EVT_INCIDENT_CLEANUP:
            snprintf(json_pkt, sizeof(json_pkt),
                "{\"event\":\"INCIDENT_CLEANUP\",\"details\":\"%s\",\"ts\":%llu}",
                evt->details, (unsigned long long)evt->ts);
            break;
        case AEGIS_EVT_INCIDENT_INVALID_OBSERVED:
            snprintf(json_pkt, sizeof(json_pkt),
                "{\"event\":\"INCIDENT_INVALID_OBSERVED\",\"details\":\"%s\",\"ts\":%llu}",
                evt->details, (unsigned long long)evt->ts);
            break;
        case AEGIS_EVT_RAID_WAVE2: {
            char base_esc[128];
            escape_json_string(evt->details, base_esc, sizeof(base_esc));
            snprintf(json_pkt, sizeof(json_pkt),
                "{\"event\":\"RAID_WAVE2\",\"base_name\":\"%s\",\"boss_a\":\"%s\",\"boss_b\":\"%s\",\"slot\":%d,\"base_x\":%.2f,\"base_y\":%.2f,\"base_z\":%.2f,\"ts\":%llu}",
                base_esc, evt->sender, evt->message, evt->slot, evt->coord_x, evt->coord_y, evt->coord_z, (unsigned long long)evt->ts);
            break;
        }
        case AEGIS_EVT_RAID_ENHANCEMENT_APPLIED: {
            char raid_id[37];
            char base_guid[37];
            format_guid_bytes(evt->raid_id, raid_id);
            format_guid_bytes(evt->base_guid, base_guid);
            snprintf(json_pkt, sizeof(json_pkt),
                "{\"event\":\"RAID_ENHANCEMENT_APPLIED\",\"raid_id\":\"%s\",\"base_guid\":\"%s\",\"tier\":%d,\"direction\":\"%s\",\"before\":%lld,\"after\":%d,\"ts\":%llu}",
                raid_id, base_guid, evt->slot, evt->category ? "outgoing" : "incoming",
                (long long)evt->damage, evt->trade_price,
                (unsigned long long)evt->ts);
            break;
        }
        case AEGIS_EVT_RAID_REQUESTED:
        case AEGIS_EVT_RAID_REQUEST_RETURNED:
        case AEGIS_EVT_RAID_REGISTERED:
        case AEGIS_EVT_RAID_SPAWN_CONFIRMED:
        case AEGIS_EVT_RAID_FIGHTING:
        case AEGIS_EVT_RAID_CLEANED:
        case AEGIS_EVT_RAID_ATTACK_ATTEMPT:
        case AEGIS_EVT_RAID_PENDING_OBSERVED:
        case AEGIS_EVT_RAID_SETUP_ENTERED:
        case AEGIS_EVT_RAID_SETUP_RETURNED:
        case AEGIS_EVT_RAID_OBSERVATION_LIMIT:
        case AEGIS_EVT_RAID_REQUEST_CLEANUP_OBSERVED:
        case AEGIS_EVT_RAID_PATHFIND_COMPLETE_OBSERVED:
        case AEGIS_EVT_RAID_STARTPOINT_REGISTERED_OBSERVED:
        case AEGIS_EVT_RAID_STARTPOINT_REMOVED_OBSERVED:
        case AEGIS_EVT_RAID_STARTPOINT_FILTER_SURVEY:
        case AEGIS_EVT_RAID_PATH_REQUEST_SUBMITTED_OBSERVED:
        case AEGIS_EVT_RAID_PATH_CALLBACK_OBSERVED:
        case AEGIS_EVT_RAID_TRACKING_RETIRED: {
            const char* event_name = "RAID_REQUESTED";
            if (evt->event_type == AEGIS_EVT_RAID_REQUEST_RETURNED) event_name = "RAID_REQUEST_RETURNED";
            else if (evt->event_type == AEGIS_EVT_RAID_REGISTERED) event_name = "RAID_REGISTERED";
            else if (evt->event_type == AEGIS_EVT_RAID_SPAWN_CONFIRMED) event_name = "RAID_SPAWN_CONFIRMED";
            else if (evt->event_type == AEGIS_EVT_RAID_FIGHTING) event_name = "RAID_FIGHTING";
            else if (evt->event_type == AEGIS_EVT_RAID_CLEANED) event_name = "RAID_CLEANED";
            else if (evt->event_type == AEGIS_EVT_RAID_ATTACK_ATTEMPT) event_name = "RAID_ATTACK_ATTEMPT";
            else if (evt->event_type == AEGIS_EVT_RAID_PENDING_OBSERVED) event_name = "RAID_PENDING_OBSERVED";
            else if (evt->event_type == AEGIS_EVT_RAID_SETUP_ENTERED) event_name = "RAID_SETUP_ENTERED";
            else if (evt->event_type == AEGIS_EVT_RAID_SETUP_RETURNED) event_name = "RAID_SETUP_RETURNED";
            else if (evt->event_type == AEGIS_EVT_RAID_OBSERVATION_LIMIT) event_name = "RAID_OBSERVATION_LIMIT";
            else if (evt->event_type == AEGIS_EVT_RAID_REQUEST_CLEANUP_OBSERVED) event_name = "RAID_REQUEST_CLEANUP_OBSERVED";
            else if (evt->event_type == AEGIS_EVT_RAID_PATHFIND_COMPLETE_OBSERVED) event_name = "RAID_PATHFIND_COMPLETE_OBSERVED";
            else if (evt->event_type == AEGIS_EVT_RAID_STARTPOINT_REGISTERED_OBSERVED) event_name = "RAID_STARTPOINT_REGISTERED_OBSERVED";
            else if (evt->event_type == AEGIS_EVT_RAID_STARTPOINT_REMOVED_OBSERVED) event_name = "RAID_STARTPOINT_REMOVED_OBSERVED";
            else if (evt->event_type == AEGIS_EVT_RAID_STARTPOINT_FILTER_SURVEY) event_name = "RAID_STARTPOINT_FILTER_SURVEY";
            else if (evt->event_type == AEGIS_EVT_RAID_PATH_REQUEST_SUBMITTED_OBSERVED) event_name = "RAID_PATH_REQUEST_SUBMITTED_OBSERVED";
            else if (evt->event_type == AEGIS_EVT_RAID_PATH_CALLBACK_OBSERVED) event_name = "RAID_PATH_CALLBACK_OBSERVED";
            else if (evt->event_type == AEGIS_EVT_RAID_TRACKING_RETIRED) event_name = "RAID_TRACKING_RETIRED";
            char raid_id[37];
            char base_guid[37];
            char details_esc[512];
            format_guid_bytes(evt->raid_id, raid_id);
            format_guid_bytes(evt->base_guid, base_guid);
            escape_json_string(evt->details, details_esc, sizeof(details_esc));
            snprintf(json_pkt, sizeof(json_pkt),
                "{\"event\":\"%s\",\"raid_id\":\"%s\",\"base_guid\":\"%s\",\"pawn_count\":%d,\"details\":\"%s\",\"ts\":%llu}",
                event_name, raid_id, base_guid, evt->pawn_count, details_esc,
                (unsigned long long)evt->ts);
            break;
        }
        default:
            return;
    }
    send_ipc_msg(fd, json_pkt);
}

/* Safe Intercepted ProcessEvent Handler - Telemetry & Zero-Syscall Fast-Path */
void ProcessEvent_Hook(void* Context, void* Function, void* Parms) {
    /* Relaxed atomic counter for telemetry (single ARM64 LDADD instruction) */
    __atomic_fetch_add(&g_pe_call_count, 1, __ATOMIC_RELAXED);

    if (Function != NULL && is_valid_ptr(Function)) {
        UE_UObject* uobj = (UE_UObject*)Function;
        uint32_t cid = uobj->NamePrivate.ComparisonIndex;

        /* ZERO-SYSCALL FAST-PATH: O(1) compiler jump-table filter (< 1ns overhead) */
        switch (cid) {
            case PAL_FN_DROP_CHAR_SERVER_INT_CID:
            case PAL_FN_DROP_CHAR_SAVE_PARAM_INT_CID:
            case PAL_FN_DROP_CHAR_PARAMS_CIRC_INT_CID:
            case PAL_FN_DROP_CHARS_CIRC_INT_CID:
            case PAL_FN_REQUEST_DROP_OTOMO_CID:
            case PAL_FN_REQUEST_DROP_TO_SERVER_CID:
            case PAL_FN_BROADCAST_CHAT_CID:
            case PAL_FN_SERVER_NOTICE_CID:
            case PAL_FN_ENTER_CHAT_CID:
            case PAL_FN_SEND_SYSTEM_CHAT_CID:
            case PAL_FN_SEND_SYSTEM_CHAT_LOC_CID:
            case PAL_FN_SEND_CHAT_CID:
            case PAL_FN_DISPLAY_SERVER_NOTICE_CID:
            case PAL_FN_ON_RECEIVED_SERVER_NOTICE_CID:
            case PAL_FN_BOOTH_CREATE_TRADE_CID:
            case PAL_FN_BOOTH_CREATE_TRADE_INT_CID:
            case PAL_FN_BOOTH_CHANGE_TRADE_CID:
            case PAL_FN_BOOTH_CHANGE_TRADE_INT_CID:
            case PAL_FN_DAMAGE_TO_NPC_CID:
            case PAL_FN_DAMAGE_TO_PLAYER_CID:
            case PAL_FN_ON_DAMAGE_INTERNAL_CID:
            case PAL_FN_BP_APPLY_DAMAGE_CID:
            case PAL_FN_DISMANTLE_OBJECT_CID:
            case PAL_FN_DAMAGE_FOLIAGE_CID:
            case PAL_FN_DAMAGE_MAPOBJECT_CID:
            case PAL_FN_BROADCAST_INVADER_START_CID:
            case PAL_FN_BROADCAST_INVADER_END_CID:
            case 0xc272:
            case 0xc201:
            case 0x6280cb:
            case 0x627f71:
            case 0x6280f9:
            case 0x627f9f:
            case 0x6280e0:
            case 0x627f86:
                break;
            default:
                if (cid != g_dyn_cid_booth_create_trade &&
                    cid != g_dyn_cid_booth_create_trade_int &&
                    cid != g_dyn_cid_booth_change_trade &&
                    cid != g_dyn_cid_booth_change_trade_int &&
                    cid != g_dyn_cid_send_chat &&
                    cid != g_dyn_cid_enter_chat &&
                    cid != g_dyn_cid_broadcast_chat &&
                    cid != g_dyn_cid_server_notice &&
                    cid != g_dyn_cid_damage_to_npc &&
                    cid != g_dyn_cid_damage_to_player &&
                    cid != g_dyn_cid_on_damage_internal &&
                    cid != g_dyn_cid_bp_apply_damage &&
                    cid != g_dyn_cid_dismantle_object &&
                    cid != g_dyn_cid_damage_foliage &&
                    cid != g_dyn_cid_damage_mapobject &&
                    cid != g_dyn_cid_broadcast_invader_start &&
                    cid != g_dyn_cid_broadcast_invader_end &&
                    cid != g_dyn_cid_on_character_spawned &&
                    cid != g_dyn_cid_on_all_character_spawned &&
                    cid != g_dyn_cid_on_invader_arrived &&
                    cid != g_dyn_cid_request_incident_invader_enemy_bp &&
                    cid != 0xc272 &&
                    cid != 0xc201) {
                    if (g_orig_process_event) {
                        g_orig_process_event(Context, Function, Parms);
                    }
                    return;
                }
                break;
        }

        /* Fast capture of UPalInvaderManager instance pointer */
        if (!g_pal_invader_mgr && Context && is_valid_ptr(Context) && is_readable_memory(Context, 8)) {
            if (*(uintptr_t*)Context == VTABLE_PAL_INVADER_MANAGER) {
                g_pal_invader_mgr = Context;
            }
        }

        /* 1. ANTI-PAL-DROP DEFENSE */
        if (g_block_pal_drop && (
            cid == PAL_FN_DROP_CHAR_SERVER_INT_CID ||
            cid == PAL_FN_DROP_CHAR_SAVE_PARAM_INT_CID ||
            cid == PAL_FN_DROP_CHAR_PARAMS_CIRC_INT_CID ||
            cid == PAL_FN_DROP_CHARS_CIRC_INT_CID ||
            cid == PAL_FN_REQUEST_DROP_OTOMO_CID ||
            cid == PAL_FN_REQUEST_DROP_TO_SERVER_CID)) {

            /* Pass through to native functions so that our native hook
             * and call-site redirection (OnSlotUpdated) handle the drop
             * authoritatively and resynchronize the slot to the client.
             */
            if (g_orig_process_event) {
                g_orig_process_event(Context, Function, Parms);
            }
            return;
        }

        /* 2. GAME ENGINE FAIR-PRICE BOOTH DEFENSE */
        if (g_booth_defense_active &&
            (cid == PAL_FN_BOOTH_CREATE_TRADE_CID ||
             cid == PAL_FN_BOOTH_CREATE_TRADE_INT_CID ||
             cid == PAL_FN_BOOTH_CHANGE_TRADE_CID ||
             cid == PAL_FN_BOOTH_CHANGE_TRADE_INT_CID ||
             cid == g_dyn_cid_booth_create_trade ||
             cid == g_dyn_cid_booth_create_trade_int ||
             cid == g_dyn_cid_booth_change_trade ||
             cid == g_dyn_cid_booth_change_trade_int)) {

            if (Parms && is_readable_memory(Parms, 0x70)) {
                /* Check Model Class via Context->ClassPrivate */
                uint32_t model_cid = 0;
                if (Context && is_valid_ptr(Context)) {
                    UE_UObject* ctx = (UE_UObject*)Context;
                    if (is_valid_ptr(ctx->ClassPrivate)) {
                        UE_UObject* cls = (UE_UObject*)ctx->ClassPrivate;
                        model_cid = cls->NamePrivate.ComparisonIndex;
                    }
                }

                int is_item_booth = (model_cid == PAL_CLASS_ITEM_BOOTH_MODEL_CID || model_cid == g_dyn_cid_item_booth_model);
                int is_pal_booth  = (model_cid == PAL_CLASS_PAL_BOOTH_MODEL_CID  || model_cid == g_dyn_cid_pal_booth_model);

                /* Layout fallback if class pointer wasn't resolved */
                if (!is_item_booth && !is_pal_booth) {
                    int32_t p_item = *(const int32_t*)((const uint8_t*)Parms + 0x64);
                    int32_t p_pal  = *(const int32_t*)((const uint8_t*)Parms + 0x68);
                    if (p_item > 0 && p_pal == 0) is_item_booth = 1;
                    else if (p_pal > 0 && p_item == 0) is_pal_booth = 1;
                }

                if (is_item_booth) {
                    int32_t item_num = *(const int32_t*)((const uint8_t*)Parms + 0x28);
                    uint32_t item_cid = *(const uint32_t*)((const uint8_t*)Parms + 0x2c);
                    int32_t price = *(const int32_t*)((const uint8_t*)Parms + 0x64);

                    if (item_num <= 0) item_num = 1;

                    char item_name[64] = "UnknownItem";
                    get_fname_ansi(item_cid, item_name, sizeof(item_name));

                    int32_t base_price = get_item_engine_base_price(item_name);
                    double calc_price = (double)base_price * (double)item_num * (double)g_item_min_price_rate;
                    if (calc_price > 2000000000.0) calc_price = 2000000000.0;
                    int32_t fair_min_price = (int32_t)calc_price;
                    if (fair_min_price <= 0) fair_min_price = 1;

                    if (price <= 0 || price < fair_min_price) {
                        __sync_fetch_and_add(&g_booth_drop_count, 1);
                        __sync_fetch_and_add(&g_rpc_drop_count, 1);

                        AegisRingEvent evt;
                        memset(&evt, 0, sizeof(evt));
                        evt.event_type = AEGIS_EVT_BOOTH_UNDERPRICE_BLOCKED;
                        evt.trade_price = price;
                        evt.fair_price = fair_min_price;
                        evt.ts = (uint64_t)time(NULL);
                        strncpy(evt.sender, "Player", sizeof(evt.sender) - 1);
                        snprintf(evt.details, sizeof(evt.details), "%s registered for %dG (minimum: %dG)", item_name, price, fair_min_price);
                        ring_enqueue(&evt);
                        return; /* EARLY RETURN: Item underpriced registration rejected! */
                    }
                } else if (is_pal_booth) {
                    int32_t price = *(const int32_t*)((const uint8_t*)Parms + 0x68);
                    int32_t fair_min_price = g_pal_absolute_min_price;
                    if (fair_min_price <= 0) fair_min_price = 1000;

                    if (price <= 0 || price < fair_min_price) {
                        __sync_fetch_and_add(&g_booth_drop_count, 1);
                        __sync_fetch_and_add(&g_rpc_drop_count, 1);

                        AegisRingEvent evt;
                        memset(&evt, 0, sizeof(evt));
                        evt.event_type = AEGIS_EVT_BOOTH_UNDERPRICE_BLOCKED;
                        evt.trade_price = price;
                        evt.fair_price = fair_min_price;
                        evt.ts = (uint64_t)time(NULL);
                        strncpy(evt.sender, "Player", sizeof(evt.sender) - 1);
                        snprintf(evt.details, sizeof(evt.details), "Pal registered for %dG (minimum: %dG)", price, fair_min_price);
                        ring_enqueue(&evt);
                        return; /* EARLY RETURN: Pal underpriced registration rejected! */
                    }
                }
            }
        }

        /* 3. IN-GAME CHAT & BROADCAST NOTICE TELEMETRY */
        int is_enter_chat = (cid == PAL_FN_ENTER_CHAT_CID || cid == PAL_FN_SEND_CHAT_CID ||
                             cid == g_dyn_cid_enter_chat || cid == g_dyn_cid_send_chat);
        int is_chat = (cid == PAL_FN_BROADCAST_CHAT_CID || cid == g_dyn_cid_broadcast_chat);
        int is_notice = (cid == PAL_FN_SERVER_NOTICE_CID || cid == g_dyn_cid_server_notice ||
                         cid == PAL_FN_DISPLAY_SERVER_NOTICE_CID || cid == PAL_FN_ON_RECEIVED_SERVER_NOTICE_CID);

        if (is_enter_chat && is_readable_memory(Parms, 0x18)) {
            /* APalPlayerController::EnterChat_Receive
             * Parms layout:
             * +0x00: FString Message (wchar_t* Data at +0x00, int32_t ArrayNum at +0x08)
             * +0x10: uint8_t Category (1=Global, 2=Guild, 3=Local)
             */
            const uint16_t* msg_ptr = *(const uint16_t**)Parms;
            int32_t msg_len = *(const int32_t*)((const uint8_t*)Parms + 0x08);
            uint8_t category = *(const uint8_t*)((const uint8_t*)Parms + 0x10);

            if (msg_len > 0 && msg_len < 1024 && is_readable_memory(msg_ptr, msg_len * 2)) {
                char msg_utf8[1024];
                utf16le_to_utf8(msg_ptr, msg_len, msg_utf8, sizeof(msg_utf8));

                char sender_name[128] = "Player";
                char uid_str[64] = "00000000000000000000000000000000";

                /* Context is APalPlayerController*. Read PlayerState at +0x298 */
                if (Context && is_readable_memory((const uint8_t*)Context + 0x298, sizeof(void*))) {
                    void* ps = *(void**)((const uint8_t*)Context + 0x298);
                    if (ps && is_readable_memory((const uint8_t*)ps + 0x590, 16)) {
                        /* PlayerUId FGuid at ps + 0x590 */
                        const uint32_t* uid_ptr = (const uint32_t*)((const uint8_t*)ps + 0x590);
                        snprintf(uid_str, sizeof(uid_str), "%08X%08X%08X%08X",
                            uid_ptr[0], uid_ptr[1], uid_ptr[2], uid_ptr[3]);
                    }
                    if (ps && is_readable_memory((const uint8_t*)ps + 0x380, 16)) {
                        /* Try reading PlayerNamePrivate at ps + 0x380 */
                        const uint16_t* name_ptr = *(const uint16_t**)((const uint8_t*)ps + 0x380);
                        int32_t name_len = *(const int32_t*)((const uint8_t*)ps + 0x388);
                        if (name_len > 0 && name_len < 64 && is_readable_memory(name_ptr, name_len * 2)) {
                            utf16le_to_utf8(name_ptr, name_len, sender_name, sizeof(sender_name));
                        }
                    }
                }

                /* Active Chat Filtering: Admin Password leak, Length, Impersonator names */
                int chat_blocked = 0;
                char block_reason[128] = "";

                if (g_admin_pw[0] != '\0' && strstr(msg_utf8, g_admin_pw) != NULL) {
                    chat_blocked = 1;
                    snprintf(block_reason, sizeof(block_reason), "관리자 암호 노출 차단");
                } else if ((uint32_t)strlen(msg_utf8) > g_chat_max_len) {
                    chat_blocked = 1;
                    snprintf(block_reason, sizeof(block_reason), "채팅 길이 초과 (%zu > %u)", strlen(msg_utf8), g_chat_max_len);
                } else if (strcasecmp(sender_name, "Admin") == 0 ||
                           strcasecmp(sender_name, "Administrator") == 0 ||
                           strcasecmp(sender_name, "Server") == 0 ||
                           strcasecmp(sender_name, "Pocketpair") == 0) {
                    chat_blocked = 1;
                    snprintf(block_reason, sizeof(block_reason), "관리자/운영자 사칭 닉네임 채팅 차단");
                }

                if (chat_blocked) {
                    __sync_fetch_and_add(&g_chat_drop_count, 1);
                    __sync_fetch_and_add(&g_rpc_drop_count, 1);

                    AegisRingEvent evt;
                    memset(&evt, 0, sizeof(evt));
                    evt.event_type = AEGIS_EVT_CHAT_BLOCKED;
                    evt.ts = (uint64_t)time(NULL);
                    snprintf(evt.sender, sizeof(evt.sender), "%s", sender_name);
                    snprintf(evt.player_uid, sizeof(evt.player_uid), "%s", uid_str);
                    snprintf(evt.details, sizeof(evt.details), "%s", block_reason);
                    ring_enqueue(&evt);
                    return; /* EARLY RETURN: Malicious / leaking chat suppressed! */
                }

                AegisRingEvent evt;
                memset(&evt, 0, sizeof(evt));
                evt.event_type = AEGIS_EVT_CHAT_MESSAGE;
                evt.category = category;
                evt.ts = (uint64_t)time(NULL);
                snprintf(evt.sender, sizeof(evt.sender), "%s", sender_name);
                snprintf(evt.player_uid, sizeof(evt.player_uid), "%s", uid_str);
                snprintf(evt.message, sizeof(evt.message), "%s", msg_utf8);
                ring_enqueue(&evt);
            }
        } else if (is_chat && is_readable_memory(Parms, 0x40)) {
            /* FPalChatMessage layout */
            uint8_t category = *(const uint8_t*)Parms;
            const uint16_t* sender_ptr = *(const uint16_t**)((const uint8_t*)Parms + 0x08);
            int32_t sender_len = *(const int32_t*)((const uint8_t*)Parms + 0x10);
            const uint32_t* uid_ptr = (const uint32_t*)((const uint8_t*)Parms + 0x18);
            const uint16_t* msg_ptr = *(const uint16_t**)((const uint8_t*)Parms + 0x28);
            int32_t msg_len = *(const int32_t*)((const uint8_t*)Parms + 0x30);

            if (sender_len > 0 && sender_len < 256 && is_readable_memory(sender_ptr, sender_len * 2) &&
                msg_len > 0 && msg_len < 1024 && is_readable_memory(msg_ptr, msg_len * 2)) {
                
                char sender_utf8[256];
                char msg_utf8[1024];
                utf16le_to_utf8(sender_ptr, sender_len, sender_utf8, sizeof(sender_utf8));
                utf16le_to_utf8(msg_ptr, msg_len, msg_utf8, sizeof(msg_utf8));

                AegisRingEvent evt;
                memset(&evt, 0, sizeof(evt));
                evt.event_type = AEGIS_EVT_CHAT_MESSAGE;
                evt.category = category;
                evt.ts = (uint64_t)time(NULL);
                snprintf(evt.sender, sizeof(evt.sender), "%s", sender_utf8);
                snprintf(evt.player_uid, sizeof(evt.player_uid), "%08X%08X%08X%08X",
                    uid_ptr[0], uid_ptr[1], uid_ptr[2], uid_ptr[3]);
                snprintf(evt.message, sizeof(evt.message), "%s", msg_utf8);
                ring_enqueue(&evt);
            }
        } else if (is_notice && is_readable_memory(Parms, 0x10)) {
            /* FString NoticeMessage at Parms + 0x00 */
            const uint16_t* notice_ptr = *(const uint16_t**)Parms;
            int32_t notice_len = *(const int32_t*)((const uint8_t*)Parms + 0x08);

            if (notice_len > 0 && notice_len < 1024 && is_readable_memory(notice_ptr, notice_len * 2)) {
                char notice_utf8[1024];
                utf16le_to_utf8(notice_ptr, notice_len, notice_utf8, sizeof(notice_utf8));

                AegisRingEvent evt;
                memset(&evt, 0, sizeof(evt));
                evt.event_type = AEGIS_EVT_CHAT_MESSAGE;
                evt.category = 0;
                evt.ts = (uint64_t)time(NULL);
                snprintf(evt.sender, sizeof(evt.sender), "%s", "[공지]");
                snprintf(evt.player_uid, sizeof(evt.player_uid), "%s", "00000000000000000000000000000000");
                snprintf(evt.message, sizeof(evt.message), "%s", notice_utf8);
                ring_enqueue(&evt);
            }
        }

        /* 4. COMBAT DEFENSE: DAMAGE HACK, KILL AURA, RAPID ATTACK */
        int is_damage_rpc = (cid == PAL_FN_DAMAGE_TO_NPC_CID || cid == PAL_FN_DAMAGE_TO_PLAYER_CID ||
                             cid == PAL_FN_ON_DAMAGE_INTERNAL_CID || cid == PAL_FN_BP_APPLY_DAMAGE_CID ||
                             cid == g_dyn_cid_damage_to_npc || cid == g_dyn_cid_damage_to_player ||
                             cid == g_dyn_cid_on_damage_internal || cid == g_dyn_cid_bp_apply_damage);
        if (is_damage_rpc) {
            AegisControllerDamage damage = {0};
            if (!decode_controller_damage(Context, Function, cid, Parms,
                                          &damage)) {
                raid_damage_observe_unscaled("actor", cid, Context, Parms,
                                             "defense_schema_unverified");
            } else {
            uint64_t now_ms = get_monotonic_time_ms();

            enum AegisIncidentMembership raid_membership =
                g_active_raid.active ? refresh_active_raid_incident()
                                   : AEGIS_INCIDENT_UNCERTAIN;

            void* attacker_ptr = damage.attacker;

            int attacker_is_registered_raid = raid_observation_ready() &&
                raid_membership == AEGIS_INCIDENT_PRESENT &&
                !g_raid_incident_generation_conflict &&
                g_active_raid.active && is_registered_raid_pawn(attacker_ptr);
            if (attacker_is_registered_raid) {
                g_active_raid.last_observed_ms = get_monotonic_time_ms();
                enqueue_raid_lifecycle(AEGIS_EVT_RAID_ATTACK_ATTEMPT, &g_active_raid, g_active_raid.invader_count);
            }

            /* Never collapse unknown attackers into the controller identity. */
            if (attacker_ptr && is_valid_ptr(attacker_ptr)) {
            AegisAttackerSlot* atk_slot = get_attacker_slot(attacker_ptr);

            /* Multi-pellet / Shotgun & Simultaneous AoE burst check:
             * In Unreal Engine, shotgun blasts fire multiple pellets simultaneously (within 0~5ms).
             * These must NEVER be dropped as rapid attacks!
             */
            uint64_t dt_ms = (atk_slot->last_hit_ms > 0 && now_ms >= atk_slot->last_hit_ms) ? (now_ms - atk_slot->last_hit_ms) : 9999;
            int is_shotgun_or_aoe_pellet = (dt_ms <= 5);

            /* Kill Aura Tracking (within 100ms window, tracked PER ATTACKER) */
            if (now_ms - atk_slot->window_start_ms > 100) {
                atk_slot->window_start_ms = now_ms;
                atk_slot->hits_in_window = 0;
            }
            atk_slot->hits_in_window++;

            if (!attacker_is_registered_raid &&
                atk_slot->hits_in_window > g_kill_aura_max_targets) {
                __sync_fetch_and_add(&g_killaura_drop_count, 1);
                __sync_fetch_and_add(&g_rpc_drop_count, 1);

                AegisRingEvent evt;
                memset(&evt, 0, sizeof(evt));
                evt.event_type = AEGIS_EVT_DAMAGE_HACK_BLOCKED;
                evt.damage = 0;
                evt.ts = (uint64_t)time(NULL);
                strncpy(evt.sender, "Player", sizeof(evt.sender) - 1);
                snprintf(evt.details, sizeof(evt.details), "킬 오라(Kill Aura) 타격 차단 (100ms 내 %u회 초과)", atk_slot->hits_in_window);
                ring_enqueue(&evt);
                return; /* EARLY RETURN: Kill aura attack dropped! */
            }

            /* Attack Cooldown Check (Rapid Attack): only for distinct shots (not shotgun pellets) */
            if (!attacker_is_registered_raid && !is_shotgun_or_aoe_pellet &&
                atk_slot->last_hit_ms > 0 &&
                (dt_ms < (uint64_t)g_min_attack_interval_ms)) {
                __sync_fetch_and_add(&g_rapid_drop_count, 1);
                __sync_fetch_and_add(&g_rpc_drop_count, 1);
                return; /* EARLY RETURN: Rapid attack dropped! */
            }
            atk_slot->last_hit_ms = now_ms;
            }

            /* Reflected FIntProperty Info.NativeDamageValue at Parms+0. */
            {
                int32_t native_dmg = damage.native_damage;
                if (damage.apply_native_damage &&
                    (native_dmg > g_max_damage_threshold ||
                     (native_dmg < 0 && native_dmg != -1))) {
                    __sync_fetch_and_add(&g_damage_drop_count, 1);
                    __sync_fetch_and_add(&g_rpc_drop_count, 1);

                    AegisRingEvent evt;
                    memset(&evt, 0, sizeof(evt));
                    evt.event_type = AEGIS_EVT_DAMAGE_HACK_BLOCKED;
                    evt.damage = (int64_t)native_dmg;
                    evt.ts = (uint64_t)time(NULL);
                    strncpy(evt.sender, "Player", sizeof(evt.sender) - 1);
                    snprintf(evt.details, sizeof(evt.details), "비인가 과도 데미지/음수핵 차단: %d (상한: %d)", native_dmg, g_max_damage_threshold);
                    ring_enqueue(&evt);
                    return; /* EARLY RETURN: Damage packet dropped! */
                }

                /* Legacy movement and proximity-based mutation is intentionally
                 * not compiled. Enhancement is bound only to actors registered
                 * by the exact incident callback below. */
#if 0
                /* 4.0 HARDCORE RAID: GAME-THREAD AIRBORNE BREACH EXECUTION */
                if (g_raid_enhancement_verified && g_raid_snapshot_expires_unix > (uint64_t)time(NULL) &&
                    g_active_raid.active && g_active_raid.tier >= 2 && g_active_raid.force_breach_requested) {
                    g_active_raid.force_breach_requested = 0;
                    int breached = 0;
                    for (int i = 0; i < g_active_raid.invader_count && i < MAX_RAID_INVADERS; i++) {
                        void* p_pawn = g_active_raid.invader_pawns[i];
                        if (p_pawn && is_valid_ptr(p_pawn) && is_readable_memory(p_pawn, 0x1a8)) {
                            void* r_comp = *(void**)((const uint8_t*)p_pawn + 0x198);
                            if (r_comp && is_valid_ptr(r_comp) && is_readable_memory(r_comp, 0x140)) {
                                double px = *(const double*)((const uint8_t*)r_comp + 0x128);
                                double py = *(const double*)((const uint8_t*)r_comp + 0x130);
                                double pz = *(const double*)((const uint8_t*)r_comp + 0x138);
                                double dz = fabs(pz - g_active_raid.base_z);
                                double dxy = hypot(px - g_active_raid.base_x, py - g_active_raid.base_y);
                                if (dz > 1500.0 || dxy > (double)g_active_raid.base_radius) {
                                    apply_airborne_breach(p_pawn, i);
                                    breached++;
                                }
                            }
                        }
                    }
                    if (breached > 0) {
                        uint64_t now_ms = get_monotonic_time_ms();
                        if (now_ms - g_active_raid.last_airborne_announcement_ms > 60000) {
                            g_active_raid.last_airborne_announcement_ms = now_ms;
                            AegisRingEvent ab_evt;
                            memset(&ab_evt, 0, sizeof(ab_evt));
                            ab_evt.event_type = AEGIS_EVT_RAID_AIRBORNE;
                            ab_evt.ts = (uint64_t)time(NULL);
                            snprintf(ab_evt.details, sizeof(ab_evt.details), "지형 고립 분대(%d마리) 거점 상공 침투 강습 발동", breached);
                            ring_enqueue(&ab_evt);
                            aegis_log("INFO", "⚡ [Airborne Breach] Squad airborne assault executed on Game Thread!");
                        }
                    }
                }

                /* 4.1 HARDCORE RAID: NAMED ALPHA COMMANDER & ELITE INVADER SCALING + CLIFF DEFENSE */
                if (g_raid_enhancement_verified && g_raid_snapshot_expires_unix > (uint64_t)time(NULL) &&
                    g_active_raid.active && g_active_raid.tier >= 2 &&
                    (cid == PAL_FN_DAMAGE_TO_NPC_CID || cid == g_dyn_cid_damage_to_npc) && is_readable_memory(Parms, 0x78)) {
                    double hit_x = *(const double*)((const uint8_t*)Parms + 0x60);
                    double hit_y = *(const double*)((const uint8_t*)Parms + 0x68);
                    double hit_z = *(const double*)((const uint8_t*)Parms + 0x70);

                    double dx = hit_x - g_active_raid.base_x;
                    double dy = hit_y - g_active_raid.base_y;
                    double dist_sq = dx * dx + dy * dy;

                    /* Check within 350m of base camp */
                    if (dist_sq < (35000.0 * 35000.0)) {
                        UE_UObject* comp_obj = (UE_UObject*)Context;
                        void* victim_pawn = (comp_obj && is_valid_ptr(comp_obj->OuterPrivate)) ? comp_obj->OuterPrivate : NULL;

                        /* MUST be a verified raid invader pawn (eliminates wild/base pals) */
                        if (victim_pawn && is_raid_invader_pawn(victim_pawn)) {
                            /* Track into squad pawn list if not yet registered */
                            int pawn_idx = -1;
                            for (int i = 0; i < g_active_raid.invader_count; i++) {
                                if (g_active_raid.invader_pawns[i] == victim_pawn) {
                                    pawn_idx = i;
                                    break;
                                }
                            }
                            if (pawn_idx == -1 && g_active_raid.invader_count < MAX_RAID_INVADERS) {
                                pawn_idx = g_active_raid.invader_count;
                                g_active_raid.invader_pawns[pawn_idx] = victim_pawn;
                                g_active_raid.invader_spawn_x[pawn_idx] = hit_x;
                                g_active_raid.invader_spawn_y[pawn_idx] = hit_y;
                                g_active_raid.invader_spawn_ms[pawn_idx] = get_monotonic_time_ms();
                                g_active_raid.invader_airborne_triggered[pawn_idx] = 0;
                                g_active_raid.invader_count++;
                            }

                            /* Designate Alpha Commander */
                            if (!g_active_raid.commander_pawn) {
                                g_active_raid.commander_pawn = victim_pawn;
                                char cmd_log[128];
                                snprintf(cmd_log, sizeof(cmd_log), "⚔️ [Hardcore Raid] Alpha Commander designated: %s", g_active_raid.leader_pal[0] ? g_active_raid.leader_pal : "Enemy Leader");
                                aegis_log("INFO", cmd_log);
                            }

                            /* Watchdog: Cliff Sniping & Terrain Stuck -> Airborne Paratrooper Drop */
                            uint64_t now_ms = get_monotonic_time_ms();
                            int should_airborne = 0;
                            char ab_reason[128] = "";

                            /* 1. Cliff Exploit Sniping Countermeasure: height diff > 15m */
                            double dz = fabs(hit_z - g_active_raid.base_z);
                            if (dz > 1500.0) {
                                should_airborne = 1;
                                snprintf(ab_reason, sizeof(ab_reason), "절벽 고도차 저격 감지(고도차: %.0fm) -> 공중 강습 발동", dz / 100.0);
                            }

                            /* 2. Terrain Stuck Watchdog: 20s elapsed, outside base (dist > 35m) and moved < 5m */
                            if (!should_airborne && pawn_idx >= 0 && !g_active_raid.invader_airborne_triggered[pawn_idx]) {
                                if (now_ms - g_active_raid.invader_spawn_ms[pawn_idx] >= 20000) {
                                    double dx_spawn = hit_x - g_active_raid.invader_spawn_x[pawn_idx];
                                    double dy_spawn = hit_y - g_active_raid.invader_spawn_y[pawn_idx];
                                    double dist_from_spawn_sq = dx_spawn * dx_spawn + dy_spawn * dy_spawn;
                                    if (dist_sq > (3500.0 * 3500.0) && dist_from_spawn_sq < (500.0 * 500.0)) {
                                        should_airborne = 1;
                                        g_active_raid.invader_airborne_triggered[pawn_idx] = 1;
                                        snprintf(ab_reason, sizeof(ab_reason), "외곽 지형/절벽 스턱 감지 -> 거점 상공 25m 공중 강습 투하 발동");
                                    }
                                }
                            }

                            if (should_airborne) {
                                apply_airborne_breach(victim_pawn, (pawn_idx >= 0) ? pawn_idx : 0);
                                if (now_ms - g_active_raid.last_airborne_announcement_ms > 45000) {
                                    g_active_raid.last_airborne_announcement_ms = now_ms;
                                    AegisRingEvent ab_evt;
                                    memset(&ab_evt, 0, sizeof(ab_evt));
                                    ab_evt.event_type = AEGIS_EVT_RAID_AIRBORNE;
                                    ab_evt.ts = (uint64_t)time(NULL);
                                    strncpy(ab_evt.details, ab_reason, sizeof(ab_evt.details) - 1);
                                    ring_enqueue(&ab_evt);
                                    aegis_log("INFO", "⚡ [Airborne Breach] Invader airborne assault drop executed on Game Thread!");
                                }
                            }

                            /* Named Commander & Elite Scaling with Hardcore Damage Caps */
                            if (native_dmg > 0) {
                                if (victim_pawn == g_active_raid.commander_pawn || g_active_raid.wave2_spawned) {
                                    /* Alpha Commander / Twin Boss: 8% Max Damage Cap + 75% Damage Mitigation */
                                    int32_t scaled_dmg = (int32_t)((float)native_dmg * 0.25f);
                                    if (scaled_dmg > 12000) scaled_dmg = 12000; /* Boss 8% Cap */
                                    if (scaled_dmg < 1) scaled_dmg = 1;
                                    *(int32_t*)Parms = scaled_dmg;
                                } else {
                                    /* Elite Invader Minion (Police / Hunter): 15% Max Damage Cap + 50% Damage Mitigation */
                                    int32_t scaled_dmg = (int32_t)((float)native_dmg * 0.50f);
                                    if (scaled_dmg > 2500) scaled_dmg = 2500; /* Minion 15% Cap */
                                    if (scaled_dmg < 1) scaled_dmg = 1;
                                    *(int32_t*)Parms = scaled_dmg;
                                }
                            }
                        }
                    }
                }
#endif

            }
            }
        }

        /* 5. BASE DEFENSE: DISMANTLE OBJECT RATE LIMIT (PER-CONTROLLER) */
        int is_dismantle_rpc = (cid == PAL_FN_DISMANTLE_OBJECT_CID || cid == g_dyn_cid_dismantle_object);
        if (is_dismantle_rpc) {
            uint64_t now_ms = get_monotonic_time_ms();
            uint64_t cur_sec = now_ms / 1000;
            AegisDismantleSlot* d_slot = get_dismantle_slot(Context);
            if (d_slot->sec != cur_sec) {
                d_slot->sec = cur_sec;
                d_slot->count = 0;
            }
            d_slot->count++;
            if (d_slot->count > g_max_dismantle_per_sec) {
                __sync_fetch_and_add(&g_dismantle_drop_count, 1);
                __sync_fetch_and_add(&g_rpc_drop_count, 1);

                AegisRingEvent evt;
                memset(&evt, 0, sizeof(evt));
                evt.event_type = AEGIS_EVT_DISMANTLE_FLOOD_BLOCKED;
                evt.ts = (uint64_t)time(NULL);
                strncpy(evt.sender, "Player", sizeof(evt.sender) - 1);
                snprintf(evt.details, sizeof(evt.details), "건축물 연속 해체 테러(Dismantle Bomb) 차단 (초당 %u회 초과)", d_slot->count);
                ring_enqueue(&evt);
                return; /* EARLY RETURN: Dismantle rejected! */
            }
        }

        /* 6. WORLD DEFENSE: FOLIAGE & MAP OBJECT DESTRUCTION LIMIT */
        int is_foliage_rpc = (cid == PAL_FN_DAMAGE_FOLIAGE_CID || cid == g_dyn_cid_damage_foliage ||
                              cid == PAL_FN_DAMAGE_MAPOBJECT_CID || cid == g_dyn_cid_damage_mapobject);
        if (is_foliage_rpc) {
            uint64_t now_ms = get_monotonic_time_ms();
            static volatile uint64_t s_last_foliage_ms = 0;
            static volatile uint32_t s_foliage_sec_count = 0;
            static volatile uint64_t s_foliage_sec = 0;

            uint64_t cur_sec = now_ms / 1000;
            if (s_foliage_sec != cur_sec) {
                s_foliage_sec = cur_sec;
                s_foliage_sec_count = 0;
            }
            uint32_t f_count = __sync_add_and_fetch(&s_foliage_sec_count, 1);

            /* Simultaneous mount AoE / multi-target swing allowance (within 5ms) */
            uint64_t last = s_last_foliage_ms;
            int is_simultaneous_swing = (last > 0 && (now_ms >= last) && (now_ms - last <= 5));

            /* Cheats flood hundreds of foliage hits per second */
            if (f_count > 40 || (!is_simultaneous_swing && last > 0 && (now_ms - last < (uint64_t)g_foliage_cooldown_ms))) {
                __sync_fetch_and_add(&g_rpc_drop_count, 1);
                return; /* EARLY RETURN: Foliage spam dropped! */
            }
            s_last_foliage_ms = now_ms;
        }

        /* 6.8 HARDCORE RAID: INTERCEPT REQUESTINCIDENTINVADERENEMY_BP TO INJECT CUSTOM SQUAD & LEVEL */
        if (raid_observation_ready() &&
            (cid == 0xc272 || cid == g_dyn_cid_request_incident_invader_enemy_bp) && Parms && is_readable_memory(Parms, 24)) {
            AegisRaidState pending;
            int exact_target = stage_raid_request(Parms, &pending);
            if (g_orig_process_event) g_orig_process_event(Context, Function, Parms);
            if (exact_target && !publish_registered_raid(Parms, &pending)) {
                aegis_log("WARN", "[PalAegis] Natural raid request returned without exact incident/BaseGUID registration evidence.");
            }
            return;
        }
#if 0 /* Retained only as reverse-engineering notes; coordinate matching is forbidden. */
        if (g_raid_enhancement_verified && g_raid_snapshot_expires_unix > (uint64_t)time(NULL) &&
            (cid == 0xc272 || cid == g_dyn_cid_request_incident_invader_enemy_bp) && Parms && is_readable_memory(Parms, 24)) {
            aegis_log("INFO", "⚡ [PalAegis] ProcessEvent_Hook: RequestIncidentInvaderEnemy_BP intercepted!");
            void* obs = *(void**)Parms;

            double bx = 0.0, by = 0.0, bz = 0.0;
            char base_name_buf[64] = "거점";
            if (obs && is_valid_ptr(obs) && is_readable_memory(obs, 0x40)) {
                void* bc_ptr = *(void**)((uint8_t*)obs + 0x28);
                if (bc_ptr && is_valid_ptr(bc_ptr) && is_readable_memory(bc_ptr, 0x100)) {
                    bx = *(const double*)((uint8_t*)bc_ptr + 0xa0);
                    by = *(const double*)((uint8_t*)bc_ptr + 0xa8);
                    bz = *(const double*)((uint8_t*)bc_ptr + 0xb0);

                    const uint16_t* wstr = *(const uint16_t* const*)((const uint8_t*)bc_ptr + 0x68);
                    int32_t wcount = *(const int32_t*)((const uint8_t*)bc_ptr + 0x70);
                    if (wstr && is_valid_ptr(wstr) && wcount > 1 && wcount < 64 && is_readable_memory(wstr, wcount * 2)) {
                        utf16le_to_utf8(wstr, wcount - 1, base_name_buf, sizeof(base_name_buf));
                    }
                }
            }
            if (base_name_buf[0] == '\0' || strcmp(base_name_buf, "거점") == 0) {
                snprintf(base_name_buf, sizeof(base_name_buf), "거점(%.0f, %.0f)", bx / 100.0, by / 100.0);
            }

            int tier = 1;
            if (g_pending_raid_tier > 0) {
                tier = g_pending_raid_tier;
                g_pending_raid_tier = 0;
            } else {
                int is_override = check_and_consume_raid_override(&tier);
                if (!is_override) {
                    for (int i = 0; i < g_nightmare_base_count; i++) {
                        AegisNightmareBase* nb = &g_nightmare_bases[i];
                        double dx = bx - nb->x;
                        double dy = by - nb->y;
                        if ((dx * dx + dy * dy) < (5000.0 * 5000.0)) {
                            tier = nb->tier;
                            break;
                        }
                    }
                }
            }

            const char* target_squad = (tier >= 3) ? "Invader_Group_NPC_Police" : "Invader_Group_NPC_Grade5_Hunter";
            int32_t target_level = (tier >= 3) ? 80 : 60;
            int32_t squad_count = (tier >= 3) ? 24 : 16;
            /* Shared DataTable rows are immutable. Per-incident parameters must
             * be supplied by a verified native adapter instead. */

            /* Invoke original ProcessEvent with intact observer */
            if (g_orig_process_event) {
                g_orig_process_event(Context, Function, Parms);
            }

            void* new_inc = *(void**)((uint8_t*)Parms + 0x10);
            if (new_inc && is_valid_ptr(new_inc)) {
                g_active_raid.active = 1;
                g_active_raid.tier = tier;
                g_active_raid.start_ms = get_monotonic_time_ms();
                g_active_raid.incident_ptr = new_inc;
                g_active_raid.enemy_level = (tier >= 2) ? target_level : 40;
                g_active_raid.invader_count = 0;
                g_active_raid.base_x = bx;
                g_active_raid.base_y = by;
                g_active_raid.base_z = bz;
                strncpy(g_active_raid.base_name, base_name_buf, sizeof(g_active_raid.base_name) - 1);
                strncpy(g_active_raid.squad_name, (tier >= 2) ? target_squad : "Vanilla_Raid", sizeof(g_active_raid.squad_name) - 1);

                char log_buf[256];
                snprintf(log_buf, sizeof(log_buf),
                         "⚡ [PalAegis] Custom Raid Native Incident Created! Tier=%d Squad=%s Lv.%d Members=%d Inc=%p Base=[%s]",
                         tier, g_active_raid.squad_name, g_active_raid.enemy_level, squad_count, new_inc, base_name_buf);
                aegis_log("INFO", log_buf);
            }
            return;
        }
#endif

        /* 6.9 HARDCORE RAID: INSTANT COMBAT & AIRBORNE DEPLOYMENT ON SPAWN */
        if ((cid == g_dyn_cid_on_character_spawned || cid == 0x6280cb || cid == 0x6280f9) && Parms && is_readable_memory(Parms, sizeof(void*))) {
            void* p_pawn = *(void**)Parms;
            register_raid_pawn(Context, p_pawn);
        } else if (raid_observation_ready() && g_active_raid.active && Context == g_active_raid.incident_ptr &&
                   (cid == g_dyn_cid_on_all_character_spawned || cid == 0x627f71 || cid == 0x627f9f) && Context && is_valid_ptr(Context)) {
            /* Observation only: the original callback below advances vanilla. */
        }

        /* 7. HARDCORE RAID DEFENSE: BROADCAST INVADER START / END */
        int is_invader_start = (cid == PAL_FN_BROADCAST_INVADER_START_CID || cid == g_dyn_cid_broadcast_invader_start);
        int is_invader_end   = (cid == PAL_FN_BROADCAST_INVADER_END_CID   || cid == g_dyn_cid_broadcast_invader_end);

        if (is_invader_start && Parms && is_readable_memory(Parms, 0x60)) {
            uint8_t invader_type = *(const uint8_t*)Parms;
            /* EPalInvaderType::InvaderEnemy == 1 */
            if (invader_type == 1) {
                void* base_camp = *(void**)((const uint8_t*)Parms + 0x08);
                double bx = 0.0, by = 0.0, bz = 0.0;
                float base_radius = 3500.0f;
                char base_name_buf[64] = "거점";

                /* Extract location from PalBaseCampModel (+0x080 Transform: Translation at +0x0a0) */
                if (base_camp && is_valid_ptr(base_camp) && is_readable_memory(base_camp, 0x100)) {
                    bx = *(const double*)((const uint8_t*)base_camp + 0xa0);
                    by = *(const double*)((const uint8_t*)base_camp + 0xa8);
                    bz = *(const double*)((const uint8_t*)base_camp + 0xb0);

                    float r = *(const float*)((const uint8_t*)base_camp + 0xe0);
                    if (r > 1000.0f && r < 50000.0f) base_radius = r;

                    /* BaseCampName at +0x068 (FString: wchar_t* Data, int32 Count) */
                    const uint16_t* wstr = *(const uint16_t* const*)((const uint8_t*)base_camp + 0x68);
                    int32_t wcount = *(const int32_t*)((const uint8_t*)base_camp + 0x70);
                    if (wstr && is_valid_ptr(wstr) && wcount > 1 && wcount < 64 && is_readable_memory(wstr, wcount * 2)) {
                        utf16le_to_utf8(wstr, wcount - 1, base_name_buf, sizeof(base_name_buf));
                    } else {
                        snprintf(base_name_buf, sizeof(base_name_buf), "거점(%.0f, %.0f)", bx / 100.0, by / 100.0);
                    }
                }

                /* Extract metadata from PalInvaderDatabaseRow at Parms + 0x10 */
                char squad_buf[64] = "InvaderSquad";
                char leader_buf[64] = "적대 지휘관";
                int enemy_level = 50;

                uint32_t squad_cid = *(const uint32_t*)((const uint8_t*)Parms + 0x18); /* GroupName */
                if (squad_cid != 0) {
                    get_fname_ansi(squad_cid, squad_buf, sizeof(squad_buf));
                }

                uint32_t char_a_cid = *(const uint32_t*)((const uint8_t*)Parms + 0x30); /* CharactorID_A */
                if (char_a_cid != 0) {
                    get_fname_ansi(char_a_cid, leader_buf, sizeof(leader_buf));
                }

                int32_t lvl_min = *(const int32_t*)((const uint8_t*)Parms + 0x40); /* LevelMin_A */
                if (lvl_min > 0 && lvl_min <= 100) enemy_level = lvl_min;

                uint32_t char_b_cid = *(const uint32_t*)((const uint8_t*)Parms + 0x4c);
                uint32_t char_c_cid = *(const uint32_t*)((const uint8_t*)Parms + 0x68);

                /* Identity-less BroadcastInvaderStart is telemetry only. It
                 * must never publish the exact-raid state machine. */
#if 0
                uint64_t now_ms = get_monotonic_time_ms();
                g_active_raid.active = 1;
                g_active_raid.tier = 1;
                g_active_raid.is_nightmare = 0;
                g_active_raid.wave2_spawned = 1;
                g_active_raid.start_ms = now_ms;
                g_active_raid.base_x = bx;
                g_active_raid.base_y = by;
                g_active_raid.base_z = bz;
                g_active_raid.base_radius = base_radius;
                strncpy(g_active_raid.base_name, base_name_buf, sizeof(g_active_raid.base_name) - 1);
                g_active_raid.base_name[sizeof(g_active_raid.base_name) - 1] = '\0';
                strncpy(g_active_raid.squad_name, squad_buf, sizeof(g_active_raid.squad_name) - 1);
                g_active_raid.squad_name[sizeof(g_active_raid.squad_name) - 1] = '\0';
                strncpy(g_active_raid.leader_pal, leader_buf, sizeof(g_active_raid.leader_pal) - 1);
                g_active_raid.leader_pal[sizeof(g_active_raid.leader_pal) - 1] = '\0';
                g_active_raid.enemy_level = enemy_level;

                g_active_raid.invader_cids[0] = squad_cid;
                g_active_raid.invader_cids[1] = char_a_cid;
                g_active_raid.invader_cids[2] = char_b_cid;
                g_active_raid.invader_cids[3] = char_c_cid;

                g_active_raid.commander_pawn = NULL;
                g_active_raid.invader_count = 0;
                memset(g_active_raid.invader_pawns, 0, sizeof(g_active_raid.invader_pawns));
                g_active_raid.force_breach_requested = 0;
                g_active_raid.last_airborne_announcement_ms = 0;
                g_active_raid.airborne_count = 0;
#endif

                AegisRingEvent evt;
                memset(&evt, 0, sizeof(evt));
                evt.event_type = AEGIS_EVT_RAID_START;
                evt.ts = (uint64_t)time(NULL);
                evt.coord_x = (float)bx;
                evt.coord_y = (float)by;
                evt.coord_z = (float)bz;
                evt.slot = enemy_level;
                snprintf(evt.sender, sizeof(evt.sender), "%s", squad_buf);
                snprintf(evt.details, sizeof(evt.details), "%s", base_name_buf);
                snprintf(evt.message, sizeof(evt.message), "%s", leader_buf);
                ring_enqueue(&evt);

                char log_buf[256];
                snprintf(log_buf, sizeof(log_buf), "⚔️ [Raid Started] Base=[%s] Squad=%s Leader=%s Lv.%d at (%.0f, %.0f, %.0f)",
                         base_name_buf, squad_buf, leader_buf, enemy_level, bx, by, bz);
                aegis_log("INFO", log_buf);
            }
        } else if (is_invader_end) {
            /* Identity-less end is telemetry only. It cannot clear an exact
             * active raid because it carries neither RaidID nor BaseGUID. */
            AegisRingEvent evt;
            memset(&evt, 0, sizeof(evt));
            evt.event_type = AEGIS_EVT_RAID_END;
            evt.ts = (uint64_t)time(NULL);
            snprintf(evt.sender, sizeof(evt.sender), "%s", "InvaderSquad");
            ring_enqueue(&evt);
        }
        if (raid_damage_cid_observed(cid)) {
            dispatch_raid_damage_once("actor", Context, Function, cid, Parms,
                                      g_orig_process_event);
            return;
        }
    }

    /* Safely invoke original ProcessEvent without blind memory mutation */
    if (g_orig_process_event) {
        g_orig_process_event(Context, Function, Parms);
    }
}

/* --- Native Pal Drop Interception Hooks & Detour Engine --- */
static void on_pal_drop_attempt(const char* func_name) {
    __sync_fetch_and_add(&g_pal_drop_count, 1);
    __sync_fetch_and_add(&g_rpc_drop_count, 1);

    char drop_log[128];
    snprintf(drop_log, sizeof(drop_log), "🚫 [PalAegis] Native Pal drop intercepted & BLOCKED! (%s)", func_name);
    aegis_log("WARN", drop_log);

    AegisRingEvent evt;
    memset(&evt, 0, sizeof(evt));
    evt.event_type = AEGIS_EVT_PAL_DROP_BLOCKED;
    evt.slot = 0;
    evt.ts = (uint64_t)time(NULL);
    snprintf(evt.sender, sizeof(evt.sender), "%s", "Player");
    ring_enqueue(&evt);
}

/* Helper to safely patch 5-byte instruction in memory with sanity check and cache flush */
static int patch_5bytes(void* addr, const uint8_t* new_bytes, const uint8_t* expected_old_bytes) {
    if (!addr || !new_bytes) return -1;
    uintptr_t page_size = getpagesize();
    uintptr_t target_page = ((uintptr_t)addr) & ~(page_size - 1);

    if (expected_old_bytes) {
        if (memcmp(addr, expected_old_bytes, 5) != 0) {
            char log_buf[128];
            snprintf(log_buf, sizeof(log_buf), "❌ patch_5bytes mismatch at %p!", addr);
            aegis_log("ERROR", log_buf);
            return -1;
        }
    }

    if (mprotect((void*)target_page, page_size * 2, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        aegis_log("ERROR", "mprotect failed in patch_5bytes");
        return -1;
    }

    memcpy(addr, new_bytes, 5);

    mprotect((void*)target_page, page_size * 2, PROT_READ | PROT_EXEC);
    __builtin___clear_cache((char*)addr, (char*)addr + 5);
    return 0;
}

/* Site restore: If previous patch sites were modified, restore to stock game code */
static void restore_pal_drop_call_sites(void) {
    const uint8_t ORIG_DROP_SPAWN_1[5] = { 0xe8, 0xa4, 0xe6, 0xcd, 0xff };
    const uint8_t ORIG_DROP_EMPTY_1[5] = { 0xe8, 0xa0, 0x92, 0xa4, 0xff };
    const uint8_t ORIG_DROP_EMPTY_CIRC[5] = { 0xe8, 0x75, 0x7e, 0xa4, 0xff };
    const uint8_t ORIG_DROP_SPAWN_SAVE_PARAM[5] = { 0xe8, 0x8f, 0xcc, 0xcd, 0xff };

    const uint8_t ORIG_REQUEST_DROP_OTOMO_ENTRY[17] = {
        0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x53, 0x48, 0x81, 0xec, 0xf8, 0x00, 0x00, 0x00
    };

    patch_5bytes((void*)0x076c4837ULL, ORIG_DROP_SPAWN_1, NULL);
    patch_5bytes((void*)0x076c48fbULL, ORIG_DROP_EMPTY_1, NULL);
    patch_5bytes((void*)0x076c5d26ULL, ORIG_DROP_EMPTY_CIRC, NULL);
    patch_5bytes((void*)0x076c624cULL, ORIG_DROP_SPAWN_SAVE_PARAM, NULL);

    /* Restore entry of RequestDropOtomoPal_ToServer if previously hooked */
    uintptr_t page_size = getpagesize();
    uintptr_t target_page = ((uintptr_t)ADDR_REQUEST_DROP_OTOMO_PAL_TO_SERVER) & ~(page_size - 1);
    if (mprotect((void*)target_page, page_size * 2, PROT_READ | PROT_WRITE | PROT_EXEC) == 0) {
        memcpy((void*)ADDR_REQUEST_DROP_OTOMO_PAL_TO_SERVER, ORIG_REQUEST_DROP_OTOMO_ENTRY, 17);
        mprotect((void*)target_page, page_size * 2, PROT_READ | PROT_EXEC);
        __builtin___clear_cache((char*)ADDR_REQUEST_DROP_OTOMO_PAL_TO_SERVER, (char*)ADDR_REQUEST_DROP_OTOMO_PAL_TO_SERVER + 17);
    }
}

void aegis_on_blocked_drop_sync(void* char_mgr, void* slot_id) {
    (void)char_mgr; (void)slot_id;
    on_pal_drop_attempt("DropCharacter_ServerInternal");
}

void aegis_on_blocked_otomo_drop(void* container, void* slot_id) {
    on_pal_drop_attempt("RequestDropOtomoPal_ToServer");

    int32_t slot_idx = -1;
    if (slot_id && is_readable_memory(slot_id, 32)) {
        slot_idx = *(int32_t*)((char*)slot_id + 0x10);
    }

    char log_buf[160];
    snprintf(log_buf, sizeof(log_buf),
             "🛡️ [PalAegis] Otomo Pal drop safely blocked & slot retained! Slot: %d, Container: %p",
             slot_idx, container);
    aegis_log("INFO", log_buf);
}

#if defined(__x86_64__)
__attribute__((naked)) void OtomoDrop_Intercept_Stub(void) {
    __asm__ __volatile__ (
        "cmpl $0, g_block_pal_drop(%rip)\n\t"
        "je .Lotomo_not_blocked\n\t"

        /* --- g_block_pal_drop == 1: Block drop & re-sync --- */
        /* Preserve registers and align stack to 16 bytes:
         * In RequestDropOtomoPal_ToServer, at 0x06eeceb9, rsp is 16-byte aligned.
         * Pushing 5 x 8-byte registers (40 bytes) + sub $8, %rsp = 48 bytes (divisible by 16).
         */
        "pushq %r14\n\t"
        "pushq %r15\n\t"
        "pushq %r12\n\t"
        "pushq %rbx\n\t"
        "pushq %rbp\n\t"
        "subq $8, %rsp\n\t"

        /* %r14 is Container, %r15 is SlotId */
        "movq %r14, %rdi\n\t"
        "movq %r15, %rsi\n\t"
        "call aegis_on_blocked_otomo_drop\n\t"

        "addq $8, %rsp\n\t"
        "popq %rbp\n\t"
        "popq %rbx\n\t"
        "popq %r12\n\t"
        "popq %r15\n\t"
        "popq %r14\n\t"

        /* Jump directly to clean epilogue at 0x06eecb5c */
        "movabsq $0x06eecb5c, %rax\n\t"
        "jmp *%rax\n\t"

    ".Lotomo_not_blocked:\n\t"
        /* Execute original call 0x071030c0 (RemovePalFromSlot) */
        "movabsq $0x071030c0, %rax\n\t"
        "call *%rax\n\t"

        /* Execute original overwritten instructions from 0x06eecebe to 0x06eececb:
         * 6eecebe: movaps 0x20(%rsp), %xmm0
         * 6eecec3: movaps %xmm0, 0x90(%rsp)
         */
        "movaps 0x20(%rsp), %xmm0\n\t"
        "movaps %xmm0, 0x90(%rsp)\n\t"

        /* Jump back to next instruction at 0x06eececb */
        "movabsq $0x06eececb, %rax\n\t"
        "jmp *%rax\n\t"
    );
}

__attribute__((naked)) void DropCharacter_Intercept_Stub(void) {
    __asm__ __volatile__ (
        "cmpl $0, g_block_pal_drop(%rip)\n\t"
        "je .Ldrop_not_blocked\n\t"
        "pushq %rbp\n\t"
        "pushq %rbx\n\t"
        "pushq %r13\n\t"
        "subq $8, %rsp\n\t"
        "movq %rbp, %rdi\n\t"
        "movq %rbx, %rsi\n\t"
        "call aegis_on_blocked_drop_sync\n\t"
        "addq $8, %rsp\n\t"
        "popq %r13\n\t"
        "popq %rbx\n\t"
        "popq %rbp\n\t"
        "movabsq $0x076c41af, %rax\n\t"
        "jmp *%rax\n\t"
        ".Ldrop_not_blocked:\n\t"
        "movq 0x0(%r13), %rax\n\t"
        "movq %r13, %rdi\n\t"
        "call *0x190(%rax)\n\t"
        "movq %rax, %r14\n\t"
        "movabsq $0x076c42e7, %rax\n\t"
        "jmp *%rax\n\t"
    );
}
#else
void OtomoDrop_Intercept_Stub(void) {}
void DropCharacter_Intercept_Stub(void) {}
#endif

void DropCharacterSaveParameter_ServerInternal_Hook(void* controller, void* a1, void* a2, void* a3, void* a4, void* a5) {
    (void)controller; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
    if (g_block_pal_drop) {
        on_pal_drop_attempt("DropCharacterSaveParameter_ServerInternal");
        return;
    }
    if (g_orig_drop_character_save_param) {
        g_orig_drop_character_save_param(controller, a1, a2, a3, a4, a5);
    }
}

void DropCharacterSaveParametersCircularly_ServerInternal_Hook(void* controller, void* a1, void* a2, void* a3, void* a4) {
    (void)controller; (void)a1; (void)a2; (void)a3; (void)a4;
    if (g_block_pal_drop) {
        on_pal_drop_attempt("DropCharacterSaveParametersCircularly_ServerInternal");
        return;
    }
    if (g_orig_drop_char_params_circ) {
        g_orig_drop_char_params_circ(controller, a1, a2, a3, a4);
    }
}

void DropCharactersCircularly_ServerInternal_Hook(void* controller, void* a1, void* a2, void* a3, void* a4) {
    (void)controller; (void)a1; (void)a2; (void)a3; (void)a4;
    if (g_block_pal_drop) {
        on_pal_drop_attempt("DropCharactersCircularly_ServerInternal");
        return;
    }
    if (g_orig_drop_chars_circ) {
        g_orig_drop_chars_circ(controller, a1, a2, a3, a4);
    }
}

static int __attribute__((unused)) install_16byte_detour(void* target, void* stub) {
    if (!target || !stub) return -1;

    uintptr_t page_size = getpagesize();
    uintptr_t target_page = ((uintptr_t)target) & ~(page_size - 1);

    uint8_t orig_bytes[16];
    memcpy(orig_bytes, target, 16);

    if ((g_detour_test_faults & DETOUR_TEST_FAIL_RWX) ||
        mprotect((void*)target_page, page_size * 2, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        aegis_log("ERROR", "mprotect failed on target page in install_16byte_detour");
        return -1;
    }

    uint8_t jmp_code[16] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    uint64_t dest = (uint64_t)stub;
    memcpy(jmp_code + 6, &dest, 8);
    jmp_code[14] = 0x90;
    jmp_code[15] = 0x90;

    memcpy(target, jmp_code, 16);
    if (g_detour_test_faults & DETOUR_TEST_CORRUPT_WRITE) {
        ((uint8_t*)target)[0] ^= 0xFF;
    }

    int write_ok = (memcmp(target, jmp_code, 16) == 0);
    int rx_ok = write_ok &&
                !(g_detour_test_faults & DETOUR_TEST_FAIL_FINAL_RX) &&
                (mprotect((void*)target_page, page_size * 2, PROT_READ | PROT_EXEC) == 0);

    if (!write_ok || !rx_ok) {
        memcpy(target, orig_bytes, 16);
        if (g_detour_test_faults & DETOUR_TEST_CORRUPT_ROLLBACK) {
            ((uint8_t*)target)[0] ^= 0x55;
        }
        int rb_clean = (memcmp(target, orig_bytes, 16) == 0);
        int rb_rx = !(g_detour_test_faults & DETOUR_TEST_FAIL_ROLLBACK_RX) &&
                    (mprotect((void*)target_page, page_size * 2, PROT_READ | PROT_EXEC) == 0);
        __builtin___clear_cache((char*)target, (char*)target + 16);
        return (rb_clean && rb_rx) ? -1 : -2;
    }

    __builtin___clear_cache((char*)target, (char*)target + 16);
    return 0;
}

static int __attribute__((unused)) install_17byte_detour(void* target, void* hook, void* tramp_buf, void** orig_func_ptr) {
    if (!target || !hook || !tramp_buf) return -1;

    uintptr_t page_size = getpagesize();
    uintptr_t target_page = ((uintptr_t)target) & ~(page_size - 1);
    uintptr_t tramp_page = ((uintptr_t)tramp_buf) & ~(page_size - 1);

    if (mprotect((void*)target_page, page_size * 2, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        aegis_log("ERROR", "mprotect failed on target page");
        return -1;
    }

    if (mprotect((void*)tramp_page, page_size, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        aegis_log("ERROR", "mprotect failed on tramp page");
        return -1;
    }

    /* 1. Copy original 17 bytes to trampoline */
    memcpy(tramp_buf, target, 17);

    /* 2. Write 14-byte jump back to target + 17 at trampoline + 17 */
    uint8_t jmp_resume[14] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    uint64_t resume_addr = ((uint64_t)target) + 17;
    memcpy(jmp_resume + 6, &resume_addr, 8);
    memcpy(((uint8_t*)tramp_buf) + 17, jmp_resume, 14);

    if (orig_func_ptr) {
        *orig_func_ptr = tramp_buf;
    }

    /* 3. At target, write 14-byte jump to hook + 3 NOPs */
    uint8_t jmp_hook[14] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    uint64_t hook_dest = (uint64_t)hook;
    memcpy(jmp_hook + 6, &hook_dest, 8);
    memcpy(target, jmp_hook, 14);
    memset(((uint8_t*)target) + 14, 0x90, 3); /* 3 NOPs */

    return 0;
}

static int install_18byte_detour(void* target, void* stub) {
    if (!target || !stub) return -1;

    uintptr_t page_size = getpagesize();
    uintptr_t target_page = ((uintptr_t)target) & ~(page_size - 1);

    if (mprotect((void*)target_page, page_size * 2, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        aegis_log("ERROR", "mprotect failed on target page in install_18byte_detour");
        return -1;
    }

    uint8_t jmp_code[18] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    uint64_t dest = (uint64_t)stub;
    memcpy(jmp_code + 6, &dest, 8);
    jmp_code[14] = 0x90;
    jmp_code[15] = 0x90;
    jmp_code[16] = 0x90;
    jmp_code[17] = 0x90;

    memcpy(target, jmp_code, 18);

    mprotect((void*)target_page, page_size * 2, PROT_READ | PROT_EXEC);
    __builtin___clear_cache((char*)target, (char*)target + 18);
    return 0;
}

static int install_pal_drop_native_hooks(void) {
    int begin_rc = begin_pal_drop_hook_install();
    if (begin_rc <= 0) return begin_rc;

    int ret = 0;

    /* 1. Restore call sites and entry hooks to original bytes */
    restore_pal_drop_call_sites();

    /* 2. Intercept Otomo Pal slot removal site (0x06eeceb9):
     * Block slot removal & jump to clean epilogue.
     * This strictly targets real player client drop RPCs (RequestDropOtomoPal_ToServer)
     * and prevents false positives on internal engine routines (PalBaseCampModel, Cages, Hatchery, Merchants).
     */
    ret |= install_18byte_detour((void*)ADDR_REQUEST_DROP_OTOMO_REMOVE_SLOT, (void*)OtomoDrop_Intercept_Stub);
    if (ret != 0) {
        aegis_log("ERROR", "❌ Failed to install RequestDropOtomoPal slot removal intercept!");
    } else {
        aegis_log("INFO", "✅ RequestDropOtomoPal slot removal intercept installed (safe slot retention)!");
    }

    if (ret == 0) {
        finish_pal_drop_hook_install(0);
        aegis_log("INFO", "✅ Native Pal Drop hook detoured & armed successfully!");
    } else {
        finish_pal_drop_hook_install(-2);
        aegis_log("ERROR", "❌ Failed to install native Pal Drop detour!");
    }
    return ret;
}

/* ==============================================================================
 * 5. BASE VISITOR & RAID INCIDENT WATCHDOG (Deadlock Self-Healing Engine)
 * ==============================================================================
 * Resolves the infamous vanilla Palworld bug where a visitor NPC (Recruiter,
 * Trader, etc.) dies, falls off cliffs, or gets garbage collected without
 * triggering the arrival callback. In vanilla code, UPalInvaderManager locks
 * the server-wide incident slot (0x1e0 >= 0x20c), permanently starving the
 * entire world of future visitors and raids.
 * ============================================================================== */

static void check_and_clean_stuck_incidents(void* mgr) {
    if (!mgr || !is_valid_ptr(mgr) || !is_readable_memory(mgr, 0x2e0)) return;

    /* Observe only. The incident collection is a sparse map: +0x08 is its
     * physical slot count, not its live element count. */
    AegisSparseMapStats incident_stats = {0};
    if (!raid_sparse_map_stats((uint8_t*)mgr + 0x1d8, &incident_stats)) {
        aegis_log("WARN", "[PalAegis] Incident sparse map unreadable; observe-only watchdog made no claim or mutation.");
        return;
    }
    if (incident_stats.live == 0) {
        g_last_incident_ptr = NULL;
        g_last_incident_start_ms = 0;
        g_last_incident_candidate_log_ms = 0;
        g_stranded_guid_detect_ms = 0;
        return;
    }
    g_stranded_guid_detect_ms = 0;

    uint64_t now_ms = aegis_get_now_ms();
    uint8_t* elements = NULL;
    if (!raid_safe_copy(&elements, (uint8_t*)mgr + 0x1d8, sizeof(elements)) ||
        !elements || !is_valid_ptr(elements)) {
        aegis_log("WARN", "[PalAegis] Incident container unreadable; observe-only watchdog refused raw reset.");
        return;
    }

    for (uint32_t i = 0; i < incident_stats.slots; i++) {
        if (!raid_sparse_map_slot_occupied((uint8_t*)mgr + 0x1d8, i)) continue;
        uint8_t* slot = elements + (i * 32);
        void* incident = NULL;
        if (!raid_safe_copy(&incident, slot + 0x10, sizeof(incident))) continue;
        if (!incident) continue;

        /* Never clear our active custom raid while it is starting or running */
        if (g_active_raid.active && (incident == g_active_raid.incident_ptr || (now_ms - g_active_raid.start_ms < 120000ULL))) {
            continue;
        }

        int should_clean = 0;
        const char* reason = "Unknown";

        if (!is_valid_ptr(incident) || !is_readable_memory(incident, 64)) {
            should_clean = 1;
            reason = "Dangling/Freed memory";
        } else {
            uintptr_t vt = 0;
            /* Valid vtable must be a valid pointer and readable memory */
            if (!raid_safe_copy(&vt, incident, sizeof(vt)) ||
                !is_valid_ptr((void*)vt) ||
                !is_readable_memory((void*)vt, sizeof(void*))) {
                should_clean = 1;
                reason = "Garbage collected / Corrupted vtable";
            } else {
                /* Duration alone cannot prove that a valid occupied incident
                 * is stuck. Record a rate-limited candidate log only. */
                if (incident != g_last_incident_ptr) {
                    g_last_incident_ptr = incident;
                    g_last_incident_start_ms = now_ms;
                    g_last_incident_candidate_log_ms = 0;
                } else if (g_last_incident_start_ms > 0 && (now_ms - g_last_incident_start_ms > 600000ULL)) {
                    if (g_last_incident_candidate_log_ms == 0 ||
                        now_ms - g_last_incident_candidate_log_ms >= 60000ULL) {
                        g_last_incident_candidate_log_ms = now_ms;
                        char candidate_msg[256];
                        snprintf(candidate_msg, sizeof(candidate_msg),
                                 "[PalAegis] Long-lived occupied incident candidate observed (ptr=%p duration_ms=%llu); no stuck/cleanup claim or mutation.",
                                 incident,
                                 (unsigned long long)(now_ms - g_last_incident_start_ms));
                        aegis_log("WARN", candidate_msg);
                    }
                }
            }
        }

        if (should_clean) {
            char clean_msg[256];
            snprintf(clean_msg, sizeof(clean_msg),
                     "[PalAegis] Invalid occupied incident candidate observed (%s, ptr=%p); observe-only watchdog made no mutation.",
                     reason, incident);
            aegis_log("WARN", clean_msg);

            AegisRingEvent evt;
            memset(&evt, 0, sizeof(evt));
            evt.event_type = AEGIS_EVT_INCIDENT_INVALID_OBSERVED;
            evt.ts = (uint64_t)time(NULL);
            snprintf(evt.details, sizeof(evt.details),
                     "invalid_occupied_incident=1 action=observe_only reason=%s", reason);
            ring_enqueue(&evt);
            break;
        }
    }
}

int Aegis_ForceTriggerRaid(void* mgr, const void* base_guid, void* obs, void* model_override);

static void observe_isolated_raid_pending_state(void* mgr, const char* phase, int force_emit) {
    AegisIsolatedRaidObservation* observation = &g_isolated_raid_observation;
    if (!observation->active || !mgr || mgr != observation->manager) return;

    uint64_t now_ms = get_monotonic_time_ms();
    if (now_ms >= observation->started_ms && now_ms - observation->started_ms >= 45000ULL) {
        char limit[192];
        snprintf(limit, sizeof(limit),
                 "phase=limit setup_enter=%u setup_return=%u action=observation_stopped_no_game_reset",
                 observation->setup_enter_count, observation->setup_return_count);
        enqueue_raid_observation(AEGIS_EVT_RAID_OBSERVATION_LIMIT, &observation->raid, limit);
        observation->active = 0;
        return;
    }

    void* pending = NULL;
    uint8_t pending_flag = 0xff;
    uint8_t manager_guid[16] = {0};
    uint8_t weak_storage[8] = {0};
    void* weak_observer = NULL;
    AegisSparseMapStats observer_stats = {0};
    AegisSparseMapStats incident_stats = {0};
    int pending_readable = raid_safe_copy(&pending, (uint8_t*)mgr + 0x2a8, sizeof(pending));
    int pending_flag_readable = pending &&
        raid_safe_copy(&pending_flag, (uint8_t*)pending + 0x120, sizeof(pending_flag));
    int manager_guid_matches =
        raid_safe_copy(manager_guid, (uint8_t*)mgr + 0x2b0, sizeof(manager_guid)) &&
        memcmp(manager_guid, observation->raid.base_guid, sizeof(manager_guid)) == 0;
    int weak_storage_readable =
        raid_safe_copy(weak_storage, (uint8_t*)mgr + 0x2c0, sizeof(weak_storage));
    uint64_t weak_storage_value = 0;
    memcpy(&weak_storage_value, weak_storage, sizeof(weak_storage_value));
    if (is_engine_mapped() && weak_storage_readable && weak_storage_value != 0) {
        WeakObjGet_t weak_get = (WeakObjGet_t)ADDR_UNREAL_WEAK_OBJ_GET;
        weak_observer = weak_get((uint8_t*)mgr + 0x2c0);
    }
    int observer_stats_valid = raid_sparse_map_stats((uint8_t*)mgr + 0x180, &observer_stats);
    int incident_stats_valid = raid_sparse_map_stats((uint8_t*)mgr + 0x1d8, &incident_stats);
    uint32_t request_a0 = 0;
    uint32_t request_unknown_100 = 0;
    void* request_array_98 = NULL;
    int request_counters_readable = pending &&
        raid_safe_copy(&request_array_98, (uint8_t*)pending + 0x98,
                       sizeof(request_array_98)) &&
        raid_safe_copy(&request_a0, (uint8_t*)pending + 0xa0, sizeof(request_a0)) &&
        raid_safe_copy(&request_unknown_100, (uint8_t*)pending + 0x100,
                       sizeof(request_unknown_100));

    char state[768];
    int written = snprintf(state, sizeof(state),
             "phase=%s pending=%p readable=%d flag=%d request_counters_readable=%d array98=%p a0=%u unknown100=%u weak_valid=%d weak_matches=%d manager_guid_matches=%d observer_map_valid=%d observer_slots=%u observer_live=%u incident_map_valid=%d incident_slots=%u incident_live=%u setup_enter=%u setup_return=%u",
             phase ? phase : "unknown", pending, pending_readable,
             pending_flag_readable ? (int)pending_flag : -1,
             request_counters_readable,
             request_counters_readable ? request_array_98 : NULL,
             request_counters_readable ? request_a0 : 0,
             request_counters_readable ? request_unknown_100 : 0,
             weak_observer != NULL, weak_observer == observation->raid.observer_ptr,
             manager_guid_matches, observer_stats_valid,
             observer_stats_valid ? observer_stats.slots : 0,
             observer_stats_valid ? observer_stats.live : 0,
             incident_stats_valid,
             incident_stats_valid ? incident_stats.slots : 0,
             incident_stats_valid ? incident_stats.live : 0,
             observation->setup_enter_count, observation->setup_return_count);
    if (written < 0 || (size_t)written >= sizeof(state)) {
        enqueue_raid_observation(AEGIS_EVT_RAID_PENDING_OBSERVED, &observation->raid,
                                 "phase=encoding_error observation_truncated=1");
        return;
    }
    if (force_emit || strcmp(state, observation->last_state) != 0) {
        memcpy(observation->last_state, state, (size_t)written + 1);
        observation->last_snapshot_ms = now_ms;
        char request_details[256];
        char identity_details[256];
        snprintf(request_details, sizeof(request_details),
                 "phase=%.24s part=request pending=%p readable=%d flag=%d counters=%d array98=%p a0=%u unknown100=%u setup=%u/%u",
                 phase ? phase : "unknown", pending, pending_readable,
                 pending_flag_readable ? (int)pending_flag : -1,
                 request_counters_readable,
                 request_counters_readable ? request_array_98 : NULL,
                 request_counters_readable ? request_a0 : 0,
                 request_counters_readable ? request_unknown_100 : 0,
                 observation->setup_enter_count, observation->setup_return_count);
        snprintf(identity_details, sizeof(identity_details),
                 "phase=%.24s part=identity weak_valid=%d weak_matches=%d guid=%d observer_map_valid=%d observer_slots=%u observer_live=%u incident_map_valid=%d incident_slots=%u incident_live=%u",
                 phase ? phase : "unknown", weak_observer != NULL,
                 weak_observer == observation->raid.observer_ptr,
                 manager_guid_matches, observer_stats_valid,
                 observer_stats_valid ? observer_stats.slots : 0,
                 observer_stats_valid ? observer_stats.live : 0,
                 incident_stats_valid,
                 incident_stats_valid ? incident_stats.slots : 0,
                 incident_stats_valid ? incident_stats.live : 0);
        enqueue_raid_observation(AEGIS_EVT_RAID_PENDING_OBSERVED,
                                 &observation->raid, request_details);
        enqueue_raid_observation(AEGIS_EVT_RAID_PENDING_OBSERVED,
                                 &observation->raid, identity_details);
    }
}

static void* resolve_exact_raid_observer(void* mgr, const uint8_t base_guid[16],
                                         const uint8_t guild_guid[16]) {
    void* entries = NULL;
    AegisSparseMapStats stats;
    const void* observer_map = NULL;
    if (!mgr || !base_guid) return NULL;
    observer_map = (const uint8_t*)mgr + 0x180;
    if (
        !raid_safe_copy(&entries, (uint8_t*)mgr + 0x180, sizeof(entries)) ||
        !raid_sparse_map_stats(observer_map, &stats) ||
        !entries || stats.slots == 0 || stats.slots > 512 || stats.live == 0) {
        return NULL;
    }

    for (uint32_t i = 0; i < stats.slots; i++) {
        uint8_t entry[32];
        if (!raid_sparse_map_slot_occupied(observer_map, i) ||
            !raid_safe_copy(entry, (uint8_t*)entries + i * sizeof(entry), sizeof(entry)) ||
            memcmp(entry, base_guid, 16) != 0) {
            continue;
        }
        void* observer = NULL;
        void* model = NULL;
        uint8_t model_guid[16];
        memcpy(&observer, entry + 16, sizeof(observer));
        if (!observer ||
            !raid_safe_copy(&model, (uint8_t*)observer + 0x28, sizeof(model)) ||
            !model) {
            continue;
        }
        if (guild_guid) {
            if (!raid_safe_copy(model_guid, (uint8_t*)model + 0xe4, sizeof(model_guid)) ||
                memcmp(model_guid, guild_guid, sizeof(model_guid)) != 0) {
                continue;
            }
        }
        return observer;
    }
    return NULL;
}

static int build_exact_pending_raid(void* mgr, const uint8_t base_guid[16],
                                    void* observer, AegisRaidState* pending) {
    if (!mgr || !base_guid || !observer || !pending || !raid_observation_ready()) return 0;
    int target_index = find_nightmare_base_by_raw_guid(base_guid);
    if (target_index < 0) return 0;
    AegisNightmareBase* target = &g_nightmare_bases[target_index];
    void* exact_observer = resolve_exact_raid_observer(mgr, base_guid, target->guild_guid);
    if (exact_observer != observer) return 0;

    void* base_model = NULL;
    uint8_t model_guid[16];
    if (!raid_safe_copy(&base_model, (uint8_t*)observer + 0x28, sizeof(base_model)) ||
        !base_model ||
        !raid_safe_copy(model_guid, (uint8_t*)base_model + 0xe4, sizeof(model_guid)) ||
        memcmp(model_guid, target->guild_guid, sizeof(model_guid)) != 0) {
        return 0;
    }

    memset(pending, 0, sizeof(*pending));
    pending->tier = target->tier;
    pending->is_nightmare = target->tier;
    pending->wave2_spawned = 1;
    pending->observer_ptr = observer;
    pending->base_camp_model = base_model;
    pending->start_ms = get_monotonic_time_ms();
    pending->last_observed_ms = pending->start_ms;
    memcpy(pending->base_guid, base_guid, sizeof(pending->base_guid));
    memcpy(pending->guild_guid, target->guild_guid, sizeof(pending->guild_guid));
    create_raid_id(pending->base_guid, pending->raid_id);
    snprintf(pending->base_name, sizeof(pending->base_name), "%s",
             target->guild_name[0] ? target->guild_name : "Verified Base");
    snprintf(pending->squad_name, sizeof(pending->squad_name), "%s", "Vanilla_Raid");
    double coords[3];
    if (raid_safe_copy(coords, (uint8_t*)base_model + 0xa0, sizeof(coords))) {
        pending->base_x = coords[0];
        pending->base_y = coords[1];
        pending->base_z = coords[2];
    }
    return 1;
}

static int activate_exact_pending_raid(void* mgr, const uint8_t base_guid[16],
                                       void* observer) {
    if (!g_raid_enhancement_verified ||
        g_raid_snapshot_expires_unix <= (uint64_t)time(NULL) ||
        !AEGIS_RAID_GUID_ADAPTER_VERIFIED ||
        !AEGIS_RAID_INCIDENT_BASE_LINK_VERIFIED ||
        !AEGIS_RAID_HOOK_CONTRACT_VERIFIED ||
        !__atomic_load_n(&g_pending_raid.active, __ATOMIC_ACQUIRE) ||
        g_pending_raid.manager != mgr ||
        g_pending_raid.raid.observer_ptr != observer ||
        memcmp(g_pending_raid.raid.base_guid, base_guid, 16) != 0) {
        return 0;
    }

    if (g_active_raid.active) refresh_active_raid_incident();
    void* incident = resolve_exact_raid_incident(mgr, base_guid);
    if (!incident) return 0;
    if (__atomic_load_n(&g_active_raid.active, __ATOMIC_ACQUIRE)) {
        if (g_active_raid.incident_ptr == incident &&
            memcmp(g_active_raid.base_guid, base_guid, 16) == 0) {
            /* A second setup using the same address cannot prove that the
             * actor generation is the same. Suspend until absence is seen. */
            g_raid_incident_generation_conflict = 1;
        }
        return 0;
    }

    AegisRaidState activated = g_pending_raid.raid;
    activated.manager_ptr = mgr;
    activated.incident_ptr = incident;
    memcpy(&g_active_raid, &activated, sizeof(g_active_raid));
    __atomic_thread_fence(__ATOMIC_RELEASE);
    __atomic_store_n(&g_active_raid.active, 1, __ATOMIC_RELEASE);
    g_raid_incident_identity_uncertain = 0;
    g_raid_incident_generation_conflict = 0;
    __atomic_store_n(&g_pending_raid.active, 0, __ATOMIC_RELEASE);
    enqueue_raid_lifecycle(AEGIS_EVT_RAID_REGISTERED, &g_active_raid, 0);
    return 1;
}

/* Isolated-test-only entry into the game's native request path. This creates
 * no custom squad, movement, damage, or lifecycle state. The existing
 * ProcessEvent observer must independently report requested/registered proof. */
static void check_and_dispatch_isolated_observation(void* mgr) {
    static int consumed = 0;
    static uint64_t last_wait_log_ms = 0;
    static uint64_t trigger_first_seen_ms = 0;
    static uint8_t observed_trigger_guid[16] = {0};
    const char* path = "/palworld/security/isolated_raid_observe_trigger.bin";
    if (!g_isolated_observation_mode || consumed || !raid_observation_ready()) return;

    FILE* fp = fopen(path, "rb");
    if (!fp) return;
    uint8_t base_guid[16] = {0};
    size_t count = fread(base_guid, 1, sizeof(base_guid), fp);
    int extra = fgetc(fp);
    fclose(fp);
    int target_index = (count == sizeof(base_guid) && extra == EOF)
        ? find_nightmare_base_by_raw_guid(base_guid) : -1;
    if (target_index < 0) {
        unlink(path);
        consumed = 1;
        aegis_log("ERROR", "[PalAegis] Isolated raid observation trigger rejected: invalid exact BaseGUID payload.");
        return;
    }

    uint64_t now_ms = get_monotonic_time_ms();
    if (trigger_first_seen_ms == 0 ||
        memcmp(observed_trigger_guid, base_guid, sizeof(base_guid)) != 0) {
        trigger_first_seen_ms = now_ms;
        memcpy(observed_trigger_guid, base_guid, sizeof(observed_trigger_guid));
    }
    if (now_ms - trigger_first_seen_ms >= AEGIS_ISOLATED_TRIGGER_MAX_WAIT_MS) {
        unlink(path);
        consumed = 1;
        aegis_log("ERROR", "[PalAegis] Isolated raid observation trigger expired before vanilla start-point registration stabilized; request not dispatched.");
        return;
    }

    AegisSparseMapStats startpoint_stats = {0};
    if (!isolated_startpoint_map_ready(mgr, &startpoint_stats)) {
        if (now_ms - last_wait_log_ms >= 5000) {
            last_wait_log_ms = now_ms;
            char message[192];
            snprintf(message, sizeof(message),
                     "[PalAegis] Isolated raid observation waiting for vanilla APalInvaderStartPoint registration to stabilize (slots=%u live=%u age_ms=%llu).",
                     startpoint_stats.slots, startpoint_stats.live,
                     (unsigned long long)(now_ms - trigger_first_seen_ms));
            aegis_log("INFO", message);
        }
        return;
    }

    void* observer = resolve_exact_raid_observer(
        mgr, base_guid, g_nightmare_bases[target_index].guild_guid);
    if (!observer) {
        uint64_t now_ms = get_monotonic_time_ms();
        if (now_ms - last_wait_log_ms >= 5000) {
            last_wait_log_ms = now_ms;
            aegis_log("INFO", "[PalAegis] Isolated raid observation waiting for exact observer/model identity.");
        }
        return;
    }
    unlink(path);
    consumed = 1;

    AegisRaidState pending;
    memset(&pending, 0, sizeof(pending));
    pending.tier = g_nightmare_bases[target_index].tier;
    pending.observer_ptr = observer;
    pending.start_ms = get_monotonic_time_ms();
    pending.last_observed_ms = pending.start_ms;
    memcpy(pending.base_guid, base_guid, sizeof(pending.base_guid));
    memcpy(pending.guild_guid, g_nightmare_bases[target_index].guild_guid,
           sizeof(pending.guild_guid));
    create_raid_id(pending.base_guid, pending.raid_id);
    raid_safe_copy(&pending.base_camp_model, (uint8_t*)observer + 0x28,
                   sizeof(pending.base_camp_model));
    memset(&g_isolated_raid_observation, 0, sizeof(g_isolated_raid_observation));
    g_isolated_raid_observation.active = 1;
    g_isolated_raid_observation.manager = mgr;
    g_isolated_raid_observation.raid = pending;
    g_isolated_raid_observation.started_ms = pending.start_ms;
    observe_startpoint_filter_survey(mgr, &pending);
    enqueue_raid_lifecycle(AEGIS_EVT_RAID_REQUESTED, &pending, 0);
    observe_isolated_raid_pending_state(mgr, "pre_request", 1);

    RequestIncidentInvaderEnemyNative_t request =
        (RequestIncidentInvaderEnemyNative_t)ADDR_REQUEST_INCIDENT_INVADER_ENEMY_NATIVE;
    int requested = request(mgr, base_guid, observer);
    void* request_ptr = NULL;
    if (raid_safe_copy(&request_ptr, (uint8_t*)mgr + 0x2a8,
                       sizeof(request_ptr)) && request_ptr) {
        g_isolated_raid_observation.request_ptr = request_ptr;
    }
    enqueue_raid_lifecycle(AEGIS_EVT_RAID_REQUEST_RETURNED, &pending, 0);
    observe_isolated_raid_pending_state(mgr, "request_return", 1);
    char message[192];
    snprintf(message, sizeof(message),
             "[PalAegis] Isolated native raid request returned opaque status=%d; awaiting exact lifecycle observations.",
             requested);
    aegis_log("INFO", message);
}

/* Check for on-demand raid dispatch request written by pal-raid CLI */
static void check_and_dispatch_pending_raid(void* mgr) {
    if (!mgr || !is_valid_ptr(mgr)) return;
    const char* trigger_paths[] = {
        "/dev/shm/palaegis_raid_trigger.bin",
        "/palworld/security/palaegis_raid_trigger.bin",
        NULL
    };
    for (int i = 0; trigger_paths[i] != NULL; i++) {
        FILE* fp = fopen(trigger_paths[i], "rb");
        if (fp) {
            uint8_t trigger_buf[64] = {0};
            size_t n = fread(trigger_buf, 1, sizeof(trigger_buf), fp);
            fclose(fp);
            unlink(trigger_paths[i]);
            if (n >= 16) {
                void* live_obs = resolve_exact_raid_observer(mgr, trigger_buf, NULL);
                void* live_model = NULL;
                if (live_obs && is_valid_ptr(live_obs)) {
                    raid_safe_copy(&live_model, (uint8_t*)live_obs + 0x28, sizeof(live_model));
                }
                char log_msg[192];
                snprintf(log_msg, sizeof(log_msg),
                         "🎯 [PalAegis] Game-Thread Tick received On-Demand Raid Trigger Request! (Live Obs=%p, Model=%p)",
                         live_obs, live_model);
                aegis_log("INFO", log_msg);
                if (live_obs) {
                    Aegis_ForceTriggerRaid(mgr, trigger_buf, live_obs, live_model);
                } else {
                    aegis_log("ERROR", "❌ [PalAegis] On-demand raid rejected: could not resolve live observer for BaseGUID from manager.");
                }
                break;
            }
        }
    }
}

/* Native UPalInvaderManager::Tick Detour Hook */
void Aegis_InvaderManager_Tick_Hook(void* this_mgr, float delta_seconds) {
    if (this_mgr && is_valid_ptr(this_mgr)) {
        if (g_pal_invader_mgr != this_mgr) {
            g_pal_invader_mgr = this_mgr;
            aegis_log("INFO", "🎯 [PalAegis] UPalInvaderManager captured via Tick!");
        }

        if (g_active_raid.active &&
            g_active_raid.manager_ptr == this_mgr) {
            refresh_active_raid_incident();
        }

        /* Check on-demand raid trigger requests */
        check_and_dispatch_isolated_observation(this_mgr);
        check_and_dispatch_pending_raid(this_mgr);

        uint64_t now_ms = aegis_get_now_ms();
        if (now_ms - g_last_incident_watchdog_ms >= 5000) {
            g_last_incident_watchdog_ms = now_ms;
            check_and_clean_stuck_incidents(this_mgr);
        }

        /* Wave 2 stays disabled until two boss pawn callbacks carrying the exact
         * raid/base identity can be observed. Elapsed time is not spawn proof. */
        /* Periodic Sentry Crash Handler Override Refresh */
        static uint64_t s_last_crash_arm_ms = 0;
        if (crash_telemetry_enabled() && now_ms - s_last_crash_arm_ms >= 2000) {
            s_last_crash_arm_ms = now_ms;
            install_crash_handlers();
        }
    }

    /* Pass through tick to native UPalInvaderManager::Tick so active incidents
     * can progress their state machines, spawn squad members, and process combat.
     * With our GetSpawnPoint, GetBaseCampModel, and InvaderPathFindComplete hooks active,
     * the native tick runs with 100% stability. */
    if (g_orig_invader_manager_tick) {
        g_orig_invader_manager_tick(this_mgr, delta_seconds);
    }
    if (g_isolated_observation_mode && this_mgr) {
        observe_isolated_raid_pending_state(this_mgr, "tick", 0);
    }
}

static int install_invader_tick_hook(void) {
    if (g_invader_tick_hook_installed) return 0;

    void* target_fn = (void*)ADDR_PAL_INVADER_MANAGER_TICK;
    if (!target_fn) {
        aegis_log("WARN", "⚠️ [PalAegis] UPalInvaderManager::Tick hook bypassed (target_fn is NULL).");
        return 0;
    }

    uint8_t expected[17] = {
        0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x53, 0x48, 0x81, 0xec, 0x88, 0x01, 0x00, 0x00
    };
    if (memcmp(target_fn, expected, 17) != 0) {
        aegis_log("ERROR", "❌ UPalInvaderManager::Tick prologue mismatch! Aborting Tick hook.");
        return -1;
    }

    uintptr_t page_size = getpagesize();
    uintptr_t target_page = ((uintptr_t)target_fn) & ~(page_size - 1);
    if (mprotect((void*)target_page, page_size * 2, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        aegis_log("ERROR", "❌ mprotect on UPalInvaderManager::Tick page failed!");
        return -1;
    }

    uintptr_t tramp_page = ((uintptr_t)g_invader_tick_trampoline) & ~(page_size - 1);
    if (mprotect((void*)tramp_page, page_size, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        aegis_log("ERROR", "❌ mprotect on invader tick trampoline page failed!");
        return -1;
    }

    /* 1. Copy 17 original instruction bytes to trampoline */
    memcpy(g_invader_tick_trampoline, target_fn, 17);

    /* 2. Trampoline + 17: 14-byte absolute JMP back to target_fn + 17 */
    uint8_t jmp_resume[14] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    uint64_t resume_addr = ((uint64_t)target_fn) + 17;
    memcpy(jmp_resume + 6, &resume_addr, 8);
    memcpy(g_invader_tick_trampoline + 17, jmp_resume, 14);

    g_orig_invader_manager_tick = (InvaderManager_Tick_t)g_invader_tick_trampoline;

    /* 3. At target_fn: 14-byte absolute JMP to Aegis_InvaderManager_Tick_Hook + 3 NOPs */
    uint8_t jmp_hook[14] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    uint64_t hook_dest = (uint64_t)Aegis_InvaderManager_Tick_Hook;
    memcpy(jmp_hook + 6, &hook_dest, 8);
    memcpy(target_fn, jmp_hook, 14);
    *((uint8_t*)(((uintptr_t)target_fn) + 14)) = 0x90;
    *((uint8_t*)(((uintptr_t)target_fn) + 15)) = 0x90;
    *((uint8_t*)(((uintptr_t)target_fn) + 16)) = 0x90;

    g_invader_tick_hook_installed = 1;
    aegis_log("INFO", "✅ UPalInvaderManager::Tick Detour Hook armed successfully!");
    install_invader_pathfind_hook();
    if (g_raid_enhancement_verified && g_raid_snapshot_expires_unix > (uint64_t)time(NULL)) {
        install_get_base_camp_model_hook();
        install_get_spawn_point_hook();
        install_spawn_location_hook();
        install_actor_helper_hook();
        install_getsquadmembers_hook();
        install_find_base_camp_hook();
        install_base_camp_comp_hook();
    }
    /* install_request_invader_hook(); - deprecated: native incident injection handled in ProcessEvent_Hook */
    return 0;
}

static void install_isolated_observation_tick(void) {
    const char* enabled = getenv("PAL_AEGIS_ISOLATED_OBSERVATION");
    if (!AEGIS_ISOLATED_RAID_REQUEST_VERIFIED ||
        !enabled || strcmp(enabled, "1") != 0 ||
        access("/palworld/security/isolated-observation.marker", F_OK) != 0 ||
        !verify_isolated_native_request_contract()) {
        return;
    }
    g_isolated_observation_mode = 1;
    if ((AEGIS_ISOLATED_RAID_STARTPOINT_PROBE &&
         (install_invader_startpoint_observation_hooks() != 0 ||
          install_invader_path_request_observation_hook() != 0 ||
          install_invader_path_delegate_observation_hooks() != 0)) ||
        (AEGIS_ISOLATED_RAID_CLEANUP_PROBE &&
        install_invader_request_cleanup_observation_hook() != 0) ||
        install_invader_setup_observation_hook() != 0 ||
        install_invader_pathfind_hook() != 0 ||
        install_invader_tick_hook() != 0) {
        g_isolated_observation_mode = 0;
        aegis_log("ERROR", "[PalAegis] Isolated observation adapter incomplete; request dispatch remains disabled.");
        return;
    }
    aegis_log("INFO", "[PalAegis] Isolated observation-only raid tick/setup adapters armed.");
}

/* --- Dynamic Base Camp Model Resolver Hook (Detour for 0x072aee90) --- */
static int g_get_base_camp_model_hook_installed = 0;

void* Aegis_GetBaseCampModel_Hook(void* inc) {
    if (!inc || !is_valid_ptr(inc)) return NULL;

    /* 0. Direct return of primed model during active raid for matching incident */
    if (g_active_raid.active && g_active_raid.base_camp_model && is_valid_ptr(g_active_raid.base_camp_model)) {
        if (!g_active_raid.incident_ptr || inc == g_active_raid.incident_ptr ||
            (is_readable_memory((uint8_t*)inc + 0x1ac, 16) && memcmp((uint8_t*)inc + 0x1ac, g_active_raid.base_guid, 16) == 0)) {
            return g_active_raid.base_camp_model;
        }
    }

    /* 1. Fast path: check TargetBaseCampModel (+0x288) in InvaderManager */
    if (g_pal_invader_mgr && is_valid_ptr(g_pal_invader_mgr)) {
        void* bc = *(void**)((uint8_t*)g_pal_invader_mgr + 0x288);
        if (bc && is_valid_ptr(bc) && is_readable_memory(bc, 0x100)) {
            return bc;
        }
    }

    /* 2. Check active raid base GUID against mgr->BaseCampObservers map (+0x180) */
    if (g_pal_invader_mgr && is_valid_ptr(g_pal_invader_mgr) && g_active_raid.active) {
        uint8_t* p_obs = *(uint8_t**)((uint8_t*)g_pal_invader_mgr + 0x180);
        uint32_t num_obs = *(uint32_t*)((uint8_t*)g_pal_invader_mgr + 0x188);
        if (p_obs && num_obs > 0 && is_readable_memory(p_obs, num_obs * 32)) {
            for (uint32_t i = 0; i < num_obs; i++) {
                uint8_t* elem = p_obs + i * 32;
                if (memcmp(elem, g_active_raid.base_guid, 16) == 0) {
                    void* obs = *(void**)(elem + 16);
                    if (obs && is_valid_ptr(obs) && is_readable_memory(obs, 64)) {
                        void* bc = *(void**)((uint8_t*)obs + 0x28);
                        if (bc && is_valid_ptr(bc) && is_readable_memory(bc, 0x100)) {
                            return bc;
                        }
                    }
                }
            }
        }
    }

    /* 3. Extract GUID from inc dynamic parameter if present */
    typedef void* (*GetDynParamFn_t)(void* inc_ptr);
    GetDynParamFn_t get_dyn = (GetDynParamFn_t)0x07289bb0ULL;
    void* dp = get_dyn(inc);
    if (dp && is_valid_ptr(dp) && is_readable_memory((uint8_t*)dp + 0x30, 16)) {
        const uint8_t* target_guid = (const uint8_t*)dp + 0x30;
        if (g_pal_invader_mgr && is_valid_ptr(g_pal_invader_mgr)) {
            uint8_t* p_obs = *(uint8_t**)((uint8_t*)g_pal_invader_mgr + 0x180);
            uint32_t num_obs = *(uint32_t*)((uint8_t*)g_pal_invader_mgr + 0x188);
            if (p_obs && num_obs > 0 && is_readable_memory(p_obs, num_obs * 32)) {
                for (uint32_t i = 0; i < num_obs; i++) {
                    uint8_t* elem = p_obs + i * 32;
                    if (memcmp(elem, target_guid, 16) == 0) {
                        void* obs = *(void**)(elem + 16);
                        if (obs && is_valid_ptr(obs) && is_readable_memory(obs, 64)) {
                            void* bc = *(void**)((uint8_t*)obs + 0x28);
                            if (bc && is_valid_ptr(bc) && is_readable_memory(bc, 0x100)) {
                                return bc;
                            }
                        }
                    }
                }
            }
        }
    }

    /* 4. Fallback: first valid BaseCampModel in mgr */
    if (g_pal_invader_mgr && is_valid_ptr(g_pal_invader_mgr)) {
        uint8_t* p_obs = *(uint8_t**)((uint8_t*)g_pal_invader_mgr + 0x180);
        uint32_t num_obs = *(uint32_t*)((uint8_t*)g_pal_invader_mgr + 0x188);
        if (p_obs && num_obs > 0 && is_readable_memory(p_obs, num_obs * 32)) {
            for (uint32_t i = 0; i < num_obs; i++) {
                uint8_t* elem = p_obs + i * 32;
                void* obs = *(void**)(elem + 16);
                if (obs && is_valid_ptr(obs) && is_readable_memory(obs, 64)) {
                    void* bc = *(void**)((uint8_t*)obs + 0x28);
                    if (bc && is_valid_ptr(bc) && is_readable_memory(bc, 0x100)) {
                        return bc;
                    }
                }
            }
        }
    }

    return NULL;
}

static int install_get_base_camp_model_hook(void) {
    if (g_get_base_camp_model_hook_installed) return 0;

    void* target_fn = (void*)ADDR_GET_BASE_CAMP_MODEL;
    if (!target_fn) {
        aegis_log("WARN", "⚠️ [PalAegis] GetBaseCampModel hook bypassed (target_fn is NULL).");
        return 0;
    }
    uintptr_t page_size = getpagesize();
    uintptr_t target_page = ((uintptr_t)target_fn) & ~(page_size - 1);

    if (mprotect((void*)target_page, page_size * 2, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        aegis_log("ERROR", "mprotect on target code page for GetBaseCampModel failed!");
        return -1;
    }

    /* 14-byte absolute JMP: FF 25 00 00 00 00 [64-bit addr] */
    uint8_t jmp_hook[14] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    uint64_t hook_dest = (uint64_t)(uintptr_t)Aegis_GetBaseCampModel_Hook;
    memcpy(jmp_hook + 6, &hook_dest, 8);
    memcpy(target_fn, jmp_hook, 14);

    __builtin___clear_cache((char*)target_fn, (char*)target_fn + 16);

    g_get_base_camp_model_hook_installed = 1;
    aegis_log("INFO", "✅ GetBaseCampModel Detour Hook activated successfully!");
    return 0;
}

/* ========================================================================= */
/* --- Fallback Incident Spawn Point Detour Hook (0x074edad0) --- */
/* Deprecated & Disabled: Superceded by Aegis_SpawnLocation_Detour at 0x074fb37c.
 * Allowing vanilla GetSpawnPoint to return NULL prevents crashes at 0x74fe93e
 * and avoids trampoline JIT issues in Box64.
 */
static int install_get_spawn_point_hook(void) {
    return 0;
}

/* ========================================================================= */
/* --- Safe Actor Helper Detour Hook (0x09f99270) --- */
/* Prevents SIGSEGV at 0x9f99284 when called with NULL actor (0x58(%rdi)) */
/* Implemented entirely in .text without .bss trampolines for Box64 compatibility. */
/* ========================================================================= */
static int g_actor_helper_hook_installed = 0;

#if defined(__x86_64__)
__attribute__((naked))
void Aegis_ActorHelper_Detour(void) {
    __asm__ volatile (
        /* Validate %rdi first before touching it */
        "movabsq $0x00007fffffffffff, %r10\n\t"
        "cmpq %r10, %rdi\n\t"
        "ja 1f\n\t"
        "movabsq $0x10000, %r10\n\t"
        "cmpq %r10, %rdi\n\t"
        "jb 1f\n\t"
        /* Setup frame */
        "pushq %rbp\n\t"
        "pushq %r15\n\t"
        "pushq %r14\n\t"
        "pushq %rbx\n\t"
        "pushq %rax\n\t"
        "movq %rdi, %rbx\n\t"
        "movabsq $0x10000000000, %r15\n\t"
        /* Check if 0x20(%rdi) is a valid canonical user-space pointer */
        "movq 0x20(%rdi), %rax\n\t"
        "movabsq $0x00007fffffffffff, %r10\n\t"
        "cmpq %r10, %rax\n\t"
        "ja 2f\n\t"
        "movabsq $0x10000, %r10\n\t"
        "cmpq %r10, %rax\n\t"
        "jb 2f\n\t"
        /* Valid pointer: proceed to normal check */
        "movabsq $0x09f99284, %r10\n\t"
        "jmpq *%r10\n\t"
        /* Invalid or NULL 0x20(%rdi): safely restore frame and return 0 */
        "2:\n\t"
        "popq %rax\n\t"
        "popq %rbx\n\t"
        "popq %r14\n\t"
        "popq %r15\n\t"
        "popq %rbp\n\t"
        "1:\n\t"
        "xorl %eax, %eax\n\t"
        "retq\n\t"
    );
}
#else
void Aegis_ActorHelper_Detour(void) {}
#endif

static int install_actor_helper_hook(void) {
    if (g_actor_helper_hook_installed) return 0;
    void* target_fn = (void*)0x09f99270ULL;

    uintptr_t page_size = getpagesize();
    uintptr_t target_page = ((uintptr_t)target_fn) & ~(page_size - 1);
    if (mprotect((void*)target_page, page_size * 2, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        aegis_log("ERROR", "❌ mprotect on ActorHelper page failed!");
        return -1;
    }

    /* At target_fn: 14-byte absolute JMP to Aegis_ActorHelper_Detour + 6 NOPs (20 bytes total) */
    uint8_t jmp_hook[20];
    memset(jmp_hook, 0x90, sizeof(jmp_hook));
    uint8_t jmp_abs[14] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    uint64_t hook_addr = (uint64_t)Aegis_ActorHelper_Detour;
    memcpy(&jmp_abs[6], &hook_addr, 8);
    memcpy(jmp_hook, jmp_abs, 14);

    memcpy(target_fn, jmp_hook, 20);

    __builtin___clear_cache((char*)target_fn, (char*)target_fn + 20);

    g_actor_helper_hook_installed = 1;
    aegis_log("INFO", "✅ ActorHelper Detour Hook armed successfully! (0x09f99270 -> Aegis_ActorHelper_Detour)");
    return 0;
}

/* ========================================================================= */
/* --- Tactical Airborne Spawn Location Detour (0x074fb37c) --- */
/* Bypasses cast and directly sets target base sky coordinates into [rsp+0x40] */
/* Preserves all registers and maintains 16-byte stack alignment. */
/* ========================================================================= */
static int g_spawn_location_hook_installed = 0;

int Aegis_IsStartPointValid_Hook(void* candidate, double opt_a, double opt_b) {
    if (g_airborne_fallback_active) {
        aegis_log("INFO", "🪂 [PalAegis] Airborne Fallback: Bypassing terrain path validation for tactical sky insertion.");
        return 0; /* 0 means valid candidate in UE5 */
    }
    if (g_orig_is_startpoint_valid) {
        return g_orig_is_startpoint_valid(candidate, opt_a, opt_b);
    }
    return 0;
}

static int install_is_startpoint_valid_hook(void) {
    if (g_is_startpoint_valid_hook_installed) return 0;
    void* target_fn = (void*)ADDR_IS_STARTPOINT_VALID;
    if (!target_fn) {
        aegis_log("WARN", "⚠️ [PalAegis] IsStartPointValid hook bypassed (target_fn is NULL).");
        return 0;
    }

    uint8_t expected[14] = {
        0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x53, 0x48, 0x83, 0xec, 0x38
    };
    if (memcmp(target_fn, expected, 14) != 0) {
        aegis_log("ERROR", "❌ UPalInvaderManager::IsStartPointValid prologue mismatch! Aborting hook.");
        return -1;
    }

    uintptr_t page_size = getpagesize();
    uintptr_t target_page = ((uintptr_t)target_fn) & ~(page_size - 1);
    if (mprotect((void*)target_page, page_size * 2, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        aegis_log("ERROR", "❌ mprotect on IsStartPointValid page failed!");
        return -1;
    }

    uintptr_t tramp_page = ((uintptr_t)g_is_startpoint_valid_trampoline) & ~(page_size - 1);
    if (mprotect((void*)tramp_page, page_size, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        aegis_log("ERROR", "❌ mprotect on is_startpoint_valid trampoline page failed!");
        return -1;
    }

    /* 1. Copy 14 original instruction bytes to trampoline */
    memcpy(g_is_startpoint_valid_trampoline, target_fn, 14);

    /* 2. Followed by 14-byte absolute JMP back to target_fn + 14 */
    uint8_t jmp_resume[14] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    uint64_t resume_addr = ((uint64_t)target_fn) + 14;
    memcpy(jmp_resume + 6, &resume_addr, 8);
    memcpy(g_is_startpoint_valid_trampoline + 14, jmp_resume, 14);

    g_orig_is_startpoint_valid = (IsStartPointValid_t)g_is_startpoint_valid_trampoline;

    /* 3. At target_fn: 14-byte absolute JMP to Aegis_IsStartPointValid_Hook */
    uint8_t jmp_hook[14] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    uint64_t hook_dest = (uint64_t)Aegis_IsStartPointValid_Hook;
    memcpy(jmp_hook + 6, &hook_dest, 8);
    memcpy(target_fn, jmp_hook, 14);

    __builtin___clear_cache((char*)target_fn, (char*)target_fn + 14);
    __builtin___clear_cache((char*)g_is_startpoint_valid_trampoline, (char*)g_is_startpoint_valid_trampoline + 28);

    g_is_startpoint_valid_hook_installed = 1;
    aegis_log("INFO", "✅ IsStartPointValid Detour Hook armed successfully!");
    return 0;
}

void aegis_fill_spawn_coords(void* rsp_frame) {
    double* coords = (double*)((uint8_t*)rsp_frame + 0x40);
    double bx = 0.0, by = 0.0, bz = 0.0;
    if (g_active_raid.active) {
        bx = g_active_raid.base_x;
        by = g_active_raid.base_y;
        bz = g_active_raid.base_z + 2500.0; /* 25m tactical airborne altitude */
    } else if (g_airborne_ingress_active) {
        bx = g_airborne_base_x;
        by = g_airborne_base_y;
        bz = g_airborne_base_z;
    }
    coords[0] = bx;
    coords[1] = by;
    coords[2] = bz;
    char log_buf[256];
    snprintf(log_buf, sizeof(log_buf),
             "🪂 [PalAegis] Tactical Airborne Spawn: injected coordinates (%.1f, %.1f, %.1f) into squad spawner",
             bx, by, bz);
    aegis_log("INFO", log_buf);
}

#if defined(__x86_64__)
__attribute__((naked))
void Aegis_SpawnLocation_Detour(void) {
    __asm__ volatile (
        /* Check if active raid OR airborne ingress is active */
        "cmpl $0, g_active_raid(%rip)\n\t"
        "jne 2f\n\t"
        "cmpl $0, g_airborne_ingress_active(%rip)\n\t"
        "je 1f\n\t"
        "2:\n\t"
        /* Aegis Fallback Path: preserve all caller-saved registers and align stack */
        "pushq %rax\n\t"
        "pushq %rcx\n\t"
        "pushq %rdx\n\t"
        "pushq %rsi\n\t"
        "pushq %rdi\n\t"
        "pushq %r8\n\t"
        "pushq %r9\n\t"
        "pushq %r10\n\t"
        "pushq %r11\n\t"
        "subq $8, %rsp\n\t"
        "leaq 80(%rsp), %rdi\n\t" /* pass the original caller's rsp */
        "call aegis_fill_spawn_coords\n\t"
        "addq $8, %rsp\n\t"
        "popq %r11\n\t"
        "popq %r10\n\t"
        "popq %r9\n\t"
        "popq %r8\n\t"
        "popq %rdi\n\t"
        "popq %rsi\n\t"
        "popq %rdx\n\t"
        "popq %rcx\n\t"
        "popq %rax\n\t"
        "movq g_spawn_location_resume_addr(%rip), %r10\n\t"
        "jmpq *%r10\n\t"
        /* Vanilla path: original instructions (16 bytes) */
        "1:\n\t"
        "movq %rax, %rdi\n\t"
        "movq g_base_camp_comp_addr(%rip), %r10\n\t"
        "callq *%r10\n\t"
        "movq %rax, %rbp\n\t"
        "movq g_spawn_location_vanilla_call2(%rip), %r10\n\t"
        "callq *%r10\n\t"
        "movq g_spawn_location_next_addr(%rip), %r10\n\t"
        "jmpq *%r10\n\t"
    );
}
#else
void Aegis_SpawnLocation_Detour(void) {}
#endif


static int install_spawn_location_hook(void) {
    if (g_spawn_location_hook_installed) return 0;
    void* target_fn = (void*)ADDR_SPAWN_LOCATION;
    if (!target_fn) {
        aegis_log("WARN", "⚠️ [PalAegis] SpawnLocation hook bypassed (target_fn is NULL).");
        return 0;
    }

    uintptr_t page_size = getpagesize();
    uintptr_t target_page = ((uintptr_t)target_fn) & ~(page_size - 1);
    if (mprotect((void*)target_page, page_size * 2, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        aegis_log("ERROR", "❌ mprotect on SpawnLocation page failed!");
        return -1;
    }

    /* 14-byte absolute JMP at target_fn + 2 NOPs */
    uint8_t jmp_hook[16];
    memset(jmp_hook, 0x90, sizeof(jmp_hook));
    uint8_t jmp_abs[14] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    uint64_t hook_addr = (uint64_t)Aegis_SpawnLocation_Detour;
    memcpy(&jmp_abs[6], &hook_addr, 8);
    memcpy(jmp_hook, jmp_abs, 14);

    memcpy(target_fn, jmp_hook, 16);

    __builtin___clear_cache((char*)target_fn, (char*)target_fn + 16);

    g_spawn_location_hook_installed = 1;
    aegis_log("INFO", "✅ SpawnLocation Detour Hook armed successfully!");
    return 0;
}


/* ========================================================================= */
/* --- Tactical Airborne Squad Members Injector Detour (0x074fc950) --- */
/* Injects 16 Grade 5 Lv.60 Hunter parameters into the squad spawner array. */
/* Dynamically allocates via Unreal Engine FMemory::Malloc (0x07810c20). */
/* ========================================================================= */
static uint8_t g_getsquadmembers_trampoline[64] __attribute__((aligned(4096)));
typedef int32_t (*fn_GetSquadMembers)(void* inc, void* out_members);
static fn_GetSquadMembers p_orig_GetSquadMembers = NULL;
static int g_getsquadmembers_hook_installed = 0;

int32_t Aegis_GetSquadMembers_Detour(void* inc, void* out_members) {
    int32_t ret = 0;
    if (p_orig_GetSquadMembers) {
        ret = p_orig_GetSquadMembers(inc, out_members);
    }

    if (g_active_raid.active && out_members && is_readable_memory(out_members, 16)) {
        int32_t orig_count = *(int32_t*)((uint8_t*)out_members + 0x08);
        char log_buf[256];
        snprintf(log_buf, sizeof(log_buf),
                 "🪂 [PalAegis] Squad Member Count: %d live members ready for airborne drop!", orig_count);
        aegis_log("INFO", log_buf);
    }

    return ret;
}

static int install_getsquadmembers_hook(void) {
    if (g_getsquadmembers_hook_installed) return 0;
    void* target_fn = (void*)ADDR_GET_SQUAD_MEMBERS;
    if (!target_fn) {
        aegis_log("WARN", "⚠️ [PalAegis] GetSquadMembers hook bypassed (target_fn is NULL).");
        return 0;
    }

    uintptr_t page_size = getpagesize();
    if (mprotect(g_getsquadmembers_trampoline, page_size, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        aegis_log("ERROR", "❌ mprotect on getsquadmembers trampoline failed!");
        return -1;
    }

    uintptr_t target_page = ((uintptr_t)target_fn) & ~(page_size - 1);
    if (mprotect((void*)target_page, page_size * 2, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        aegis_log("ERROR", "❌ mprotect on getsquadmembers target page failed!");
        return -1;
    }

    /* 1. Build trampoline: copy 17 original bytes */
    memcpy(g_getsquadmembers_trampoline, target_fn, 17);
    /* 2. Append 14-byte absolute JMP back to target_fn + 17 */
    uint8_t jmp_back[14] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    uint64_t ret_addr = (uint64_t)target_fn + 17;
    memcpy(&jmp_back[6], &ret_addr, 8);
    memcpy(g_getsquadmembers_trampoline + 17, jmp_back, 14);

    __builtin___clear_cache((char*)g_getsquadmembers_trampoline, (char*)g_getsquadmembers_trampoline + 32);
    p_orig_GetSquadMembers = (fn_GetSquadMembers)g_getsquadmembers_trampoline;

    /* 3. Patch target_fn: 14-byte absolute JMP to Aegis_GetSquadMembers_Detour + 3 NOPs */
    uint8_t patch[17];
    memset(patch, 0x90, sizeof(patch));
    uint8_t jmp_detour[14] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    uint64_t detour_addr = (uint64_t)Aegis_GetSquadMembers_Detour;
    memcpy(&jmp_detour[6], &detour_addr, 8);
    memcpy(patch, jmp_detour, 14);

    memcpy(target_fn, patch, 17);
    __builtin___clear_cache((char*)target_fn, (char*)target_fn + 17);

    g_getsquadmembers_hook_installed = 1;
    aegis_log("INFO", "✅ GetSquadMembers Detour Hook armed successfully!");
    return 0;
}


/* ========================================================================= */
/* --- Dynamic Base Camp Model Finder Detour (0x074edad0) --- */
/* Resolves BaseCampModel by GUID; guarantees non-null fallback during raid */
/* ========================================================================= */
static uint8_t g_find_bc_trampoline[64] __attribute__((aligned(4096)));
typedef void* (*fn_FindBaseCampModel)(void* world_ctx, const void* guid);
static fn_FindBaseCampModel p_orig_FindBaseCampModel = NULL;
static int g_find_bc_hook_installed = 0;

void* Aegis_FindBaseCampModel_Detour(void* world_ctx, const void* guid) {
    /* 1. Try native engine lookup first (only if guid is valid and non-zero) */
    if (guid && is_readable_memory(guid, 16) && p_orig_FindBaseCampModel) {
        const uint64_t* u = (const uint64_t*)guid;
        if (u[0] != 0 || u[1] != 0) {
            void* res = p_orig_FindBaseCampModel(world_ctx, guid);
            if (res && is_valid_ptr(res)) {
                return res;
            }
        }
    }

    /* 2. Fallback: if native returned NULL and raid is active, guarantee non-NULL BaseCampModel */
    if (g_active_raid.active && g_active_raid.base_camp_model) {
        void* res = g_active_raid.base_camp_model;
        if (is_valid_ptr(res)) {
            return res;
        }
    }

    return NULL;
}

static int install_find_base_camp_hook(void) {
    if (g_find_bc_hook_installed) return 0;
    void* target_fn = (void*)ADDR_FIND_BASE_CAMP_MODEL;
    if (!target_fn) {
        aegis_log("WARN", "⚠️ [PalAegis] FindBaseCampModel hook bypassed (target_fn is NULL).");
        return 0;
    }

    uintptr_t page_size = getpagesize();
    if (mprotect(g_find_bc_trampoline, page_size, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        aegis_log("ERROR", "❌ mprotect on find_bc trampoline failed!");
        return -1;
    }

    uintptr_t target_page = ((uintptr_t)target_fn) & ~(page_size - 1);
    if (mprotect((void*)target_page, page_size * 2, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        aegis_log("ERROR", "❌ mprotect on find_bc target page failed!");
        return -1;
    }

    /* 1. Build trampoline: copy 17 original bytes */
    memcpy(g_find_bc_trampoline, target_fn, 17);
    /* 2. Append 14-byte absolute JMP back to target_fn + 17 */
    uint8_t jmp_back[14] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    uint64_t ret_addr = (uint64_t)target_fn + 17;
    memcpy(&jmp_back[6], &ret_addr, 8);
    memcpy(g_find_bc_trampoline + 17, jmp_back, 14);

    __builtin___clear_cache((char*)g_find_bc_trampoline, (char*)g_find_bc_trampoline + 32);
    p_orig_FindBaseCampModel = (fn_FindBaseCampModel)g_find_bc_trampoline;

    /* 3. Patch target_fn: 14-byte absolute JMP to Aegis_FindBaseCampModel_Detour + 3 NOPs */
    uint8_t patch[17];
    memset(patch, 0x90, sizeof(patch));
    uint8_t jmp_detour[14] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    uint64_t detour_addr = (uint64_t)Aegis_FindBaseCampModel_Detour;
    memcpy(&jmp_detour[6], &detour_addr, 8);
    memcpy(patch, jmp_detour, 14);

    memcpy(target_fn, patch, 17);
    __builtin___clear_cache((char*)target_fn, (char*)target_fn + 17);

    g_find_bc_hook_installed = 1;
    aegis_log("INFO", "✅ FindBaseCampModel Detour Hook armed successfully!");
    return 0;
}

/* ========================================================================= */
/* --- BaseCamp Component Detour (0x074fecd0) --- */
/* Prevents crash when BaseCampModel->0x308 is not a valid interface provider */
/* ========================================================================= */
static uint8_t g_base_camp_comp_trampoline[64] __attribute__((aligned(4096)));
typedef void* (*fn_BaseCampComponent)(void* model);
static fn_BaseCampComponent p_orig_BaseCampComponent = NULL;
static int g_bc_comp_hook_installed = 0;

void* Aegis_BaseCampComponent_Detour(void* model) {
    if (!model || !is_valid_ptr(model) || !is_readable_memory(model, 0x310)) {
        return NULL;
    }
    void* rbx = *(void**)((uint8_t*)model + 0x308);
    if (!rbx || !is_valid_ptr(rbx) || !is_readable_memory(rbx, 0x20)) {
        return NULL;
    }
    uint8_t flags = *(uint8_t*)((uint8_t*)rbx + 0xb);
    if (flags & 0x60) {
        return NULL;
    }
    typedef void* (*GetClassFn_t)(void);
    GetClassFn_t get_cls = (GetClassFn_t)0x06c50a30ULL;
    void* expected_cls = get_cls();
    void* rbx_cls = *(void**)((uint8_t*)rbx + 0x10);
    if (rbx_cls == expected_cls) {
        return rbx;
    }
    /* Safe fallback: return NULL instead of invoking broken vtable[215] (*0x6b8) */
    return NULL;
}

static int install_base_camp_comp_hook(void) {
    if (g_bc_comp_hook_installed) return 0;
    void* target_fn = (void*)ADDR_BASE_CAMP_COMPONENT;
    if (!target_fn) {
        aegis_log("WARN", "⚠️ [PalAegis] BaseCampComponent hook bypassed (target_fn is NULL).");
        return 0;
    }

    uintptr_t page_size = getpagesize();
    if (mprotect(g_base_camp_comp_trampoline, page_size, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        aegis_log("ERROR", "❌ mprotect on base_camp_comp trampoline failed!");
        return -1;
    }

    uintptr_t target_page = ((uintptr_t)target_fn) & ~(page_size - 1);
    if (mprotect((void*)target_page, page_size * 2, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        aegis_log("ERROR", "❌ mprotect on base_camp_comp target page failed!");
        return -1;
    }

    /* 1. Build trampoline: copy 16 original bytes */
    memcpy(g_base_camp_comp_trampoline, target_fn, 16);
    /* 2. Append 14-byte absolute JMP back to target_fn + 16 (0x074fece0) */
    uint8_t jmp_back[14] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    uint64_t ret_addr = (uint64_t)target_fn + 16;
    memcpy(&jmp_back[6], &ret_addr, 8);
    memcpy(g_base_camp_comp_trampoline + 16, jmp_back, 14);

    __builtin___clear_cache((char*)g_base_camp_comp_trampoline, (char*)g_base_camp_comp_trampoline + 32);
    p_orig_BaseCampComponent = (fn_BaseCampComponent)g_base_camp_comp_trampoline;

    /* 3. Patch target_fn: 14-byte absolute JMP to Aegis_BaseCampComponent_Detour + 2 NOPs */
    uint8_t patch[16];
    memset(patch, 0x90, sizeof(patch));
    uint8_t jmp_detour[14] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    uint64_t detour_addr = (uint64_t)Aegis_BaseCampComponent_Detour;
    memcpy(&jmp_detour[6], &detour_addr, 8);
    memcpy(patch, jmp_detour, 14);

    memcpy(target_fn, patch, 16);
    __builtin___clear_cache((char*)target_fn, (char*)target_fn + 16);

    g_bc_comp_hook_installed = 1;
    aegis_log("INFO", "✅ BaseCampComponent Detour Hook armed successfully! (0x074fecd0 -> Aegis_BaseCampComponent_Detour)");
    return 0;
}

/* Tactical Hardcore Raid Force Dispatcher */
__attribute__((visibility("default")))
int Aegis_ForceTriggerRaid(void* mgr, const void* base_guid, void* obs, void* model_override) {
    (void)model_override;
    if (!mgr || !base_guid) {
        aegis_log("ERROR", "[PalAegis] On-demand raid rejected: manager or BaseGUID is missing.");
        return 0;
    }

    uint8_t requested_base_guid[16];
    if (!raid_safe_copy(requested_base_guid, base_guid, sizeof(requested_base_guid))) {
        aegis_log("ERROR", "[PalAegis] On-demand raid rejected: BaseGUID is unreadable.");
        return 0;
    }

    AegisRaidState pending;
    int target_index = find_nightmare_base_by_raw_guid(requested_base_guid);
    if (target_index < 0) {
        aegis_log("ERROR", "[PalAegis] On-demand raid rejected: BaseGUID is absent from the fresh score snapshot.");
        return 0;
    }
    void* live_obs = resolve_exact_raid_observer(
        mgr, requested_base_guid, g_nightmare_bases[target_index].guild_guid);
    if (!live_obs || (obs && obs != live_obs) ||
        !build_exact_pending_raid(mgr, requested_base_guid, live_obs, &pending)) {
        aegis_log("ERROR", "[PalAegis] On-demand raid rejected: exact observer/model identity is unresolved.");
        return 0;
    }
    obs = live_obs;

    char req_log[256];
    snprintf(req_log, sizeof(req_log),
             "🚀 [PalAegis] Dispatching native raid request! Base: (%.1f, %.1f, %.1f), Obs=%p, Model=%p",
             pending.base_x, pending.base_y, pending.base_z, obs, pending.base_camp_model);
    aegis_log("INFO", req_log);
    enqueue_raid_lifecycle(AEGIS_EVT_RAID_REQUESTED, &pending, 0);

    if (!(AEGIS_NATIVE_RAID_REQUEST_VERIFIED &&
          AEGIS_RAID_INCIDENT_BASE_LINK_VERIFIED &&
          AEGIS_RAID_HOOK_CONTRACT_VERIFIED)) {
        aegis_log("WARN", "[PalAegis] On-demand raid request held fail-closed: native request ABI or incident BaseGUID link is unverified.");
        return 0;
    }

    stage_pending_raid(mgr, &pending);
    RequestIncidentInvaderEnemyNative_t request =
        (RequestIncidentInvaderEnemyNative_t)ADDR_REQUEST_INCIDENT_INVADER_ENEMY_NATIVE;
    int opaque_status = request(mgr, requested_base_guid, obs);

    char message[192];
    snprintf(message, sizeof(message),
             "🎯 [PalAegis] Native raid request dispatched! RequestStatus=%d",
             opaque_status);
    aegis_log("INFO", message);
    enqueue_raid_lifecycle(AEGIS_EVT_RAID_REQUEST_RETURNED, &pending, 0);
    /* The native return remains opaque. Exact SetupIncident map linkage, not
     * this value, decides whether enhancement becomes active. */
    (void)opaque_status;
    return 0;
}

int Aegis_InvaderSetupIncident_ObservationHook(void* mgr, const void* base_guid, void* observer) {
    AegisIsolatedRaidObservation* observation = &g_isolated_raid_observation;
    uint8_t guid[16] = {0};
    int guid_readable = raid_safe_copy(guid, base_guid, sizeof(guid));
    int matches = observation->active && mgr == observation->manager && guid_readable &&
        memcmp(guid, observation->raid.base_guid, sizeof(guid)) == 0;
    AegisRaidState exact_pending;
    int enhancement_candidate = guid_readable &&
        g_raid_enhancement_verified &&
        AEGIS_RAID_GUID_ADAPTER_VERIFIED &&
        AEGIS_RAID_INCIDENT_BASE_LINK_VERIFIED &&
        AEGIS_RAID_HOOK_CONTRACT_VERIFIED &&
        build_exact_pending_raid(mgr, guid, observer, &exact_pending);
    if (enhancement_candidate) {
        stage_pending_raid(mgr, &exact_pending);
        enqueue_raid_observation(AEGIS_EVT_RAID_SETUP_ENTERED, &exact_pending,
                                 "exact_target=1 action=stage_pending");
    }
    if (matches) {
        observation->setup_enter_count++;
        char details[192];
        snprintf(details, sizeof(details),
                 "observer=%p observer_matches=%d setup_enter=%u setup_return=%u",
                 observer, observer == observation->raid.observer_ptr,
                 observation->setup_enter_count, observation->setup_return_count);
        enqueue_raid_observation(AEGIS_EVT_RAID_SETUP_ENTERED, &observation->raid, details);
        observe_isolated_raid_pending_state(mgr, "setup_enter", 1);
    }

    int result = g_orig_invader_setup_incident
        ? g_orig_invader_setup_incident(mgr, base_guid, observer) : 0;

    if (enhancement_candidate) {
        int activated = activate_exact_pending_raid(mgr, guid, observer);
        enqueue_raid_observation(AEGIS_EVT_RAID_SETUP_RETURNED, &exact_pending,
                                 activated
                                     ? "exact_target=1 incident_link=verified enhancement=active"
                                     : "exact_target=1 incident_link=unresolved enhancement=inactive");
    }

    if (matches) {
        observation->setup_return_count++;
        char details[192];
        snprintf(details, sizeof(details),
                 "opaque_result=%d setup_enter=%u setup_return=%u",
                 result, observation->setup_enter_count, observation->setup_return_count);
        enqueue_raid_observation(AEGIS_EVT_RAID_SETUP_RETURNED, &observation->raid, details);
        observe_isolated_raid_pending_state(mgr, "setup_return", 1);
    }
    return result;
}

static int install_invader_setup_observation_hook(void) {
    if (g_invader_setup_hook_installed) return 0;
    void* target_fn = (void*)ADDR_INVADER_SETUP_INCIDENT;
    if (!target_fn) {
        aegis_log("WARN", "⚠️ [PalAegis] SetupIncident hook bypassed (target_fn is NULL).");
        return 0;
    }
    static const uint8_t expected[26] = {
        0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41,
        0x54, 0x53, 0x48, 0x81, 0xec, 0xe8, 0x00, 0x00,
        0x00, 0x49, 0x89, 0xd4, 0x48, 0x89, 0xf5, 0x48,
        0x89, 0xfb,
    };
    if (memcmp(target_fn, expected, sizeof(expected)) != 0) {
        aegis_log("ERROR", "[PalAegis] SetupIncident prologue mismatch; observation hook not installed.");
        return -1;
    }

    uintptr_t page_size = (uintptr_t)getpagesize();
    uintptr_t target_page = (uintptr_t)target_fn & ~(page_size - 1);
    uintptr_t trampoline_page = (uintptr_t)g_invader_setup_trampoline & ~(page_size - 1);
    if (mprotect((void*)target_page, page_size * 2, PROT_READ | PROT_WRITE | PROT_EXEC) != 0 ||
        mprotect((void*)trampoline_page, page_size, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        aegis_log("ERROR", "[PalAegis] SetupIncident observation hook mprotect failed.");
        return -1;
    }

    memcpy(g_invader_setup_trampoline, target_fn, sizeof(expected));
    uint8_t jump_back[14] = {0xff, 0x25, 0x00, 0x00, 0x00, 0x00};
    uint64_t resume = (uint64_t)target_fn + sizeof(expected);
    memcpy(jump_back + 6, &resume, sizeof(resume));
    memcpy(g_invader_setup_trampoline + sizeof(expected), jump_back, sizeof(jump_back));
    __builtin___clear_cache((char*)g_invader_setup_trampoline,
                            (char*)g_invader_setup_trampoline + sizeof(expected) + sizeof(jump_back));
    g_orig_invader_setup_incident = (InvaderSetupIncident_t)g_invader_setup_trampoline;

    uint8_t patch[26];
    memset(patch, 0x90, sizeof(patch));
    uint8_t jump_hook[14] = {0xff, 0x25, 0x00, 0x00, 0x00, 0x00};
    uint64_t hook = (uint64_t)Aegis_InvaderSetupIncident_ObservationHook;
    memcpy(jump_hook + 6, &hook, sizeof(hook));
    memcpy(patch, jump_hook, sizeof(jump_hook));
    memcpy(target_fn, patch, sizeof(patch));
    __builtin___clear_cache((char*)target_fn, (char*)target_fn + sizeof(patch));
    g_invader_setup_hook_installed = 1;
    aegis_log("INFO", "[PalAegis] Exact SetupIncident observation/enhancement hook armed.");
    return 0;
}

void Aegis_InvaderRequestCleanup_ObservationHook(void* request, void* compare_object) {
    AegisIsolatedRaidObservation* observation = &g_isolated_raid_observation;
    void* pending = NULL;
    if (observation->active && observation->manager && request &&
        raid_safe_copy(&pending, (uint8_t*)observation->manager + 0x2a8, sizeof(pending)) &&
        pending == request) {
        uintptr_t caller = (uintptr_t)__builtin_return_address(0);
        uint8_t pending_flag = 0xff;
        uint32_t compare_08 = 0;
        uint32_t compare_34 = 0;
        int flag_readable = raid_safe_copy(&pending_flag, (uint8_t*)request + 0x120,
                                           sizeof(pending_flag));
        int compare_branch = caller == 0x072b3805ULL;
        int compare_readable = compare_branch && compare_object &&
            raid_safe_copy(&compare_08, (uint8_t*)compare_object + 0x08, sizeof(compare_08)) &&
            raid_safe_copy(&compare_34, (uint8_t*)compare_object + 0x34, sizeof(compare_34));
        char details[256];
        snprintf(details, sizeof(details),
                 "caller=0x%llx compare_branch=%d pending=%p pending_flag=%d compare_object=%p compare_readable=%d compare_08=%u compare_34=%u equal=%d",
                 (unsigned long long)caller, compare_branch, request,
                 flag_readable ? (int)pending_flag : -1, compare_object,
                 compare_readable, compare_readable ? compare_08 : 0,
                 compare_readable ? compare_34 : 0,
                 compare_readable && compare_08 == compare_34);
        enqueue_raid_observation(AEGIS_EVT_RAID_REQUEST_CLEANUP_OBSERVED,
                                 &observation->raid, details);
    }
    if (g_orig_invader_request_cleanup) g_orig_invader_request_cleanup(request);
}

static void observe_invader_startpoint_lifecycle(uint32_t event_type, void* actor,
                                                  void* manager_before, void* manager_after,
                                                  const AegisSparseMapStats* before,
                                                  const AegisSparseMapStats* after,
                                                  int before_valid, int after_valid,
                                                  const AegisStartPointPayload* payload) {
    uintptr_t actor_vtable = 0;
    raid_safe_copy(&actor_vtable, actor, sizeof(actor_vtable));
    char key[37] = "unavailable";
    if (payload && payload->valid) format_guid_bytes(payload->key, key);
    char details[256];
    snprintf(details, sizeof(details),
             "actor=%p vt=%llx mb=%p ma=%p same=%d b=%d:%u/%u a=%d:%u/%u p=%d s=%u key=%s pos=%.6g,%.6g,%.6g f=%u",
             actor, (unsigned long long)actor_vtable, manager_before, manager_after,
             manager_before && manager_before == manager_after,
             before_valid, before_valid ? before->slots : 0,
             before_valid ? before->live : 0,
             after_valid, after_valid ? after->slots : 0,
             after_valid ? after->live : 0,
             payload && payload->valid, payload && payload->valid ? payload->slot : 0,
             key, payload && payload->valid ? payload->position[0] : 0.0,
             payload && payload->valid ? payload->position[1] : 0.0,
             payload && payload->valid ? payload->position[2] : 0.0,
             payload && payload->valid ? payload->flag : 0);
    enqueue_raid_observation(event_type, &g_isolated_raid_observation.raid, details);
}

void Aegis_InvaderStartPoint_Register_ObservationHook(void* actor) {
    void* manager_before = actor && g_get_invader_manager_for_startpoint
        ? g_get_invader_manager_for_startpoint(actor) : NULL;
    AegisSparseMapStats before = {0};
    int before_valid = manager_before &&
        raid_sparse_map_stats((uint8_t*)manager_before + 0x130, &before);
    if (g_orig_invader_startpoint_register) g_orig_invader_startpoint_register(actor);
    void* manager_after = actor && g_get_invader_manager_for_startpoint
        ? g_get_invader_manager_for_startpoint(actor) : NULL;
    AegisSparseMapStats after = {0};
    int after_valid = manager_after &&
        raid_sparse_map_stats((uint8_t*)manager_after + 0x130, &after);
    AegisStartPointPayload payload = {0};
    if (manager_after) read_startpoint_payload(manager_after, actor, &payload);
    if (after_valid) {
        g_isolated_startpoint_manager = manager_after;
        g_isolated_startpoint_live = after.live;
        g_isolated_startpoint_changed_ms = get_monotonic_time_ms();
    }
    observe_invader_startpoint_lifecycle(AEGIS_EVT_RAID_STARTPOINT_REGISTERED_OBSERVED,
                                         actor, manager_before, manager_after,
                                         &before, &after, before_valid, after_valid,
                                         &payload);
}

void Aegis_InvaderStartPoint_Remove_ObservationHook(void* actor) {
    void* manager_before = actor && g_get_invader_manager_for_startpoint
        ? g_get_invader_manager_for_startpoint(actor) : NULL;
    AegisSparseMapStats before = {0};
    int before_valid = manager_before &&
        raid_sparse_map_stats((uint8_t*)manager_before + 0x130, &before);
    AegisStartPointPayload payload = {0};
    if (manager_before) read_startpoint_payload(manager_before, actor, &payload);
    if (g_orig_invader_startpoint_remove) g_orig_invader_startpoint_remove(actor);
    void* manager_after = actor && g_get_invader_manager_for_startpoint
        ? g_get_invader_manager_for_startpoint(actor) : NULL;
    AegisSparseMapStats after = {0};
    int after_valid = manager_after &&
        raid_sparse_map_stats((uint8_t*)manager_after + 0x130, &after);
    if (after_valid) {
        g_isolated_startpoint_manager = manager_after;
        g_isolated_startpoint_live = after.live;
        g_isolated_startpoint_changed_ms = get_monotonic_time_ms();
    }
    observe_invader_startpoint_lifecycle(AEGIS_EVT_RAID_STARTPOINT_REMOVED_OBSERVED,
                                         actor, manager_before, manager_after,
                                         &before, &after, before_valid, after_valid,
                                         &payload);
}

static int install_invader_startpoint_observation_hooks(void) {
    if (g_invader_startpoint_hooks_installed) return 0;
    uintptr_t* register_slot = (uintptr_t*)(VTABLE_APAL_INVADER_STARTPOINT + 0x398);
    uintptr_t* remove_slot = (uintptr_t*)(VTABLE_APAL_INVADER_STARTPOINT + 0x3a0);
    uintptr_t register_target = 0;
    uintptr_t remove_target = 0;
    if (!raid_safe_copy(&register_target, register_slot, sizeof(register_target)) ||
        !raid_safe_copy(&remove_target, remove_slot, sizeof(remove_target)) ||
        register_target != ADDR_INVADER_STARTPOINT_REGISTER ||
        remove_target != ADDR_INVADER_STARTPOINT_REMOVE) {
        aegis_log("ERROR", "[PalAegis] APalInvaderStartPoint lifecycle vtable mismatch; observation hooks not installed.");
        return -1;
    }
    uintptr_t page_size = (uintptr_t)getpagesize();
    uintptr_t page = (uintptr_t)register_slot & ~(page_size - 1);
    if (mprotect((void*)page, page_size, PROT_READ | PROT_WRITE) != 0) {
        aegis_log("ERROR", "[PalAegis] APalInvaderStartPoint vtable mprotect failed.");
        return -1;
    }
    g_orig_invader_startpoint_register = (InvaderStartPointLifecycle_t)register_target;
    g_orig_invader_startpoint_remove = (InvaderStartPointLifecycle_t)remove_target;
    __atomic_store_n(register_slot,
                     (uintptr_t)Aegis_InvaderStartPoint_Register_ObservationHook,
                     __ATOMIC_RELEASE);
    __atomic_store_n(remove_slot,
                     (uintptr_t)Aegis_InvaderStartPoint_Remove_ObservationHook,
                     __ATOMIC_RELEASE);
    g_invader_startpoint_hooks_installed = 1;
    aegis_log("INFO", "[PalAegis] Isolated APalInvaderStartPoint lifecycle observation hooks armed.");
    return 0;
}

uint8_t Aegis_InvaderPathRequest_ObservationHook(void* context, const double* start,
                                                 const double* end, void* delegate,
                                                 void* option_a, void* option_b) {
    double start_copy[3] = {0};
    double end_copy[3] = {0};
    void* pending = NULL;
    uint8_t pending_flag = 0xff;
    int exact_pending_context = g_isolated_observation_mode &&
        g_isolated_raid_observation.active &&
        g_isolated_raid_observation.manager &&
        g_isolated_raid_observation.request_ptr == context &&
        raid_safe_copy(&pending,
                       (uint8_t*)g_isolated_raid_observation.manager + 0x2a8,
                       sizeof(pending)) &&
        pending == context &&
        raid_safe_copy(&pending_flag, (uint8_t*)context + 0x120,
                       sizeof(pending_flag));
    int start_readable = exact_pending_context && start &&
        raid_safe_copy(start_copy, start, sizeof(start_copy));
    int end_readable = exact_pending_context && end &&
        raid_safe_copy(end_copy, end, sizeof(end_copy));
    uint8_t result = g_orig_invader_path_request
        ? g_orig_invader_path_request(context, start, end, delegate, option_a, option_b) : 0;
    if (exact_pending_context) {
        char path_details[256];
        char option_details[256];
        snprintf(path_details, sizeof(path_details),
                 "part=path context=%p exact_pending=1 flag=%u start_ok=%d start=%.6g,%.6g,%.6g end_ok=%d end=%.6g,%.6g,%.6g returned_al=%u",
                 context, (unsigned)pending_flag, start_readable,
                 start_copy[0], start_copy[1], start_copy[2],
                 end_readable, end_copy[0], end_copy[1], end_copy[2],
                 (unsigned)result);
        snprintf(option_details, sizeof(option_details),
                 "part=options context=%p delegate=%p option_a=%p option_b=%p",
                 context, delegate, option_a, option_b);
        enqueue_raid_observation(AEGIS_EVT_RAID_PATH_REQUEST_SUBMITTED_OBSERVED,
                                 &g_isolated_raid_observation.raid, path_details);
        enqueue_raid_observation(AEGIS_EVT_RAID_PATH_REQUEST_SUBMITTED_OBSERVED,
                                 &g_isolated_raid_observation.raid, option_details);
    }
    return result;
}

static int observe_invader_path_callback(void* delegate, uint32_t result_code,
                                          const void* shared_path,
                                          uint32_t* outstanding_before,
                                          void** request_out, void** path_out,
                                          int* flag_readable_out,
                                          uint8_t* path_flag_out,
                                          AegisRaidState* raid_snapshot_out) {
    AegisIsolatedRaidObservation* observation = &g_isolated_raid_observation;
    void* request = NULL;
    void* pending = NULL;
    void* path = NULL;
    uint32_t outstanding = 0;
    uint8_t path_flag = 0xff;
    int matches = g_isolated_observation_mode && observation->active &&
        observation->manager && delegate &&
        raid_safe_copy(&request, (uint8_t*)delegate + 0x20, sizeof(request)) &&
        request &&
        raid_safe_copy(&pending, (uint8_t*)observation->manager + 0x2a8,
                       sizeof(pending)) &&
        pending == request &&
        observation->request_ptr == request &&
        raid_safe_copy(&outstanding, (uint8_t*)request + 0x108,
                       sizeof(outstanding));
    if (!matches) return 0;
    if (shared_path) raid_safe_copy(&path, shared_path, sizeof(path));
    int flag_readable = path &&
        raid_safe_copy(&path_flag, (uint8_t*)path + 0x98, sizeof(path_flag));
    if (outstanding_before) *outstanding_before = outstanding;
    if (request_out) *request_out = request;
    if (path_out) *path_out = path;
    if (flag_readable_out) *flag_readable_out = flag_readable;
    if (path_flag_out) *path_flag_out = path_flag;
    if (raid_snapshot_out) *raid_snapshot_out = observation->raid;
    (void)result_code;
    return 1;
}

static void enqueue_invader_path_callback_observation(
        const char* entry, void* request, uint32_t result_code,
        const void* shared_path, void* path, int flag_readable,
        uint8_t path_flag, uint32_t outstanding_before,
        int outstanding_after_readable, uint32_t outstanding_after,
        int safe_return_valid, uint8_t safe_return,
        const AegisRaidState* raid_snapshot) {
    char details[256];
    snprintf(details, sizeof(details),
             "entry=%s request=%p code=%u shared=%p path=%p flag_ok=%d flag=%d outstanding_before=%u after_ok=%d outstanding_after=%u safe_return=%d:%u",
             entry, request, result_code, shared_path, path, flag_readable,
             flag_readable ? (int)path_flag : -1, outstanding_before,
             outstanding_after_readable, outstanding_after,
             safe_return_valid, (unsigned)safe_return);
    enqueue_raid_observation(AEGIS_EVT_RAID_PATH_CALLBACK_OBSERVED,
                             raid_snapshot, details);
}

void Aegis_InvaderPathDelegate_Execute_ObservationHook(
        void* delegate, void* unused, uint32_t result_code,
        const void* shared_path) {
    uint32_t outstanding_before = 0;
    void* request = NULL;
    void* path = NULL;
    int flag_readable = 0;
    uint8_t path_flag = 0xff;
    AegisRaidState raid_snapshot;
    memset(&raid_snapshot, 0, sizeof(raid_snapshot));
    int matches = observe_invader_path_callback(
        delegate, result_code, shared_path, &outstanding_before, &request,
        &path, &flag_readable, &path_flag, &raid_snapshot);
    if (g_orig_invader_path_delegate_execute) {
        g_orig_invader_path_delegate_execute(
            delegate, unused, result_code, shared_path);
    }
    if (matches) {
        uint32_t outstanding_after = 0;
        int after_readable = raid_safe_copy(
            &outstanding_after, (uint8_t*)request + 0x108,
            sizeof(outstanding_after));
        enqueue_invader_path_callback_observation(
            "execute", request, result_code, shared_path, path, flag_readable,
            path_flag, outstanding_before, after_readable, outstanding_after,
            0, 0, &raid_snapshot);
    }
}

uint8_t Aegis_InvaderPathDelegate_ExecuteSafe_ObservationHook(
        void* delegate, void* unused, uint32_t result_code,
        const void* shared_path) {
    uint32_t outstanding_before = 0;
    void* request = NULL;
    void* path = NULL;
    int flag_readable = 0;
    uint8_t path_flag = 0xff;
    AegisRaidState raid_snapshot;
    memset(&raid_snapshot, 0, sizeof(raid_snapshot));
    int matches = observe_invader_path_callback(
        delegate, result_code, shared_path, &outstanding_before, &request,
        &path, &flag_readable, &path_flag, &raid_snapshot);
    uint8_t safe_return = g_orig_invader_path_delegate_execute_safe
        ? g_orig_invader_path_delegate_execute_safe(
            delegate, unused, result_code, shared_path) : 0;
    if (matches) {
        uint32_t outstanding_after = 0;
        int after_readable = raid_safe_copy(
            &outstanding_after, (uint8_t*)request + 0x108,
            sizeof(outstanding_after));
        enqueue_invader_path_callback_observation(
            "execute_safe", request, result_code, shared_path, path,
            flag_readable, path_flag, outstanding_before, after_readable,
            outstanding_after, 1, safe_return, &raid_snapshot);
    }
    return safe_return;
}

static int install_invader_path_delegate_observation_hooks(void) {
    if (g_invader_path_delegate_hooks_installed) return 0;
    uintptr_t* execute_slot = (uintptr_t*)(VTABLE_INVADER_PATH_DELEGATE + 0x50);
    uintptr_t* safe_slot = (uintptr_t*)(VTABLE_INVADER_PATH_DELEGATE + 0x58);
    uintptr_t execute_target = 0;
    uintptr_t safe_target = 0;
    if (!raid_safe_copy(&execute_target, execute_slot, sizeof(execute_target)) ||
        !raid_safe_copy(&safe_target, safe_slot, sizeof(safe_target)) ||
        execute_target != ADDR_INVADER_PATH_DELEGATE_EXECUTE ||
        safe_target != ADDR_INVADER_PATH_DELEGATE_EXECUTE_SAFE) {
        aegis_log("ERROR", "[PalAegis] Invader path delegate vtable mismatch; observation hooks not installed.");
        return -1;
    }
    uintptr_t page_size = (uintptr_t)getpagesize();
    uintptr_t page = (uintptr_t)execute_slot & ~(page_size - 1);
    if (mprotect((void*)page, page_size, PROT_READ | PROT_WRITE) != 0) {
        aegis_log("ERROR", "[PalAegis] Invader path delegate vtable mprotect failed.");
        return -1;
    }
    g_orig_invader_path_delegate_execute =
        (InvaderPathDelegateExecute_t)execute_target;
    g_orig_invader_path_delegate_execute_safe =
        (InvaderPathDelegateExecuteSafe_t)safe_target;
    __atomic_store_n(execute_slot,
                     (uintptr_t)Aegis_InvaderPathDelegate_Execute_ObservationHook,
                     __ATOMIC_RELEASE);
    __atomic_store_n(safe_slot,
                     (uintptr_t)Aegis_InvaderPathDelegate_ExecuteSafe_ObservationHook,
                     __ATOMIC_RELEASE);
    g_invader_path_delegate_hooks_installed = 1;
    aegis_log("INFO", "[PalAegis] Isolated invader path delegate observation hooks armed.");
    return 0;
}

static int install_invader_path_request_observation_hook(void) {
    if (g_invader_path_request_hook_installed) return 0;
    void* target_fn = (void*)ADDR_INVADER_PATH_REQUEST;
    const uint8_t expected[17] = {
        0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54,
        0x53, 0x48, 0x81, 0xec, 0xd8, 0x01, 0x00, 0x00,
    };
    if (memcmp(target_fn, expected, sizeof(expected)) != 0) {
        aegis_log("ERROR", "[PalAegis] Path request prologue mismatch; observation hook not installed.");
        return -1;
    }
    uintptr_t page_size = (uintptr_t)getpagesize();
    uintptr_t target_page = (uintptr_t)target_fn & ~(page_size - 1);
    uintptr_t trampoline_page = (uintptr_t)g_invader_path_request_trampoline & ~(page_size - 1);
    if (mprotect((void*)target_page, page_size * 2, PROT_READ | PROT_WRITE | PROT_EXEC) != 0 ||
        mprotect((void*)trampoline_page, page_size, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        return -1;
    }
    memcpy(g_invader_path_request_trampoline, target_fn, sizeof(expected));
    uint8_t jump_back[14] = {0xff, 0x25, 0, 0, 0, 0};
    uint64_t resume = (uint64_t)target_fn + sizeof(expected);
    memcpy(jump_back + 6, &resume, sizeof(resume));
    memcpy(g_invader_path_request_trampoline + sizeof(expected), jump_back, sizeof(jump_back));
    __builtin___clear_cache((char*)g_invader_path_request_trampoline,
                            (char*)g_invader_path_request_trampoline + sizeof(expected) + sizeof(jump_back));
    g_orig_invader_path_request = (InvaderPathRequest_t)g_invader_path_request_trampoline;
    uint8_t patch[17];
    memset(patch, 0x90, sizeof(patch));
    uint8_t jump_hook[14] = {0xff, 0x25, 0, 0, 0, 0};
    uint64_t hook = (uint64_t)Aegis_InvaderPathRequest_ObservationHook;
    memcpy(jump_hook + 6, &hook, sizeof(hook));
    memcpy(patch, jump_hook, sizeof(jump_hook));
    memcpy(target_fn, patch, sizeof(patch));
    __builtin___clear_cache((char*)target_fn, (char*)target_fn + sizeof(patch));
    g_invader_path_request_hook_installed = 1;
    aegis_log("INFO", "[PalAegis] Isolated path request observation hook armed.");
    return 0;
}

#if defined(__x86_64__)
__attribute__((naked))
void Aegis_InvaderRequestCleanup_ObservationEntry(void) {
    __asm__ volatile(
        "movq %rax, %rsi\n\t"
        "jmp Aegis_InvaderRequestCleanup_ObservationHook\n\t");
}
#else
void Aegis_InvaderRequestCleanup_ObservationEntry(void) {
    Aegis_InvaderRequestCleanup_ObservationHook(NULL, NULL);
}
#endif

static int install_invader_request_cleanup_observation_hook(void) {
    if (g_invader_request_cleanup_hook_installed) return 0;
    void* target_fn = (void*)ADDR_INVADER_REQUEST_CLEANUP;
    static const uint8_t expected[20] = {
        0x55, 0x41, 0x57, 0x41, 0x56, 0x53, 0x50, 0x49,
        0x89, 0xff, 0xc7, 0x87, 0xa0, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
    };
    if (memcmp(target_fn, expected, sizeof(expected)) != 0) {
        aegis_log("ERROR", "[PalAegis] Request cleanup prologue mismatch; observation hook not installed.");
        return -1;
    }

    uintptr_t page_size = (uintptr_t)getpagesize();
    uintptr_t target_page = (uintptr_t)target_fn & ~(page_size - 1);
    uintptr_t trampoline_page = (uintptr_t)g_invader_request_cleanup_trampoline & ~(page_size - 1);
    if (mprotect((void*)target_page, page_size * 2, PROT_READ | PROT_WRITE | PROT_EXEC) != 0 ||
        mprotect((void*)trampoline_page, page_size, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        aegis_log("ERROR", "[PalAegis] Request cleanup observation hook mprotect failed.");
        return -1;
    }

    memcpy(g_invader_request_cleanup_trampoline, target_fn, sizeof(expected));
    uint8_t jump_back[14] = {0xff, 0x25, 0x00, 0x00, 0x00, 0x00};
    uint64_t resume = (uint64_t)target_fn + sizeof(expected);
    memcpy(jump_back + 6, &resume, sizeof(resume));
    memcpy(g_invader_request_cleanup_trampoline + sizeof(expected), jump_back, sizeof(jump_back));
    __builtin___clear_cache((char*)g_invader_request_cleanup_trampoline,
                            (char*)g_invader_request_cleanup_trampoline + sizeof(expected) + sizeof(jump_back));
    g_orig_invader_request_cleanup = (InvaderRequestCleanup_t)g_invader_request_cleanup_trampoline;

    uint8_t patch[20];
    memset(patch, 0x90, sizeof(patch));
    uint8_t jump_hook[14] = {0xff, 0x25, 0x00, 0x00, 0x00, 0x00};
    uint64_t hook = (uint64_t)Aegis_InvaderRequestCleanup_ObservationEntry;
    memcpy(jump_hook + 6, &hook, sizeof(hook));
    memcpy(patch, jump_hook, sizeof(jump_hook));
    memcpy(target_fn, patch, sizeof(patch));
    __builtin___clear_cache((char*)target_fn, (char*)target_fn + sizeof(patch));
    g_invader_request_cleanup_hook_installed = 1;
    aegis_log("INFO", "[PalAegis] Isolated request cleanup observation hook armed.");
    return 0;
}

void Aegis_InvaderPathFindComplete_Hook(void* mgr, uint32_t bSuccess, void* param) {
    char log_buf[256];
    snprintf(log_buf, sizeof(log_buf), "🎯 [PalAegis] InvaderPathFindComplete Hook called! mgr=%p, bSuccess=%u, param=%p",
             mgr, bSuccess, param);
    aegis_log("INFO", log_buf);

    if (g_isolated_observation_mode && g_isolated_raid_observation.active &&
        mgr == g_isolated_raid_observation.manager) {
        uint32_t observed_count = 0;
        void* observed_data = NULL;
        void* pending = NULL;
        uint8_t pending_flag = 0xff;
        int result_readable = param &&
            raid_safe_copy(&observed_data, (uint8_t*)param + 0x20, sizeof(observed_data)) &&
            raid_safe_copy(&observed_count, (uint8_t*)param + 0x28, sizeof(observed_count));
        int pending_readable = raid_safe_copy(
            &pending, (uint8_t*)mgr + 0x2a8, sizeof(pending));
        int pending_flag_readable = pending && raid_safe_copy(
            &pending_flag, (uint8_t*)pending + 0x120, sizeof(pending_flag));
        AegisSparseMapStats startpoints = {0};
        int startpoints_valid = raid_sparse_map_stats(
            (uint8_t*)mgr + 0x130, &startpoints);
        char details[256];
        snprintf(details, sizeof(details),
                 "success=%u result_readable=%d count=%u data=%p pending=%p pending_readable=%d pending_flag=%d startpoints_valid=%d startpoint_slots=%u startpoint_live=%u",
                 bSuccess, result_readable, result_readable ? observed_count : 0,
                 result_readable ? observed_data : NULL, pending, pending_readable,
                 pending_flag_readable ? (int)pending_flag : -1,
                 startpoints_valid, startpoints_valid ? startpoints.slots : 0,
                 startpoints_valid ? startpoints.live : 0);
        enqueue_raid_observation(AEGIS_EVT_RAID_PATHFIND_COMPLETE_OBSERVED,
                                 &g_isolated_raid_observation.raid, details);
        observe_isolated_raid_pending_state(mgr, "pathfind_complete", 1);
    }

    uint32_t count = 0;
    void* data_ptr = NULL;
    if (param && is_valid_ptr(param) && is_readable_memory(param, 0x30)) {
        raid_safe_copy(&data_ptr, (uint8_t*)param + 0x20, sizeof(data_ptr));
        raid_safe_copy(&count, (uint8_t*)param + 0x28, sizeof(count));
        snprintf(log_buf, sizeof(log_buf), "🔍 [PalAegis] PathFind Result param: count=%u, data_ptr=%p", count, data_ptr);
        aegis_log("INFO", log_buf);
    }

    /* Observation only: vanilla handles both success and failure exactly once. */
    if (g_orig_invader_pathfind_complete) {
        g_orig_invader_pathfind_complete(mgr, bSuccess, param);
    }
}

static int install_invader_pathfind_hook(void) {
    if (g_invader_pathfind_hook_installed) return 0;
    void* target_fn = (void*)ADDR_INVADER_PATHFIND_COMPLETE;
    if (!target_fn) {
        aegis_log("WARN", "⚠️ [PalAegis] InvaderPathFindComplete hook bypassed (target_fn is NULL).");
        return 0;
    }

    uint8_t expected[17] = {
        0x55, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x53, 0x48, 0x81, 0xec, 0xc8, 0x00, 0x00, 0x00
    };
    if (memcmp(target_fn, expected, 17) != 0) {
        aegis_log("ERROR", "❌ UPalInvaderManager::PathFindComplete prologue mismatch! Aborting hook.");
        return -1;
    }

    uintptr_t page_size = getpagesize();
    uintptr_t target_page = ((uintptr_t)target_fn) & ~(page_size - 1);
    if (mprotect((void*)target_page, page_size * 2, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        aegis_log("ERROR", "❌ mprotect on PathFindComplete page failed!");
        return -1;
    }

    uintptr_t tramp_page = ((uintptr_t)g_invader_pathfind_trampoline) & ~(page_size - 1);
    if (mprotect((void*)tramp_page, page_size, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        aegis_log("ERROR", "❌ mprotect on pathfind trampoline page failed!");
        return -1;
    }

    /* 1. Copy 17 original instruction bytes to trampoline */
    memcpy(g_invader_pathfind_trampoline, target_fn, 17);

    /* 2. Trampoline + 17: 14-byte absolute JMP back to target_fn + 17 */
    uint8_t jmp_resume[14] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    uint64_t resume_addr = ((uint64_t)target_fn) + 17;
    memcpy(jmp_resume + 6, &resume_addr, 8);
    memcpy(g_invader_pathfind_trampoline + 17, jmp_resume, 14);

    g_orig_invader_pathfind_complete = (InvaderPathFindComplete_t)g_invader_pathfind_trampoline;

    /* 3. At target_fn: 14-byte absolute JMP to Aegis_InvaderPathFindComplete_Hook + 3 NOPs */
    uint8_t jmp_hook[14] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    uint64_t hook_dest = (uint64_t)Aegis_InvaderPathFindComplete_Hook;
    memcpy(jmp_hook + 6, &hook_dest, 8);
    memcpy(target_fn, jmp_hook, 14);
    *((uint8_t*)(((uintptr_t)target_fn) + 14)) = 0x90;
    *((uint8_t*)(((uintptr_t)target_fn) + 15)) = 0x90;
    *((uint8_t*)(((uintptr_t)target_fn) + 16)) = 0x90;

    g_invader_pathfind_hook_installed = 1;
    aegis_log("INFO", "✅ InvaderPathFindComplete Detour Hook armed successfully!");
    install_is_startpoint_valid_hook();
    install_spawn_location_hook();
    return 0;
}

/* Native UPalInvaderManager::BroadcastInvaderStart (vtable[107]) Interceptor */
void Aegis_BroadcastInvaderStart_Hook(void* mgr, void* parms) {
    /* Exact-build disassembly shows the BaseCampModel pointer at parms+0x08.
     * Isolated runtime evidence identifies model+0xe4 as GuildGUID, while the
     * manager observer-map key is BaseGUID. Never conflate or proximity-match. */
    if (raid_observation_ready() && parms) {
        uint8_t invader_type = 0;
        void* base_model = NULL;
        if (raid_safe_copy(&invader_type, parms, sizeof(invader_type)) && invader_type == 1 &&
            raid_safe_copy(&base_model, (uint8_t*)parms + 0x08, sizeof(base_model)) && base_model) {
            uint8_t model_guild_guid[16];
            if (!raid_safe_copy(model_guild_guid, (uint8_t*)base_model + 0xe4, sizeof(model_guild_guid))) goto broadcast_passthrough;
            int target_index = find_nightmare_base_by_raw_guid(g_active_raid.base_guid);
            if (target_index >= 0 && g_active_raid.active &&
                memcmp(g_active_raid.guild_guid, model_guild_guid, 16) == 0 &&
                (!g_active_raid.base_camp_model || g_active_raid.base_camp_model == base_model)) {
                g_active_raid.base_camp_model = base_model;
                g_active_raid.tier = g_nightmare_bases[target_index].tier;
                g_active_raid.is_nightmare = g_active_raid.tier;
                g_active_raid.wave2_spawned = 1; /* No time-only Wave 2. */
            }
        }
    }
broadcast_passthrough:
    if (g_orig_broadcast_invader_start) {
        g_orig_broadcast_invader_start(mgr, parms);
    }
    return;

#if 0 /* Coordinate-proximity enhancement is intentionally not compiled. */
    if (mgr && is_valid_ptr(mgr) && g_pal_invader_mgr != mgr) {
        g_pal_invader_mgr = mgr;
    }
    if (parms && is_readable_memory(parms, 0x70)) {
        uint8_t invader_type = *(const uint8_t*)parms;
        /* EPalInvaderType::InvaderEnemy == 1 */
        if (invader_type == 1) {
            void* base_camp = *(void**)((const uint8_t*)parms + 0x08);
            double bx = 0.0, by = 0.0, bz = 0.0;
            float base_radius = 3500.0f;
            char base_name_buf[64] = "거점";

            if (base_camp && is_valid_ptr(base_camp) && is_readable_memory(base_camp, 0x100)) {
                bx = *(const double*)((const uint8_t*)base_camp + 0xa0);
                by = *(const double*)((const uint8_t*)base_camp + 0xa8);
                bz = *(const double*)((const uint8_t*)base_camp + 0xb0);

                float r = *(const float*)((const uint8_t*)base_camp + 0xe0);
                if (r > 1000.0f && r < 50000.0f) base_radius = r;

                const uint16_t* wstr = *(const uint16_t* const*)((const uint8_t*)base_camp + 0x68);
                int32_t wcount = *(const int32_t*)((const uint8_t*)base_camp + 0x70);
                if (wstr && is_valid_ptr(wstr) && wcount > 1 && wcount < 64 && is_readable_memory(wstr, wcount * 2)) {
                    utf16le_to_utf8(wstr, wcount - 1, base_name_buf, sizeof(base_name_buf));
                } else {
                    snprintf(base_name_buf, sizeof(base_name_buf), "거점(%.0f, %.0f)", bx / 100.0, by / 100.0);
                }
            }

            char squad_buf[64] = "InvaderSquad";
            char leader_buf[64] = "적대 지휘관";
            int enemy_level = 50;

            uint32_t squad_cid = *(const uint32_t*)((const uint8_t*)parms + 0x18);
            if (squad_cid != 0) get_fname_ansi(squad_cid, squad_buf, sizeof(squad_buf));

            uint32_t char_a_cid = *(const uint32_t*)((const uint8_t*)parms + 0x30);
            if (char_a_cid != 0) get_fname_ansi(char_a_cid, leader_buf, sizeof(leader_buf));

            int32_t lvl_min = *(const int32_t*)((const uint8_t*)parms + 0x40);
            if (lvl_min > 0 && lvl_min <= 100) enemy_level = lvl_min;

            /* Check 3-Tier Classification:
             * Tier 3 (1200+ or Lv80 >= 3): Lv.80 Police Spec Ops (24 members) + 60s Twin Boss
             * Tier 2 (500~1199): Lv.60 Elite Hunter Mercenaries (16 members) - Single Wave
             * Tier 1 (< 500): Protected Vanilla Raid
             */
            int matched_tier = 0;
            float matched_gear_score = 0.0f;
            char matched_guild[64] = "";

            double best_dist_sq = 20000.0 * 20000.0;
            int best_idx = -1;
            for (int i = 0; g_raid_enhancement_verified &&
                            g_raid_snapshot_expires_unix > (uint64_t)time(NULL) && i < g_nightmare_base_count; i++) {
                double dx = bx - g_nightmare_bases[i].x;
                double dy = by - g_nightmare_bases[i].y;
                double dist_sq = dx * dx + dy * dy;
                if (dist_sq <= best_dist_sq) {
                    best_dist_sq = dist_sq;
                    best_idx = i;
                }
            }
            if (best_idx >= 0) {
                matched_tier = g_nightmare_bases[best_idx].tier ? g_nightmare_bases[best_idx].tier : (g_nightmare_bases[best_idx].gear_score >= 1200.0f ? 3 : 2);
                matched_gear_score = g_nightmare_bases[best_idx].gear_score;
                strncpy(matched_guild, g_nightmare_bases[best_idx].guild_name, sizeof(matched_guild) - 1);
            }

            if (g_raid_enhancement_verified && g_active_raid.active && g_active_raid.tier >= 2) {
                matched_tier = g_active_raid.tier;
            } else {
                int ov_tier = 0;
                if (g_raid_enhancement_verified && check_and_consume_raid_override(&ov_tier) && ov_tier >= 1) {
                    matched_tier = ov_tier;
                }
            }

            if (matched_tier == 3) {
                /* Tier 3: Escalate to Level 80 Police Laser Assault Squad (24 members) + 60s Wave 2 */
                *(int32_t*)((uint8_t*)parms + 0x40) = 80;
                *(int32_t*)((uint8_t*)parms + 0x44) = 80;
                if (!g_dyn_cid_invader_police) g_dyn_cid_invader_police = find_fname_cid_dynamic("Invader_Group_NPC_Police");
                uint32_t police_cid = g_dyn_cid_invader_police ? g_dyn_cid_invader_police : 0x5aab34;
                *(uint32_t*)((uint8_t*)parms + 0x18) = police_cid;
                enemy_level = 80;
                strncpy(squad_buf, "Invader_Group_NPC_Police", sizeof(squad_buf) - 1);
                strncpy(leader_buf, "경찰 기동특수부대", sizeof(leader_buf) - 1);

                g_active_raid.is_nightmare = 3;
                g_active_raid.wave2_spawned = 0;

                char n_log[256];
                snprintf(n_log, sizeof(n_log), "🔥 [Hardcore Raid] TIER 3 Active! Base=[%s] Guild=[%s] GS=%.0f -> Wave 1: Lv.80 Police Spec Ops (24 Members)",
                         base_name_buf, matched_guild, matched_gear_score);
                aegis_log("WARN", n_log);
            } else if (matched_tier == 2) {
                /* Tier 2: Escalate to Level 60 Elite Hunter Mercenary Squad (16 members) - Single Wave */
                *(int32_t*)((uint8_t*)parms + 0x40) = 60;
                *(int32_t*)((uint8_t*)parms + 0x44) = 60;
                if (!g_dyn_cid_invader_hunter_g5) g_dyn_cid_invader_hunter_g5 = find_fname_cid_dynamic("Invader_Group_NPC_Grade5_Hunter");
                uint32_t hunter_cid = g_dyn_cid_invader_hunter_g5 ? g_dyn_cid_invader_hunter_g5 : 0x5aaabb;
                *(uint32_t*)((uint8_t*)parms + 0x18) = hunter_cid;
                enemy_level = 60;
                strncpy(squad_buf, "Invader_Group_NPC_Grade5_Hunter", sizeof(squad_buf) - 1);
                strncpy(leader_buf, "정예 사냥꾼 결사대", sizeof(leader_buf) - 1);

                g_active_raid.is_nightmare = 2;
                g_active_raid.wave2_spawned = 1; /* Tier 2: No Wave 2 */

                char n_log[256];
                snprintf(n_log, sizeof(n_log), "⚔️ [Elite Raid] TIER 2 Active! Base=[%s] Guild=[%s] GS=%.0f -> Lv.60 Elite Hunter Mercenaries (16 Members)",
                         base_name_buf, matched_guild, matched_gear_score);
                aegis_log("INFO", n_log);
            } else {
                g_active_raid.is_nightmare = 1;
                g_active_raid.wave2_spawned = 1;
                char n_log[256];
                snprintf(n_log, sizeof(n_log), "🛡️ [Standard Raid] TIER 1 Active! Base=[%s] Guild=[%s] GS=%.0f -> Vanilla Raid (Lv.%d)",
                         base_name_buf, matched_guild, matched_gear_score, enemy_level);
                aegis_log("INFO", n_log);
            }

            uint64_t now_ms = get_monotonic_time_ms();
            g_active_raid.active = 1;
            g_active_raid.start_ms = now_ms;
            g_active_raid.base_x = bx;
            g_active_raid.base_y = by;
            g_active_raid.base_z = bz;
            g_active_raid.base_radius = base_radius;
            strncpy(g_active_raid.base_name, base_name_buf, sizeof(g_active_raid.base_name) - 1);
            g_active_raid.base_name[sizeof(g_active_raid.base_name) - 1] = '\0';
            strncpy(g_active_raid.squad_name, squad_buf, sizeof(g_active_raid.squad_name) - 1);
            g_active_raid.squad_name[sizeof(g_active_raid.squad_name) - 1] = '\0';
            strncpy(g_active_raid.leader_pal, leader_buf, sizeof(g_active_raid.leader_pal) - 1);
            g_active_raid.leader_pal[sizeof(g_active_raid.leader_pal) - 1] = '\0';
            g_active_raid.enemy_level = enemy_level;
            g_active_raid.commander_pawn = NULL;
            g_active_raid.invader_count = 0;
            memset(g_active_raid.invader_pawns, 0, sizeof(g_active_raid.invader_pawns));
            memset(g_active_raid.invader_spawn_x, 0, sizeof(g_active_raid.invader_spawn_x));
            memset(g_active_raid.invader_spawn_y, 0, sizeof(g_active_raid.invader_spawn_y));
            memset(g_active_raid.invader_spawn_ms, 0, sizeof(g_active_raid.invader_spawn_ms));
            memset(g_active_raid.invader_airborne_triggered, 0, sizeof(g_active_raid.invader_airborne_triggered));
            g_active_raid.force_breach_requested = 0;
            g_active_raid.last_airborne_announcement_ms = 0;
            g_active_raid.airborne_count = 0;

            AegisRingEvent evt;
            memset(&evt, 0, sizeof(evt));
            evt.event_type = AEGIS_EVT_RAID_START;
            evt.ts = (uint64_t)time(NULL);
            evt.coord_x = (float)bx;
            evt.coord_y = (float)by;
            evt.coord_z = (float)bz;
            evt.slot = enemy_level;
            snprintf(evt.sender, sizeof(evt.sender), "%s", squad_buf);
            snprintf(evt.details, sizeof(evt.details), "%s", base_name_buf);
            snprintf(evt.message, sizeof(evt.message), "%s", leader_buf);
            ring_enqueue(&evt);

            char log_buf[256];
            snprintf(log_buf, sizeof(log_buf), "⚔️ [Raid Started] Base=[%s] Squad=%s Leader=%s Lv.%d at (%.0f, %.0f, %.0f)",
                     base_name_buf, squad_buf, leader_buf, enemy_level, bx, by, bz);
            aegis_log("INFO", log_buf);
        }
    }

    if (g_orig_broadcast_invader_start) {
        g_orig_broadcast_invader_start(mgr, parms);
    }
#endif
}

/* Native UPalInvaderManager::BroadcastInvaderEnd (vtable[108]) Interceptor */
void Aegis_BroadcastInvaderEnd_Hook(void* mgr, void* parms) {
    /* The current native end callback has no proven incident/BaseGUID payload.
     * It cannot terminate an exact tracked raid. */
    if (g_orig_broadcast_invader_end) g_orig_broadcast_invader_end(mgr, parms);
    return;
#if 0
    if (g_active_raid.active) {
        AegisRingEvent evt;
        memset(&evt, 0, sizeof(evt));
        evt.event_type = AEGIS_EVT_RAID_END;
        evt.ts = (uint64_t)time(NULL);
        snprintf(evt.sender, sizeof(evt.sender), "%s", g_active_raid.squad_name);
        ring_enqueue(&evt);

        char log_buf[192];
        snprintf(log_buf, sizeof(log_buf), "🛡️ [Raid Ended] Squad=%s defeated or retreated", g_active_raid.squad_name);
        aegis_log("INFO", log_buf);

        g_active_raid.active = 0;
        g_active_raid.is_nightmare = 0;
        g_active_raid.wave2_spawned = 0;
        g_active_raid.commander_pawn = NULL;
        g_active_raid.invader_count = 0;
        memset(g_active_raid.invader_pawns, 0, sizeof(g_active_raid.invader_pawns));
        memset(g_active_raid.invader_spawn_x, 0, sizeof(g_active_raid.invader_spawn_x));
        memset(g_active_raid.invader_spawn_y, 0, sizeof(g_active_raid.invader_spawn_y));
        memset(g_active_raid.invader_spawn_ms, 0, sizeof(g_active_raid.invader_spawn_ms));
        memset(g_active_raid.invader_airborne_triggered, 0, sizeof(g_active_raid.invader_airborne_triggered));
        g_active_raid.force_breach_requested = 0;
    }

    if (g_orig_broadcast_invader_end) {
        g_orig_broadcast_invader_end(mgr, parms);
    }
#endif
}

/* Install native VTable hooks for UPalInvaderManager */
static int install_raid_vtable_hooks(void) {
    uintptr_t vtable_base = VTABLE_PAL_INVADER_MANAGER;
    uintptr_t page_size = getpagesize();
    uintptr_t page_start = vtable_base & ~(page_size - 1);
    if (mprotect((void*)page_start, page_size * 2, PROT_READ | PROT_WRITE) != 0) {
        aegis_log("ERROR", "❌ Failed to mprotect UPalInvaderManager vtable page!");
        return -1;
    }
    *(uintptr_t*)(vtable_base + 0x358) = (uintptr_t)Aegis_BroadcastInvaderStart_Hook;
    *(uintptr_t*)(vtable_base + 0x360) = (uintptr_t)Aegis_BroadcastInvaderEnd_Hook;
    aegis_log("INFO", "✅ UPalInvaderManager vtable[107/108] native raid hooks installed!");
    return 0;
}

/* Install 15-byte Detour Hook on UObject::ProcessEvent */
static int install_pe_hook(void) {
    if (g_hook_installed) return 0;

    void** vtable = (void**)dlsym(RTLD_DEFAULT, "_ZTV7UObject");
    if (!vtable) {
        aegis_log("WARN", "dlsym(_ZTV7UObject) returned NULL, checking fallback address...");
        /* Known static virtual address in PalServer-Linux-Shipping (v1.0.4.102642) */
        vtable = (void**)0x01a65780;
    }

    void* target_fn = vtable[75];
    if (!target_fn) {
        aegis_log("ERROR", "vtable[75] is NULL!");
        return -1;
    }

    /* Validate 15-byte prologue:
     * 41 57                push %r15
     * 41 56                push %r14
     * 53                   push %rbx
     * 48 83 ec 40          sub  $0x40, %rsp
     * 49 89 d6             mov  %rdx, %r14
     * 48 89 f3             mov  %rsi, %rbx
     */
    uint8_t expected[15] = {
        0x41, 0x57, 0x41, 0x56, 0x53, 0x48, 0x83, 0xec, 0x40, 0x49, 0x89, 0xd6, 0x48, 0x89, 0xf3
    };

    if (memcmp(target_fn, expected, 15) != 0) {
        aegis_log("WARN", "vtable[75] prologue mismatch, searching nearby vtable slots...");
        int found = 0;
        for (int i = 50; i < 90; i++) {
            if (vtable[i] && memcmp(vtable[i], expected, 15) == 0) {
                target_fn = vtable[i];
                found = 1;
                char found_msg[128];
                snprintf(found_msg, sizeof(found_msg), "ProcessEvent resolved at slot %d (%p)", i, target_fn);
                aegis_log("INFO", found_msg);
                break;
            }
        }
        if (!found) {
            aegis_log("ERROR", "Unable to find valid ProcessEvent prologue. Aborting hook to preserve stability.");
            return -1;
        }
    }

    char target_info[128];
    snprintf(target_info, sizeof(target_info), "Target ProcessEvent located at %p. Installing 15-byte Detour JMP...", target_fn);
    aegis_log("INFO", target_info);

    uintptr_t page_size = getpagesize();
    uintptr_t target_page = ((uintptr_t)target_fn) & ~(page_size - 1);

    if (mprotect((void*)target_page, page_size * 2, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        aegis_log("ERROR", "mprotect on target code page failed!");
        return -1;
    }

    uintptr_t tramp_page = ((uintptr_t)g_pe_trampoline) & ~(page_size - 1);
    if (mprotect((void*)tramp_page, page_size, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        aegis_log("ERROR", "mprotect on trampoline page failed!");
        return -1;
    }

    /* 1. Copy 15 original instructions to trampoline */
    memcpy(g_pe_trampoline, target_fn, 15);

    /* 2. At trampoline + 15, write 14-byte absolute JMP back to target_fn + 15 */
    uint8_t jmp_resume[14] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    uint64_t resume_addr = ((uint64_t)target_fn) + 15;
    memcpy(jmp_resume + 6, &resume_addr, 8);
    memcpy(g_pe_trampoline + 15, jmp_resume, 14);

    g_orig_process_event = (ProcessEvent_t)g_pe_trampoline;

    /* 3. At target_fn, write 14-byte absolute JMP to ProcessEvent_Hook + 1 NOP */
    uint8_t jmp_hook[14] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    uint64_t hook_dest = (uint64_t)ProcessEvent_Hook;
    memcpy(jmp_hook + 6, &hook_dest, 8);
    memcpy(target_fn, jmp_hook, 14);
    *((uint8_t*)(((uintptr_t)target_fn) + 14)) = 0x90; /* 15th byte NOP */

    /* 4. Dual hook: Also overwrite vtable[75] directly */
    uintptr_t vtable_page = ((uintptr_t)vtable) & ~(page_size - 1);
    if (mprotect((void*)vtable_page, page_size * 2, PROT_READ | PROT_WRITE) == 0) {
        vtable[75] = (void*)ProcessEvent_Hook;
        aegis_log("INFO", "vtable[75] dual-hooked with ProcessEvent_Hook.");
    }

    g_hook_installed = 1;
    aegis_log("INFO", "✅ ProcessEvent Detour Hook activated successfully! In-process telemetry active.");
    return 0;
}

/* ========================================================================= */
/* --- UObject::ProcessEvent Hook (0x07b802a0) --- */
/* Intercepts non-AActor UObject events: BP_PalIncidentInvaderEnemy_C, UPalInvaderManager */
/* ========================================================================= */
void UObject_ProcessEvent_Hook(void* Context, void* Function, void* Parms) {
    __atomic_fetch_add(&g_uobject_pe_call_count, 1, __ATOMIC_RELAXED);
    if (!Function || !is_valid_ptr(Function) || !is_readable_memory(Function, 32)) {
        if (g_orig_uobject_process_event) g_orig_uobject_process_event(Context, Function, Parms);
        return;
    }

    uint32_t cid = *(const uint32_t*)((const uint8_t*)Function + 0x18);

    /* 1. RequestIncidentInvaderEnemy_BP: exact-identity observation. */
    if (raid_observation_ready() &&
        (cid == 0xc272 || cid == g_dyn_cid_request_incident_invader_enemy_bp) && Parms && is_readable_memory(Parms, 24)) {
        AegisRaidState pending;
        int exact_target = stage_raid_request(Parms, &pending);
        if (g_orig_uobject_process_event) g_orig_uobject_process_event(Context, Function, Parms);
        if (exact_target && !publish_registered_raid(Parms, &pending)) {
            aegis_log("WARN", "[PalAegis] UObject raid request returned without exact incident/BaseGUID registration evidence.");
        }
        return;
    }
#if 0 /* Retained only as reverse-engineering notes; coordinate matching is forbidden. */
    if (g_raid_enhancement_verified && g_raid_snapshot_expires_unix > (uint64_t)time(NULL) &&
        (cid == 0xc272 || cid == g_dyn_cid_request_incident_invader_enemy_bp) && Parms && is_readable_memory(Parms, 24)) {
        aegis_log("INFO", "⚡ [PalAegis] UObject_ProcessEvent: RequestIncidentInvaderEnemy_BP intercepted!");
        void* obs = *(void**)Parms;

        double bx = 0.0, by = 0.0, bz = 0.0;
        char base_name_buf[64] = "거점";
        if (obs && is_valid_ptr(obs) && is_readable_memory(obs, 0x40)) {
            void* bc_ptr = *(void**)((uint8_t*)obs + 0x28);
            if (bc_ptr && is_valid_ptr(bc_ptr) && is_readable_memory(bc_ptr, 0x100)) {
                bx = *(const double*)((uint8_t*)bc_ptr + 0xa0);
                by = *(const double*)((uint8_t*)bc_ptr + 0xa8);
                bz = *(const double*)((uint8_t*)bc_ptr + 0xb0);

                const uint16_t* wstr = *(const uint16_t* const*)((const uint8_t*)bc_ptr + 0x68);
                int32_t wcount = *(const int32_t*)((const uint8_t*)bc_ptr + 0x70);
                if (wstr && is_valid_ptr(wstr) && wcount > 1 && wcount < 64 && is_readable_memory(wstr, wcount * 2)) {
                    utf16le_to_utf8(wstr, wcount - 1, base_name_buf, sizeof(base_name_buf));
                }
            }
        }
        if (base_name_buf[0] == '\0' || strcmp(base_name_buf, "거점") == 0) {
            snprintf(base_name_buf, sizeof(base_name_buf), "거점(%.0f, %.0f)", bx / 100.0, by / 100.0);
        }

        int tier = 1;
        if (g_pending_raid_tier > 0) {
            tier = g_pending_raid_tier;
            g_pending_raid_tier = 0;
        } else {
            int is_override = check_and_consume_raid_override(&tier);
            if (!is_override) {
                for (int i = 0; i < g_nightmare_base_count; i++) {
                    AegisNightmareBase* nb = &g_nightmare_bases[i];
                    double dx = bx - nb->x;
                    double dy = by - nb->y;
                    if ((dx * dx + dy * dy) < (5000.0 * 5000.0)) {
                        tier = nb->tier;
                        break;
                    }
                }
            }
        }

        const char* target_squad = (tier >= 3) ? "Invader_Group_NPC_Police" : "Invader_Group_NPC_Grade5_Hunter";
        int32_t target_level = (tier >= 3) ? 80 : 60;
        int32_t squad_count = (tier >= 3) ? 24 : 16;
        /* Shared DataTable mutation is deliberately forbidden. */

        /* Invoke original UObject ProcessEvent */
        if (g_orig_uobject_process_event) {
            g_orig_uobject_process_event(Context, Function, Parms);
        }

        void* new_inc = *(void**)((uint8_t*)Parms + 0x10);
        if (new_inc && is_valid_ptr(new_inc)) {
            g_active_raid.active = 1;
            g_active_raid.tier = tier;
            g_active_raid.start_ms = get_monotonic_time_ms();
            g_active_raid.incident_ptr = new_inc;
            g_active_raid.enemy_level = (tier >= 2) ? target_level : 40;
            g_active_raid.invader_count = 0;
            g_active_raid.base_x = bx;
            g_active_raid.base_y = by;
            g_active_raid.base_z = bz;
            strncpy(g_active_raid.base_name, base_name_buf, sizeof(g_active_raid.base_name) - 1);
            strncpy(g_active_raid.squad_name, (tier >= 2) ? target_squad : "Vanilla_Raid", sizeof(g_active_raid.squad_name) - 1);

            char log_buf[256];
            snprintf(log_buf, sizeof(log_buf),
                     "⚡ [PalAegis] Custom Raid Native Incident Created! Tier=%d Squad=%s Lv.%d Members=%d Inc=%p Base=[%s]",
                     tier, g_active_raid.squad_name, g_active_raid.enemy_level, squad_count, new_inc, base_name_buf);
            aegis_log("INFO", log_buf);
        }
        return;
    }
#endif

    /* 2. OnCharacterSpawned: observation only, with incident/pawn dedup. */
    if (raid_observation_ready() && g_active_raid.active && Context == g_active_raid.incident_ptr &&
        (cid == g_dyn_cid_on_character_spawned || cid == 0x6280cb || cid == 0x6280f9) && Parms && is_readable_memory(Parms, sizeof(void*))) {
        if (g_orig_uobject_process_event) {
            g_orig_uobject_process_event(Context, Function, Parms);
        }
        void* p_pawn = *(void**)Parms;
        register_raid_pawn(Context, p_pawn);
        return;
    }

    /* 3. OnAllCharacterSpawned: preserve the vanilla callback unchanged. */
    if (raid_observation_ready() && g_active_raid.active && Context == g_active_raid.incident_ptr &&
        (cid == g_dyn_cid_on_all_character_spawned || cid == 0x627f71 || cid == 0x627f9f) && Context && is_valid_ptr(Context)) {
        if (g_orig_uobject_process_event) {
            g_orig_uobject_process_event(Context, Function, Parms);
        }
        return;
    }

    /* 4. Default: share the guarded damage path, then preserve vanilla. */
    dispatch_raid_damage_once("uobject", Context, Function, cid, Parms,
                              g_orig_uobject_process_event);
}

/* Install 20-byte Detour Hook on UObject::ProcessEvent (0x07b802a0) */
static int install_uobject_pe_hook(void) {
    if (g_uobject_pe_hook_installed) return 0;

    void* target_fn = (void*)0x07b802a0ULL;

    /* Validate 20-byte prologue:
     * 55                   push %rbp
     * 48 89 e5             mov  %rsp, %rbp
     * 41 57                push %r15
     * 41 56                push %r14
     * 41 55                push %r13
     * 41 54                push %r12
     * 53                   push %rbx
     * 48 81 ec b8 00 00 00 sub  $0xb8, %rsp
     */
    uint8_t expected[20] = {
        0x55, 0x48, 0x89, 0xe5, 0x41, 0x57, 0x41, 0x56, 0x41, 0x55, 0x41, 0x54, 0x53, 0x48, 0x81, 0xec, 0xb8, 0x00, 0x00, 0x00
    };

    if (memcmp(target_fn, expected, 20) != 0) {
        aegis_log("ERROR", "UObject::ProcessEvent (0x07b802a0) prologue mismatch! Aborting hook.");
        return -1;
    }

    uintptr_t page_size = getpagesize();
    uintptr_t target_page = ((uintptr_t)target_fn) & ~(page_size - 1);

    if (mprotect((void*)target_page, page_size * 2, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        aegis_log("ERROR", "mprotect on target code page for UObject::ProcessEvent failed!");
        return -1;
    }

    uintptr_t tramp_page = ((uintptr_t)g_pe_uobject_trampoline) & ~(page_size - 1);
    if (mprotect((void*)tramp_page, page_size, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        aegis_log("ERROR", "mprotect on UObject trampoline page failed!");
        return -1;
    }

    /* 1. Copy 20 original instructions to trampoline */
    memcpy(g_pe_uobject_trampoline, target_fn, 20);

    /* 2. At trampoline + 20, write 14-byte absolute JMP back to target_fn + 20 (0x07b802b4) */
    uint8_t jmp_resume[14] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    uint64_t resume_addr = ((uint64_t)target_fn) + 20;
    memcpy(jmp_resume + 6, &resume_addr, 8);
    memcpy(g_pe_uobject_trampoline + 20, jmp_resume, 14);

    g_orig_uobject_process_event = (ProcessEvent_t)g_pe_uobject_trampoline;

    /* 3. At target_fn, write 14-byte absolute JMP to UObject_ProcessEvent_Hook + 6 NOPs */
    uint8_t jmp_hook[14] = { 0xFF, 0x25, 0x00, 0x00, 0x00, 0x00 };
    uint64_t hook_dest = (uint64_t)UObject_ProcessEvent_Hook;
    memcpy(jmp_hook + 6, &hook_dest, 8);
    memcpy(target_fn, jmp_hook, 14);
    for (int i = 14; i < 20; i++) {
        *((uint8_t*)(((uintptr_t)target_fn) + i)) = 0x90;
    }

    g_uobject_pe_hook_installed = 1;
    aegis_log("INFO", "✅ UObject::ProcessEvent Detour Hook activated successfully! (0x07b802a0)");
    return 0;
}

/* Background worker thread */
static void* aegis_worker(void* arg) {
    (void)arg;
    aegis_log("INFO", "PalAegis background IPC worker thread started.");

    pid_t pid = getpid();
    char hello_pkt[256];
    snprintf(hello_pkt, sizeof(hello_pkt),
        "{\"event\": \"SHIM_HELLO\", \"pid\": %d, \"version\": \"%s\", \"arch\": \"x86_64\"}",
        pid, PAL_AEGIS_VERSION);

    /* Retry hooks if synchronous init was deferred */
    if (!g_hook_installed || (!g_pal_drop_hooks_installed && g_pal_drop_hook_state != PAL_DROP_HOOK_FAILED_DIRTY) || !g_uobject_pe_hook_installed) {
        usleep(100000);
        if (g_pal_drop_hook_state != PAL_DROP_HOOK_FAILED_DIRTY) {
            install_pal_drop_native_hooks();
        }
        install_pe_hook();
        install_uobject_pe_hook();
    }

    if (install_pe_hook() == 0) {
        char hook_pkt[256];
        snprintf(hook_pkt, sizeof(hook_pkt),
            "{\"event\": \"SHIM_HOOKED\", \"pid\": %d, \"status\": \"ACTIVE\", \"version\": \"%s\"}",
            pid, PAL_AEGIS_VERSION);
        if (g_sock_fd >= 0) {
            send_ipc_msg(g_sock_fd, hook_pkt);
        }
    }

    int heartbeat_ticks = 0;
    int worker_ticks = 0;
    int dynamic_cid_resolved = 0;

    while (g_running) {
        worker_ticks++;
        if (!dynamic_cid_resolved && worker_ticks >= 500) { /* 5 seconds after launch */
            dynamic_cid_resolved = 1;
            init_dynamic_cids();
        }


        if (g_sock_fd < 0) {
            g_sock_fd = connect_to_core();
            if (g_sock_fd >= 0) {
                aegis_log("INFO", "Successfully connected to PalAegis Core UDS socket.");
                send_ipc_msg(g_sock_fd, hello_pkt);
            }
        } else {
            /* 1. Check for incoming security policy sync from Core */
            char rx_buf[4096];
            ssize_t n = recv(g_sock_fd, rx_buf, sizeof(rx_buf) - 1, MSG_DONTWAIT);
            if (n > 0) {
                rx_buf[n] = '\0';
                if (strstr(rx_buf, "CONFIG_SYNC")) {
                    char* p_dmg = strstr(rx_buf, "\"max_damage\":");
                    if (p_dmg) {
                        int v = atoi(p_dmg + 13);
                        if (v > 0) g_max_damage_threshold = v;
                    }
                    char* p_int = strstr(rx_buf, "\"min_interval_ms\":");
                    if (p_int) {
                        int v = atoi(p_int + 18);
                        if (v > 0) g_min_attack_interval_ms = (uint32_t)v;
                    }
                    char* p_box = strstr(rx_buf, "\"protect_palbox\":");
                    if (p_box) {
                        g_protect_palbox = atoi(p_box + 17);
                    }
                    char* p_ka = strstr(rx_buf, "\"kill_aura_targets\":");
                    if (p_ka) {
                        int v = atoi(p_ka + 20);
                        if (v > 0) g_kill_aura_max_targets = (uint32_t)v;
                    }
                    char* p_dis = strstr(rx_buf, "\"max_dismantle_per_sec\":");
                    if (p_dis) {
                        int v = atoi(p_dis + 24);
                        if (v > 0) g_max_dismantle_per_sec = (uint32_t)v;
                    }
                    char* p_chat = strstr(rx_buf, "\"chat_max_len\":");
                    if (p_chat) {
                        int v = atoi(p_chat + 15);
                        if (v > 0) g_chat_max_len = (uint32_t)v;
                    }
                    char* p_pvp_pal = strstr(rx_buf, "\"pvp_pal_damage\":");
                    if (p_pvp_pal) {
                        int v = atoi(p_pvp_pal + 17);
                        if (v > 0) g_pvp_pal_damage_max = v;
                    }
                    char* p_pvp_bld = strstr(rx_buf, "\"pvp_building_damage\":");
                    if (p_pvp_bld) {
                        int v = atoi(p_pvp_bld + 22);
                        if (v >= 0) g_pvp_building_damage_max = v;
                    }
                    char* p_foliage = strstr(rx_buf, "\"foliage_cooldown_ms\":");
                    if (p_foliage) {
                        int v = atoi(p_foliage + 22);
                        if (v > 0) g_foliage_cooldown_ms = (uint32_t)v;
                    }
                    char* p_pickup = strstr(rx_buf, "\"pickup_dist\":");
                    if (p_pickup) {
                        float v = (float)atof(p_pickup + 14);
                        if (v > 0.0f) g_pickup_dist_max = v;
                    }
                    char* p_interact = strstr(rx_buf, "\"interact_dist\":");
                    if (p_interact) {
                        float v = (float)atof(p_interact + 16);
                        if (v > 0.0f) g_interaction_dist_max = v;
                    }
                    char* p_pw = strstr(rx_buf, "\"admin_pw\":\"");
                    if (p_pw) {
                        p_pw += 12;
                        char* end_pw = strchr(p_pw, '"');
                        if (end_pw) {
                            size_t pw_len = (size_t)(end_pw - p_pw);
                            if (pw_len < sizeof(g_admin_pw)) {
                                strncpy(g_admin_pw, p_pw, pw_len);
                                g_admin_pw[pw_len] = '\0';
                            }
                        }
                    }
                    char* p_pal_drop = strstr(rx_buf, "\"block_pal_drop\":");
                    if (p_pal_drop) {
                        g_block_pal_drop = atoi(p_pal_drop + 17);
                    }
                    char* p_booth = strstr(rx_buf, "\"booth_defense_active\":");
                    if (p_booth) {
                        g_booth_defense_active = atoi(p_booth + 23);
                    }
                    char* p_pal_price = strstr(rx_buf, "\"pal_abs_min_price\":");
                    if (p_pal_price) {
                        int v = atoi(p_pal_price + 20);
                        if (v > 0) g_pal_absolute_min_price = v;
                    }
                    char* p_item_rate = strstr(rx_buf, "\"item_min_price_rate\":");
                    if (p_item_rate) {
                        float v = (float)atof(p_item_rate + 22);
                        if (v > 0.0f) g_item_min_price_rate = v;
                    }
                    char sync_msg[384];
                    snprintf(sync_msg, sizeof(sync_msg),
                        "Security Policy Synchronized: max_damage=%d, foliage_cd=%ums, pickup_dist=%.0fu, block_pal_drop=%d, booth_active=%d, pal_min=%d, item_rate=%.2f",
                        g_max_damage_threshold, g_foliage_cooldown_ms, g_pickup_dist_max, g_block_pal_drop, g_booth_defense_active, g_pal_absolute_min_price, g_item_min_price_rate);
                    aegis_log("INFO", sync_msg);
                }

                if (strstr(rx_buf, "\"event\":\"NIGHTMARE_BASES_SYNC\"")) {
                    /* Every packet is a complete snapshot; empty/invalid packets
                     * revoke previous authority immediately. */
                    g_nightmare_base_count = 0;
                    g_raid_enhancement_verified = 0;
                    g_raid_observation_verified = 0;
                    g_raid_snapshot_generated_unix = 0;
                    g_raid_snapshot_expires_unix = 0;

                    char* generated_ptr = strstr(rx_buf, "\"generated_at\":");
                    uint64_t generated_at = generated_ptr ? strtoull(generated_ptr + 15, NULL, 10) : 0;
                    char* expires_ptr = strstr(rx_buf, "\"expires_at\":");
                    uint64_t expires_at = expires_ptr ? strtoull(expires_ptr + 13, NULL, 10) : 0;
                    int verified_mode = strstr(rx_buf, "\"mode\":\"verified\"") != NULL;
                    int observation_mode = verified_mode || strstr(rx_buf, "\"mode\":\"observe_exact\"") != NULL;
                    if (!verify_raid_observation_contract() || !observation_mode ||
                        generated_at == 0 || generated_at > (uint64_t)time(NULL) ||
                        expires_at <= (uint64_t)time(NULL)) {
                        aegis_log("INFO", "[PalAegis] Raid target snapshot has no verified observation authority; targets cleared.");
                    } else {
                        char* p = strstr(rx_buf, "\"bases\":[");
                        p = p ? strchr(p, '[') : NULL;
                        if (p) {
                            p++;
                            while (*p && *p != ']' && g_nightmare_base_count < 32) {
                                char* obj_start = strchr(p, '{');
                                if (!obj_start) break;
                                char* obj_end = strchr(obj_start, '}');
                                if (!obj_end) break;

                                char* b_ptr = strstr(obj_start, "\"base_guid\":");
                                char* gg_ptr = strstr(obj_start, "\"guild_guid\":");
                                char* g_ptr = strstr(obj_start, "\"guild\":");
                                char* x_ptr = strstr(obj_start, "\"x\":");
                                char* y_ptr = strstr(obj_start, "\"y\":");
                                char* s_ptr = strstr(obj_start, "\"score\":");
                                char* l_ptr = strstr(obj_start, "\"lv80\":");
                                char* t_ptr = strstr(obj_start, "\"tier\":");
                                AegisNightmareBase parsed;
                                memset(&parsed, 0, sizeof(parsed));
                                int identity_ok = 0;

                                if (b_ptr && gg_ptr && b_ptr < obj_end && gg_ptr < obj_end) {
                                    char* bq = strchr(strchr(b_ptr, ':') + 1, '"');
                                    char* gq = strchr(strchr(gg_ptr, ':') + 1, '"');
                                    char base_text[37] = {0};
                                    char guild_text[37] = {0};
                                    if (bq && gq && bq + 37 <= obj_end && gq + 37 <= obj_end && bq[37] == '"' && gq[37] == '"') {
                                        memcpy(base_text, bq + 1, 36);
                                        memcpy(guild_text, gq + 1, 36);
                                        identity_ok = parse_canonical_guid(base_text, parsed.base_guid) &&
                                                      parse_canonical_guid(guild_text, parsed.guild_guid);
                                    }
                                }

                                if (identity_ok && x_ptr && y_ptr && s_ptr && l_ptr && t_ptr &&
                                    x_ptr < obj_end && y_ptr < obj_end && s_ptr < obj_end && l_ptr < obj_end && t_ptr < obj_end) {
                                    parsed.x = atof(x_ptr + 4);
                                    parsed.y = atof(y_ptr + 4);
                                    parsed.gear_score = (float)atof(s_ptr + 8);
                                    parsed.lv80_pals = atoi(l_ptr + 7);
                                    parsed.tier = atoi(t_ptr + 7);
                                    if (parsed.tier >= 1 && parsed.tier <= 3 && isfinite(parsed.x) && isfinite(parsed.y) && isfinite(parsed.gear_score)) {
                                        if (g_ptr && g_ptr < obj_end) {
                                            char* q_start = strchr(strchr(g_ptr, ':') + 1, '"');
                                            char* q_end = q_start ? strchr(q_start + 1, '"') : NULL;
                                            if (q_start && q_end && q_end < obj_end) {
                                                size_t len = (size_t)(q_end - q_start - 1);
                                                if (len >= sizeof(parsed.guild_name)) len = sizeof(parsed.guild_name) - 1;
                                                memcpy(parsed.guild_name, q_start + 1, len);
                                            }
                                        }
                                        g_nightmare_bases[g_nightmare_base_count++] = parsed;
                                    }
                                }
                                p = obj_end + 1;
                            }
                            g_raid_snapshot_generated_unix = generated_at;
                            g_raid_snapshot_expires_unix = expires_at;
                            g_raid_observation_verified = 1;
                            if (verified_mode && resolve_verified_pawn_class() &&
                                AEGIS_RAID_GUID_ADAPTER_VERIFIED &&
                                AEGIS_RAID_INCIDENT_BASE_LINK_VERIFIED &&
                                AEGIS_RAID_HOOK_CONTRACT_VERIFIED) {
                                if (install_invader_setup_observation_hook() == 0) {
                                    g_raid_enhancement_verified = 1;
                                    aegis_log("INFO", "[PalAegis] Raid APawn class proof ready for exact build; awaiting exact incident and registered pawn damage.");
                                } else {
                                    aegis_log("ERROR", "[PalAegis] Raid enhancement remains disabled: SetupIncident hook contract failed.");
                                }
                            }
                        }
                    }
                }
            } else if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                aegis_log("WARN", "PalAegis Core connection closed or reset by peer. Reconnecting...");
                close(g_sock_fd);
                g_sock_fd = -1;
                continue;
            }

            /* 2. Drain lock-free ring buffer (ultra low-latency dispatch) */
            uint32_t head = __atomic_load_n(&g_event_ring.head, __ATOMIC_ACQUIRE);
            uint32_t tail = g_event_ring.tail;
            while (tail != head && g_sock_fd >= 0) {
                AegisRingEvent* evt = &g_event_ring.buffer[tail & AEGIS_RING_MASK];
                dispatch_ring_event(g_sock_fd, evt);
                tail++;
            }
            __atomic_store_n(&g_event_ring.tail, tail, __ATOMIC_RELEASE);

            /* 3. Send HEARTBEAT every 100 ticks (100 * 10ms = 1 second) */
            if (++heartbeat_ticks >= 100) {
                heartbeat_ticks = 0;
                uint64_t total = g_pe_call_count;
                uint64_t delta = total - g_pe_prev_count;
                g_pe_prev_count = total;

                char hb_pkt[1280];
                const char* pal_drop_state = "uninstalled";
                if (g_pal_drop_hook_state == PAL_DROP_HOOK_INSTALLED) pal_drop_state = "installed";
                else if (g_pal_drop_hook_state == PAL_DROP_HOOK_FAILED_DIRTY) pal_drop_state = "failed_dirty";
                uint64_t now_unix = (uint64_t)time(NULL);
                int damage_schema_ready =
                    raid_damage_schema_verified(PAL_FN_DAMAGE_TO_NPC_CID) ||
                    raid_damage_schema_verified(PAL_FN_DAMAGE_TO_PLAYER_CID);
                int raid_ready = g_raid_enhancement_verified &&
                    damage_schema_ready &&
                    resolve_verified_pawn_class() &&
                    g_raid_snapshot_expires_unix > now_unix;
                int raid_active = raid_ready && g_active_raid.active &&
                    !g_raid_incident_identity_uncertain &&
                    !g_raid_incident_generation_conflict &&
                    g_active_raid.tier >= 2;
                const char* raid_reason = "ready";
                if (!resolve_verified_pawn_class()) raid_reason = "pawn_class_unverified";
                else if (!g_raid_enhancement_verified) raid_reason = "contract_or_hook_unverified";
                else if (g_raid_snapshot_expires_unix <= now_unix) raid_reason = "snapshot_expired";
                else if (!damage_schema_ready) {
                    if (!raid_damage_layout_ready()) raid_reason = "damage_layout_unverified";
                    else if (!raid_damage_consumption_ready()) raid_reason = "damage_consumption_unverified";
                    else if (!raid_ai_damage_route_ready()) raid_reason = "raid_ai_damage_route_unverified";
                    else raid_reason = "damage_schema_unverified";
                }
                else if (!g_active_raid.active) raid_reason = "awaiting_exact_incident";
                else if (g_raid_incident_generation_conflict) raid_reason = "incident_generation_conflict";
                else if (g_raid_incident_identity_uncertain) raid_reason = "incident_membership_unreadable";
                else if (g_active_raid.tier < 2) raid_reason = "tier_not_enhanced";
                else if (g_active_raid.invader_count == 0) raid_reason = "awaiting_spawned_actor";
                char raid_target_guid[37] = "00000000-0000-0000-0000-000000000000";
                int raid_tier = 0;
                if (g_active_raid.active) {
                    format_guid_bytes(g_active_raid.base_guid, raid_target_guid);
                    raid_tier = g_active_raid.tier;
                } else if (g_nightmare_base_count > 0) {
                    format_guid_bytes(g_nightmare_bases[0].base_guid, raid_target_guid);
                    raid_tier = g_nightmare_bases[0].tier;
                }
                uint64_t snapshot_age = g_raid_snapshot_generated_unix > 0 &&
                    now_unix >= g_raid_snapshot_generated_unix
                    ? now_unix - g_raid_snapshot_generated_unix : 0;
                snprintf(hb_pkt, sizeof(hb_pkt),
                    "{\"event\": \"HEARTBEAT\", \"pid\": %d, \"time\": %ld, \"pe_rate\": %lu, \"pe_total\": %lu, \"uobject_pe_total\": %llu, \"native_damage_observer_installed\": %d, \"native_damage_observer_calls\": %llu, \"native_damage_observer_registered_calls\": %llu, \"native_damage_observer_log_suppressed\": %llu, \"rpc_drops\": %lu, \"damage_drops\": %lu, \"rapid_drops\": %lu, \"killaura_drops\": %lu, \"dismantle_drops\": %lu, \"chat_drops\": %lu, \"pal_drop_drops\": %lu, \"booth_drops\": %lu, \"hooked\": %d, \"pal_drop_hooked\": %d, \"pal_drop_hook_state\": \"%s\", \"slot_resync\": 0, \"raid_enhancement_ready\": %d, \"raid_enhancement_active\": %d, \"raid_enhancement_reason\": \"%s\", \"raid_snapshot_age_sec\": %llu, \"raid_target_guid\": \"%s\", \"raid_tier\": %d, \"raid_enhancement_apply_count\": %llu}",
                    pid, (long)now_unix, (unsigned long)delta, (unsigned long)total,
                    (unsigned long long)__atomic_load_n(&g_uobject_pe_call_count, __ATOMIC_RELAXED),
                    g_damage_consumer_hook_installed,
                    (unsigned long long)__atomic_load_n(&g_damage_consumer_observed_count, __ATOMIC_RELAXED),
                    (unsigned long long)__atomic_load_n(&g_damage_consumer_registered_count, __ATOMIC_RELAXED),
                    (unsigned long long)__atomic_load_n(&g_damage_consumer_log_suppressed, __ATOMIC_RELAXED),
                    (unsigned long)g_rpc_drop_count, (unsigned long)g_damage_drop_count, (unsigned long)g_rapid_drop_count, (unsigned long)g_killaura_drop_count, (unsigned long)g_dismantle_drop_count, (unsigned long)g_chat_drop_count, (unsigned long)g_pal_drop_count, (unsigned long)g_booth_drop_count, g_hook_installed, g_pal_drop_hooks_installed, pal_drop_state, raid_ready, raid_active, raid_reason, (unsigned long long)snapshot_age, raid_target_guid, raid_tier, (unsigned long long)g_active_raid.enhancement_apply_count);

                if (send_ipc_msg(g_sock_fd, hb_pkt) < 0) {
                    aegis_log("WARN", "Lost connection to PalAegis Core. Reconnecting...");
                    close(g_sock_fd);
                    g_sock_fd = -1;
                }

                /* Legacy airborne movement fallback is not part of verified
                 * combat scaling and remains compiled out. */
#if 0
                /* 4. Periodic Cliff/Stuck Check for Active Hardcore Raid */
                if (g_raid_enhancement_verified && g_raid_snapshot_expires_unix > (uint64_t)time(NULL) &&
                    g_active_raid.active && g_active_raid.tier >= 2 && !g_active_raid.force_breach_requested) {
                    uint64_t now_ms = get_monotonic_time_ms();
                    if (now_ms - g_active_raid.start_ms > 25000 && g_active_raid.airborne_count == 0) {
                        /* Request Game Thread to perform safe airborne breach */
                        g_active_raid.force_breach_requested = 1;
                        g_active_raid.airborne_count = 1;
                    }
                }
#endif
            }
        }

        usleep(10000); /* 10ms loop tick */
    }

    if (g_sock_fd >= 0) {
        close(g_sock_fd);
        g_sock_fd = -1;
    }
    aegis_log("INFO", "PalAegis background worker thread terminated.");
    return NULL;
}

/* Library entrypoint */
__attribute__((constructor))
void pal_aegis_init(void) {
#if defined(PAL_AEGIS_TESTING)
    return;
#endif
    char exe_path[1024] = {0};
    ssize_t len = readlink("/proc/self/exe", exe_path, sizeof(exe_path) - 1);
    if (len > 0) {
        exe_path[len] = '\0';
        if (!strstr(exe_path, "PalServer")) {
            return;
        }
    }

    /* Ignore SIGPIPE so closed socket/daemon restart never aborts the process */
    signal(SIGPIPE, SIG_IGN);

    /* Never replace game crash semantics in a default production build. */
    if (crash_telemetry_enabled()) install_crash_handlers();

    g_initialized = 1;
    g_dev_null_fd = open("/dev/null", O_WRONLY | O_CLOEXEC);

    aegis_log("INFO", "==================================================");
    aegis_log("INFO", "🛡️  PalAegis In-Process Hook Shim v" PAL_AEGIS_VERSION " Initialized");
    aegis_log("INFO", "   Target: PalServer-Linux-Shipping (x86_64 Box64)");
    if (len > 0) {
        char target_msg[1080];
        snprintf(target_msg, sizeof(target_msg), "   Process: %s", exe_path);
        aegis_log("INFO", target_msg);
    }
    /* Initialize AOB signature scanner & resolve dynamic hook addresses */
    aegis_init_aob_scanner();

    /* Resolve dynamic FName CIDs from FNamePool */
    init_dynamic_cids();

    /* Install native Pal drop hooks synchronously before Box64 compiles dynablocks */
    install_pal_drop_native_hooks();

    /* Only an explicitly built, copied-save isolated stage can arm this
     * read-only native observer before normal server threads start. */
    install_isolated_damage_consumer_observer();

    /* Raid-native hooks remain disabled until the exact-GUID adapter and every
     * patched ABI entry have independent evidence for this binary build. */

    /* Install ProcessEvent hook immediately before Box64 compiles dynablocks */
    if (install_pe_hook() == 0) {
        aegis_log("INFO", "ProcessEvent hook installed synchronously during initialization.");
    }
    if (install_uobject_pe_hook() == 0) {
        aegis_log("INFO", "UObject::ProcessEvent hook installed synchronously during initialization.");
    }
#if AEGIS_RAID_GUID_ADAPTER_VERIFIED && \
    AEGIS_RAID_INCIDENT_BASE_LINK_VERIFIED && \
    AEGIS_RAID_HOOK_CONTRACT_VERIFIED
    /* Patch the verified SetupIncident entry before normal game-thread use;
     * runtime snapshot authority still controls whether enhancement activates. */
    install_invader_setup_observation_hook();
#endif
    install_isolated_observation_tick();

    if (pthread_create(&g_ipc_thread, NULL, aegis_worker, NULL) != 0) {
        aegis_log("ERROR", "Failed to create IPC worker thread!");
    }
}

/* ========================================================================= */
/* --- Epic Online Services (EOS) Session & Matchmaking Interceptor --- */
/* ========================================================================= */

#define EOS_LOG_PATH "/palworld/security/palaegis_eos.log"

typedef int32_t EOS_EResult;
#define EOS_SUCCESS 0

typedef enum {
    EOS_SAT_BOOLEAN = 0,
    EOS_SAT_INT64   = 1,
    EOS_SAT_DOUBLE  = 2,
    EOS_SAT_STRING  = 3
} EOS_ESessionAttributeType;

typedef enum {
    EOS_SAAT_DONT_ADVERTISE = 0,
    EOS_SAAT_ADVERTISE      = 1
} EOS_ESessionAttributeAdvertisementType;

typedef struct {
    int32_t ApiVersion;
    const char* Key;
    union {
        int64_t AsInt64;
        double AsDouble;
        int32_t AsBool;
        const char* AsUtf8;
    } Value;
    EOS_ESessionAttributeType ValueType;
} EOS_Sessions_AttributeData;

typedef struct {
    int32_t ApiVersion;
    const EOS_Sessions_AttributeData* SessionAttribute;
    EOS_ESessionAttributeAdvertisementType AdvertisementType;
} EOS_SessionModification_AddAttributeOptions;

typedef struct {
    int32_t ApiVersion;
    uint32_t MaxPlayers;
} EOS_SessionModification_SetMaxPlayersOptions;

typedef struct {
    int32_t ApiVersion;
    const char* SessionName;
    const void** PlayersToRegister;
    uint32_t PlayersToRegisterCount;
} EOS_Sessions_RegisterPlayersOptions;

typedef struct {
    int32_t ApiVersion;
    const char* SessionName;
    const void** PlayersToUnregister;
    uint32_t PlayersToUnregisterCount;
} EOS_Sessions_UnregisterPlayersOptions;

typedef struct {
    int32_t ApiVersion;
    void* SessionModificationHandle;
} EOS_Sessions_UpdateSessionOptions;

static void eos_trace_log(const char* fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);

    aegis_log("INFO", buf);

    FILE* fp = fopen(EOS_LOG_PATH, "a");
    if (fp) {
        time_t now = time(NULL);
        struct tm tm_buf;
        localtime_r(&now, &tm_buf);
        char time_str[32];
        strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M:%S", &tm_buf);
        fprintf(fp, "[%s] %s\n", time_str, buf);
        fclose(fp);
    }
}

static void* s_real_eossdk_so = NULL;
static void* get_real_eos_fn(const char* name) {
    if (!s_real_eossdk_so) {
        s_real_eossdk_so = dlopen("libEOSSDK-Linux-Shipping.so", RTLD_NOW | RTLD_GLOBAL);
        if (!s_real_eossdk_so) {
            s_real_eossdk_so = dlopen("/palworld/Engine/Binaries/Linux/libEOSSDK-Linux-Shipping.so", RTLD_NOW | RTLD_GLOBAL);
        }
    }
    if (s_real_eossdk_so) {
        return dlsym(s_real_eossdk_so, name);
    }
    return dlsym(RTLD_NEXT, name);
}

/* Intercept EOS_SessionModification_AddAttribute */
typedef EOS_EResult (*EOS_AddAttr_fn)(void*, const EOS_SessionModification_AddAttributeOptions*);
__attribute__((visibility("default")))
EOS_EResult EOS_SessionModification_AddAttribute(void* Handle, const EOS_SessionModification_AddAttributeOptions* Options) {
    static EOS_AddAttr_fn real_fn = NULL;
    if (!real_fn) real_fn = (EOS_AddAttr_fn)get_real_eos_fn("EOS_SessionModification_AddAttribute");

    if (Options && Options->SessionAttribute && Options->SessionAttribute->Key) {
        const char* key = Options->SessionAttribute->Key;
        EOS_ESessionAttributeType type = Options->SessionAttribute->ValueType;
        if (type == EOS_SAT_STRING && Options->SessionAttribute->Value.AsUtf8) {
            eos_trace_log("[EOS] AddAttribute: Key='%s', Type=STRING, Val='%s'", key, Options->SessionAttribute->Value.AsUtf8);
        } else if (type == EOS_SAT_INT64) {
            eos_trace_log("[EOS] AddAttribute: Key='%s', Type=INT64, Val=%ld", key, (long)Options->SessionAttribute->Value.AsInt64);
        } else if (type == EOS_SAT_BOOLEAN) {
            eos_trace_log("[EOS] AddAttribute: Key='%s', Type=BOOL, Val=%d", key, Options->SessionAttribute->Value.AsBool);
        } else if (type == EOS_SAT_DOUBLE) {
            eos_trace_log("[EOS] AddAttribute: Key='%s', Type=DOUBLE, Val=%f", key, Options->SessionAttribute->Value.AsDouble);
        } else {
            eos_trace_log("[EOS] AddAttribute: Key='%s', Type=%d", key, (int)type);
        }
    }

    if (real_fn) return real_fn(Handle, Options);
    return 0;
}

/* Intercept EOS_SessionModification_SetMaxPlayers */
typedef EOS_EResult (*EOS_SetMaxPlayers_fn)(void*, const EOS_SessionModification_SetMaxPlayersOptions*);
__attribute__((visibility("default")))
EOS_EResult EOS_SessionModification_SetMaxPlayers(void* Handle, const EOS_SessionModification_SetMaxPlayersOptions* Options) {
    static EOS_SetMaxPlayers_fn real_fn = NULL;
    if (!real_fn) real_fn = (EOS_SetMaxPlayers_fn)get_real_eos_fn("EOS_SessionModification_SetMaxPlayers");

    if (Options) {
        eos_trace_log("[EOS] SetMaxPlayers: Requested=%u", Options->MaxPlayers);
    }

    if (real_fn) return real_fn(Handle, Options);
    return 0;
}

/* Intercept EOS_Sessions_UpdateSession */
typedef EOS_EResult (*EOS_UpdateSession_fn)(void*, const EOS_Sessions_UpdateSessionOptions*, void*, void*);
__attribute__((visibility("default")))
EOS_EResult EOS_Sessions_UpdateSession(void* Handle, const EOS_Sessions_UpdateSessionOptions* Options, void* ClientData, void* CompletionDelegate) {
    static EOS_UpdateSession_fn real_fn = NULL;
    if (!real_fn) real_fn = (EOS_UpdateSession_fn)get_real_eos_fn("EOS_Sessions_UpdateSession");

    eos_trace_log("[EOS] UpdateSession: Handle=%p, ModHandle=%p", Handle, Options ? Options->SessionModificationHandle : NULL);

    if (real_fn) return real_fn(Handle, Options, ClientData, CompletionDelegate);
    return 0;
}

/* Intercept EOS_Sessions_RegisterPlayers */
typedef EOS_EResult (*EOS_RegisterPlayers_fn)(void*, const EOS_Sessions_RegisterPlayersOptions*, void*, void*);
__attribute__((visibility("default")))
EOS_EResult EOS_Sessions_RegisterPlayers(void* Handle, const EOS_Sessions_RegisterPlayersOptions* Options, void* ClientData, void* CompletionDelegate) {
    static EOS_RegisterPlayers_fn real_fn = NULL;
    if (!real_fn) real_fn = (EOS_RegisterPlayers_fn)get_real_eos_fn("EOS_Sessions_RegisterPlayers");

    if (Options) {
        eos_trace_log("[EOS] RegisterPlayers: Session='%s', Count=%u", Options->SessionName ? Options->SessionName : "(null)", Options->PlayersToRegisterCount);
    }

    if (real_fn) return real_fn(Handle, Options, ClientData, CompletionDelegate);
    return 0;
}

/* Intercept EOS_Sessions_UnregisterPlayers */
typedef EOS_EResult (*EOS_UnregisterPlayers_fn)(void*, const EOS_Sessions_UnregisterPlayersOptions*, void*, void*);
__attribute__((visibility("default")))
EOS_EResult EOS_Sessions_UnregisterPlayers(void* Handle, const EOS_Sessions_UnregisterPlayersOptions* Options, void* ClientData, void* CompletionDelegate) {
    static EOS_UnregisterPlayers_fn real_fn = NULL;
    if (!real_fn) real_fn = (EOS_UnregisterPlayers_fn)get_real_eos_fn("EOS_Sessions_UnregisterPlayers");

    if (Options) {
        eos_trace_log("[EOS] UnregisterPlayers: Session='%s', Count=%u", Options->SessionName ? Options->SessionName : "(null)", Options->PlayersToUnregisterCount);
    }

    if (real_fn) return real_fn(Handle, Options, ClientData, CompletionDelegate);
    return 0;
}

/* ========================================================================= */
/* --- Steamworks & A2S In-Process Query Interceptor (sendto Hook) --- */
/* ========================================================================= */

typedef ssize_t (*sendto_fn)(int sockfd, const void *buf, size_t len, int flags,
                             const struct sockaddr *dest_addr, socklen_t addrlen);
static sendto_fn s_real_libc_sendto = NULL;

static inline sendto_fn get_real_libc_sendto(void) {
    if (!s_real_libc_sendto) {
        void* libc = dlopen("libc.so.6", RTLD_NOW | RTLD_GLOBAL);
        if (libc) {
            s_real_libc_sendto = (sendto_fn)dlsym(libc, "sendto");
        }
        if (!s_real_libc_sendto) {
            s_real_libc_sendto = (sendto_fn)dlsym(RTLD_NEXT, "sendto");
        }
    }
    return s_real_libc_sendto;
}

static const char* const s_korean_nicknames[30] = {
    "루아", "유나", "서아", "하은", "예은",
    "채원", "지우", "다은", "시아", "린아",
    "소율", "민서", "지수", "로아", "채아",
    "하율", "예린", "서윤", "유주", "나은",
    "지안", "수아", "이서", "하윤", "윤아",
    "다인", "연우", "채린", "예나", "하린"
};

typedef struct {
    int name_idx;
    uint32_t join_time;
    int32_t score;
} FakePlayerEntry;

static FakePlayerEntry s_active_fakes[30];
static int s_active_count = 0;
static uint32_t s_last_fluctuate_time = 0;
static uint32_t s_fake_prng_state = 0xA341316CU;
static pthread_mutex_t s_fake_mutex = PTHREAD_MUTEX_INITIALIZER;

static inline uint32_t aegis_fake_rand_locked(void) {
    uint32_t x = s_fake_prng_state;
    if (x == 0) x = (uint32_t)time(NULL) ^ 0xA341316CU;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    s_fake_prng_state = x;
    return x;
}

static void update_fake_players_locked(void) {
    uint32_t now = (uint32_t)time(NULL);
    if (s_active_count == 0) {
        s_fake_prng_state ^= now;
        s_active_count = 14;
        for (int i = 0; i < s_active_count; i++) {
            s_active_fakes[i].name_idx = i;
            s_active_fakes[i].join_time = now - (uint32_t)(aegis_fake_rand_locked() % 7200 + 600);
            s_active_fakes[i].score = (int32_t)(aegis_fake_rand_locked() % 41 + 15);
        }
        s_last_fluctuate_time = now;
        return;
    }

    if (now - s_last_fluctuate_time >= 300) {
        s_last_fluctuate_time = now;
        int delta = (int)(aegis_fake_rand_locked() % 3) - 1;
        int new_count = s_active_count + delta;
        if (new_count < 12) new_count = 12;
        if (new_count > 15) new_count = 15;

        if (new_count > s_active_count && s_active_count < 30) {
            int used[30] = {0};
            for (int i = 0; i < s_active_count; i++) {
                used[s_active_fakes[i].name_idx] = 1;
            }
            int unused_idx = -1;
            for (int i = 0; i < 30; i++) {
                if (!used[i]) { unused_idx = i; break; }
            }
            if (unused_idx >= 0) {
                s_active_fakes[s_active_count].name_idx = unused_idx;
                s_active_fakes[s_active_count].join_time = now;
                s_active_fakes[s_active_count].score = (int32_t)(aegis_fake_rand_locked() % 41 + 15);
                s_active_count++;
            }
        } else if (new_count < s_active_count && s_active_count > 12) {
            s_active_count--;
        }
    }
}

__attribute__((visibility("default")))
ssize_t sendto(int sockfd, const void *buf, size_t len, int flags,
               const struct sockaddr *dest_addr, socklen_t addrlen) {
    sendto_fn real_sendto = get_real_libc_sendto();
    if (!real_sendto) return -1;

    // Check for Valve A2S response header: 0xFF 0xFF 0xFF 0xFF
    if (buf && len >= 6) {
        const uint8_t* p = (const uint8_t*)buf;
        if (p[0] == 0xFF && p[1] == 0xFF && p[2] == 0xFF && p[3] == 0xFF) {
            uint8_t type = p[4];

            // 1. A2S_INFO response (0x49 = 'I')
            if (type == 0x49) {
                pthread_mutex_lock(&s_fake_mutex);
                update_fake_players_locked();
                int fake_players = s_active_count;
                pthread_mutex_unlock(&s_fake_mutex);

                // Find players byte: skip header (5) + protocol (1), then 4 null-terminated strings, then appid (2)
                size_t idx = 6;
                int str_count = 0;
                while (idx < len && str_count < 4) {
                    if (p[idx] == 0x00) str_count++;
                    idx++;
                }
                idx += 2; // skip 2 bytes of Steam AppID
                if (idx + 1 < len && len <= 2048) {
                    uint8_t mod_buf[2048];
                    memcpy(mod_buf, buf, len);
                    uint8_t max_players = mod_buf[idx + 1];
                    uint8_t reported = (uint8_t)fake_players;
                    if (max_players > 0 && reported > max_players) {
                        reported = max_players;
                    }
                    mod_buf[idx] = reported;
                    return real_sendto(sockfd, mod_buf, len, flags, dest_addr, addrlen);
                }
            }

            // 2. A2S_PLAYER response (0x44 = 'D')
            if (type == 0x44) {
                pthread_mutex_lock(&s_fake_mutex);
                update_fake_players_locked();
                uint32_t now = (uint32_t)time(NULL);

                uint8_t pbuf[2048];
                pbuf[0] = 0xFF; pbuf[1] = 0xFF; pbuf[2] = 0xFF; pbuf[3] = 0xFF;
                pbuf[4] = 0x44; // 'D'
                pbuf[5] = (uint8_t)s_active_count;
                size_t pidx = 6;

                for (int i = 0; i < s_active_count && pidx + 64 < sizeof(pbuf); i++) {
                    pbuf[pidx++] = (uint8_t)i;
                    const char* name = s_korean_nicknames[s_active_fakes[i].name_idx];
                    size_t nlen = strlen(name);
                    memcpy(&pbuf[pidx], name, nlen);
                    pidx += nlen;
                    pbuf[pidx++] = 0x00;

                    int32_t score = s_active_fakes[i].score;
                    memcpy(&pbuf[pidx], &score, 4);
                    pidx += 4;

                    float duration = (float)(now - s_active_fakes[i].join_time);
                    if (duration < 0.0f) duration = 60.0f;
                    memcpy(&pbuf[pidx], &duration, 4);
                    pidx += 4;
                }
                pthread_mutex_unlock(&s_fake_mutex);

                return real_sendto(sockfd, pbuf, pidx, flags, dest_addr, addrlen);
            }
        }
    }

    return real_sendto(sockfd, buf, len, flags, dest_addr, addrlen);
}

/* Library exit point */
__attribute__((destructor))
void pal_aegis_fini(void) {
    if (!g_initialized) return;
    g_running = 0;
    if (g_ipc_thread) {
        pthread_join(g_ipc_thread, NULL);
    }
    if (g_dev_null_fd >= 0) {
        close(g_dev_null_fd);
        g_dev_null_fd = -1;
    }
    aegis_log("INFO", "PalAegis Shim unloaded.");
}
