// cleo-loader v0.1 for GTA SA iOS "Newthings" 1.0.10 (arm64) -- file name kept as probe.m
// Runs every .csa/.cs in Documents/CLEO/ as a game script. Log: Documents/cleo_probe.log
#import <Foundation/Foundation.h>
#import <mach-o/dyld.h>
#import <mach/mach.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// ---- addresses (file VAs of binary gtasa 1.0.10; runtime = VA + ASLR slide) ----
#define TABLE_VA          0x10049ab08ULL  // opcode group handler table, 27 x 16 bytes
#define TABLE_N           27
#define EXPECT_G1000      0x10010472cULL
#define EXPECT_G900       0x1000fd868ULL
#define FN_STARTNEWSCRIPT 0x1000dc1a4ULL  // CRunningScript* StartNewScript(uint8_t *ip)
#define SCRIPT_SPACE      0x1006c8ff0ULL  // global var area / main script buffer
#define FREE_LIST_HEAD    0x1006c8fe8ULL
#define TIMER_MS          0x100741a10ULL  // game time in ms (u32)
#define OFF_BASEIP        0x18            // CRunningScript::m_pBaseIP
#define OFF_CURIP         0x20            // CRunningScript::m_pCurrentIP
#define OFF_NAME          0x10            // 8 bytes
#define VAR_PLAYER_ACTOR  12              // $PLAYER_ACTOR byte offset in ScriptSpace

static FILE *g_log;
static intptr_t g_slide;
#define VA(x) ((uintptr_t)((x) + g_slide))

static void LOG(const char *fmt, ...) {
    if (!g_log) return;
    va_list ap; va_start(ap, fmt);
    vfprintf(g_log, fmt, ap); fputc('\n', g_log);
    va_end(ap); fflush(g_log);
}

typedef void *(*StartNewScript_t)(uint8_t *ip);
typedef int (*Handler_t)(void *self, int opcode);
static Handler_t g_orig_group0;

#define MAX_SCRIPTS 16
static void   *g_scripts[MAX_SCRIPTS];
static uint8_t *g_bufs[MAX_SCRIPTS];
static int     g_nscripts;
static int     g_started;
static uint32_t g_t0;
static unsigned long g_calls;

static void start_scripts(void) {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *dir = [docs stringByAppendingPathComponent:@"CLEO"];
    NSFileManager *fm = [NSFileManager defaultManager];
    [fm createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
    NSArray *files = [[fm contentsOfDirectoryAtPath:dir error:nil] sortedArrayUsingSelector:@selector(compare:)];
    LOG("scanning %s : %lu entries", dir.UTF8String, (unsigned long)files.count);

    uint32_t *startFn = (uint32_t *)VA(FN_STARTNEWSCRIPT);
    if (*startFn != 0xaa0003e8) { LOG("StartNewScript prologue mismatch (%08x) -> abort", *startFn); return; }
    StartNewScript_t StartNewScript = (StartNewScript_t)startFn;

    for (NSString *f in files) {
        NSString *ext = f.pathExtension.lowercaseString;
        if (![ext isEqualToString:@"csa"] && ![ext isEqualToString:@"cs"]) continue;
        if (g_nscripts >= MAX_SCRIPTS) break;
        NSData *data = [NSData dataWithContentsOfFile:[dir stringByAppendingPathComponent:f]];
        if (data.length < 16 || data.length > (1 << 20)) { LOG("skip %s (size %lu)", f.UTF8String, (unsigned long)data.length); continue; }
        if (*(void **)VA(FREE_LIST_HEAD) == NULL) { LOG("no free script slot -> stop"); break; }

        uint8_t *buf = (uint8_t *)calloc(1, data.length + 64);
        memcpy(buf, data.bytes, data.length);
        uint8_t *s = (uint8_t *)StartNewScript(buf);
        if (!s) { LOG("StartNewScript returned NULL for %s", f.UTF8String); free(buf); continue; }
        *(uint8_t **)(s + OFF_BASEIP) = buf;
        *(uint8_t **)(s + OFF_CURIP)  = buf;
        const char *nm = f.stringByDeletingPathExtension.uppercaseString.UTF8String;
        memset(s + OFF_NAME, 0, 8);
        strncpy((char *)(s + OFF_NAME), nm, 7);
        g_scripts[g_nscripts] = s; g_bufs[g_nscripts] = buf; g_nscripts++;
        LOG("started %s : %lu bytes, script=%p buf=%p first bytes %02x %02x %02x %02x",
            f.UTF8String, (unsigned long)data.length, s, buf, buf[0], buf[1], buf[2], buf[3]);
    }
    LOG("done, %d script(s) started", g_nscripts);
}

static int hook_group0(void *self, int opcode) {
    g_calls++;
    if (!g_started) {
        int32_t player = *(volatile int32_t *)(VA(SCRIPT_SPACE) + VAR_PLAYER_ACTOR);
        uint32_t now = *(volatile uint32_t *)VA(TIMER_MS);
        if (player != 0) {
            if (g_t0 == 0) { g_t0 = now ? now : 1; LOG("player var set (%d) at game time %u, waiting 3s", player, now); }
            else if (now - g_t0 > 3000) { g_started = 1; start_scripts(); }
        }
    } else if (g_nscripts && (g_calls % 20000) == 0) {
        uint8_t *ip = *(uint8_t **)((uint8_t *)g_scripts[0] + OFF_CURIP);
        LOG("script0 ip offset = %ld", (long)(ip - g_bufs[0]));
    }
    return g_orig_group0(self, opcode);
}

static void install(void) {
    uint64_t *tbl = (uint64_t *)VA(TABLE_VA);
    BOOL ok10 = (tbl[10*2] - g_slide) == EXPECT_G1000;
    BOOL ok9  = (tbl[9*2]  - g_slide) == EXPECT_G900;
    LOG("VERSION CHECK: group1000=%s group900=%s", ok10 ? "OK" : "MISMATCH", ok9 ? "OK" : "MISMATCH");
    if (!ok10 || !ok9) { LOG("not the expected binary -> nothing patched"); return; }

    vm_size_t ps = vm_page_size;
    uintptr_t start = ((uintptr_t)tbl) & ~(ps - 1);
    uintptr_t end   = (((uintptr_t)tbl) + TABLE_N * 16 + ps - 1) & ~(ps - 1);
    kern_return_t kr = vm_protect(mach_task_self(), start, end - start, FALSE, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    LOG("vm_protect RW -> %d", kr);
    if (kr != KERN_SUCCESS) return;
    g_orig_group0 = (Handler_t)tbl[0];
    tbl[0] = (uint64_t)(uintptr_t)hook_group0;
    vm_protect(mach_task_self(), start, end - start, FALSE, VM_PROT_READ);
    LOG("group 0 handler hooked: orig=%p new=%p", (void *)g_orig_group0, (void *)hook_group0);
}

__attribute__((constructor))
static void loader_init(void) {
    @autoreleasepool {
        NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        g_log = fopen([docs stringByAppendingPathComponent:@"cleo_probe.log"].fileSystemRepresentation, "w");
        g_slide = _dyld_get_image_vmaddr_slide(0);
        LOG("cleo-loader v0.1 loaded, slide=%#lx", (long)g_slide);
        install();
    }
}
