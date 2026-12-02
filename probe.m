// cleo-loader v0.2 for GTA SA iOS "Newthings" 1.0.10 (arm64) -- file name kept as probe.m
// Runs every .csa/.cs in Documents/CLEO/ as a game script. Log: Documents/cleo_probe.log
// Custom opcodes (only for scripts loaded from Documents/CLEO, other scripts are untouched):
//   2698 (0x0A8A)  WRITE_MEMORY  offset, size(1/2/4), value, vp     (like CLEO 0A8C)
//   2699 (0x0A8B)  READ_MEMORY   offset, size(1/2/4), vp -> var      (like CLEO 0A8D)
//   'offset' is relative to the game image base (file VA - 0x100000000). Writes to executable pages are refused.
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
#define FN_COLLECTPARAMS  0x1000da8f8ULL  // void CollectParameters(CRunningScript*, int n)
#define FN_GETVARPTR      0x1000daf90ULL  // int32_t* GetPointerToScriptVariable(CRunningScript*) (advances IP)
#define SCRIPT_PARAMS     0x100727170ULL  // int32_t ScriptParams[]
#define EXPECT_G2600      0x1000f4be0ULL
#define OP_WRITE_MEMORY   2698
#define OP_READ_MEMORY    2699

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
static Handler_t g_orig_group26;
typedef void (*Collect_t)(void *script, int n);
typedef int32_t *(*GetVarPtr_t)(void *script);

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


static int is_ours(void *self) {
    for (int i = 0; i < g_nscripts; i++) if (g_scripts[i] == self) return 1;
    return 0;
}

static int g_oplogs;
static int safe_write(uintptr_t addr, const void *data, size_t size) {
    vm_address_t ra = (vm_address_t)addr; vm_size_t rs = 0;
    vm_region_basic_info_data_64_t info; mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64; mach_port_t obj;
    if (vm_region_64(mach_task_self(), &ra, &rs, VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info, &cnt, &obj) != KERN_SUCCESS) return -1;
    if (ra > addr || addr + size > ra + rs) return -2;
    if (info.protection & VM_PROT_EXECUTE) return -3;              // never touch code
    vm_size_t ps = vm_page_size;
    uintptr_t p0 = addr & ~(ps - 1), p1 = (addr + size + ps - 1) & ~(ps - 1);
    if (vm_protect(mach_task_self(), p0, p1 - p0, FALSE, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) != KERN_SUCCESS) return -4;
    memcpy((void *)addr, data, size);
    vm_protect(mach_task_self(), p0, p1 - p0, FALSE, info.protection);
    return 0;
}

static int cleo_memop(void *self, int opcode) {
    Collect_t Collect = (Collect_t)VA(FN_COLLECTPARAMS);
    GetVarPtr_t GetVar = (GetVarPtr_t)VA(FN_GETVARPTR);
    int32_t *P = (int32_t *)VA(SCRIPT_PARAMS);
    uintptr_t base = (uintptr_t)_dyld_get_image_header(0);
    if (opcode == OP_READ_MEMORY) {
        Collect(self, 3);
        uintptr_t addr = base + (uint32_t)P[0]; int size = P[1];
        uint32_t val = 0; vm_size_t out = 0; kern_return_t kr = KERN_INVALID_ARGUMENT;
        if (size == 1 || size == 2 || size == 4) kr = vm_read_overwrite(mach_task_self(), addr, size, (vm_address_t)&val, &out);
        int32_t *dst = GetVar(self);
        *dst = (kr == KERN_SUCCESS) ? (int32_t)val : 0;
        if (g_oplogs++ < 30) LOG("READ_MEMORY off=%#x size=%d -> kr=%d val=%#x", (uint32_t)P[0], size, kr, val);
    } else {
        Collect(self, 4);
        uintptr_t addr = base + (uint32_t)P[0]; int size = P[1]; uint32_t val = (uint32_t)P[2];
        int r = (size == 1 || size == 2 || size == 4) ? safe_write(addr, &val, size) : -5;
        if (g_oplogs++ < 30) LOG("WRITE_MEMORY off=%#x size=%d val=%#x -> %d", (uint32_t)P[0], size, val, r);
    }
    return 0;
}

static int hook_group26(void *self, int opcode) {
    if ((opcode == OP_READ_MEMORY || opcode == OP_WRITE_MEMORY) && is_ours(self)) return cleo_memop(self, opcode);
    return g_orig_group26(self, opcode);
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
    BOOL ok26 = (tbl[26*2] - g_slide) == EXPECT_G2600;
    LOG("VERSION CHECK: group1000=%s group900=%s", ok10 ? "OK" : "MISMATCH", ok9 ? "OK" : "MISMATCH");
    if (!ok10 || !ok9 || !ok26) { LOG("not the expected binary (ok26=%d) -> nothing patched", ok26); return; }

    vm_size_t ps = vm_page_size;
    uintptr_t start = ((uintptr_t)tbl) & ~(ps - 1);
    uintptr_t end   = (((uintptr_t)tbl) + TABLE_N * 16 + ps - 1) & ~(ps - 1);
    kern_return_t kr = vm_protect(mach_task_self(), start, end - start, FALSE, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    LOG("vm_protect RW -> %d", kr);
    if (kr != KERN_SUCCESS) return;
    g_orig_group0 = (Handler_t)tbl[0];
    g_orig_group26 = (Handler_t)tbl[26*2];
    tbl[0] = (uint64_t)(uintptr_t)hook_group0;
    tbl[26*2] = (uint64_t)(uintptr_t)hook_group26;
    vm_protect(mach_task_self(), start, end - start, FALSE, VM_PROT_READ);
    LOG("group 0 handler hooked: orig=%p new=%p", (void *)g_orig_group0, (void *)hook_group0);
}

__attribute__((constructor))
static void loader_init(void) {
    @autoreleasepool {
        NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        g_log = fopen([docs stringByAppendingPathComponent:@"cleo_probe.log"].fileSystemRepresentation, "w");
        g_slide = _dyld_get_image_vmaddr_slide(0);
        LOG("cleo-loader v0.2 loaded, slide=%#lx", (long)g_slide);
        install();
    }
}
