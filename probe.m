// cleo-loader v1.7 (+Lua, teleport, blips, hit_probe, hit_scale; works with 1.0.10 and 1.0.13) for GTA SA iOS "Newthings" 1.0.10 (arm64) -- file name kept as probe.m
// Runs every .csa/.cs in Documents/CLEO/ as a game script. Log: Documents/cleo_probe.log
//
// How standard CLEO opcodes (0x0A8C and above) are supported:
//   The game's script runner only dispatches opcodes 0..2699 through a table we can hook.
//   We hook all 27 group handlers. After every opcode a CLEO script executes, the game has
//   already skipped that opcode's operands, so the instruction pointer sits exactly on the
//   next opcode. If that is a CLEO opcode (>= 2700) we rewrite its 2 bytes in OUR OWN script
//   buffer to 2699 and remember the original id; when the game dispatches it, our hook runs
//   the CLEO opcode natively. Unsupported CLEO opcodes terminate that script (logged).
// Memory opcode addresses are OFFSETS from the game image base (file VA - 0x100000000).
// Legacy numbering from v0.2 still works: 2698 = write memory, 2699 = read memory.
#import <Foundation/Foundation.h>
#import <mach-o/dyld.h>
#import <UIKit/UIKit.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import <mach/mach.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#define ENABLE_EXTERNAL_DIR 1   // 1 = ask once for a folder in Files (e.g. 'CLEO' at 'On My iPhone') and use it instead of Newthings iOS/CLEO
#define ENABLE_SHADER_HOOK 0   // 1 = dump/patch shaders (Documents/shaders, CLEO/shader_patch.txt); 0 = completely off
#include "lua.h"
#include "lauxlib.h"
#include "lualib.h"
#include <dlfcn.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>

// ---- addresses (file VAs of binary gtasa 1.0.10; runtime = VA + ASLR slide) ----
#define TABLE_VA          0x10049ab08ULL  // opcode group handler table, 27 x 16 bytes
#define TABLE_N           27
#define EXPECT_G1000      0x10010472cULL
#define EXPECT_G900       0x1000fd868ULL
#define EXPECT_G2600      0x1000f4be0ULL
#define FN_STARTNEWSCRIPT 0x1000dc1a4ULL  // CRunningScript* StartNewScript(uint8_t *ip)
#define FN_COLLECTPARAMS  0x1000da8f8ULL  // void CollectParameters(CRunningScript*, int n)
#define FN_GETVARPTR      0x1000daf90ULL  // int32_t* GetPointerToScriptVariable(CRunningScript*) (advances IP)
#define SCRIPT_PARAMS     0x100727170ULL  // int32_t ScriptParams[]
#define FN_UPDATECOMPARE  0x100100428ULL  // void UpdateCompareFlag(CRunningScript*, bool)
#define SCRIPT_SPACE      0x1006c8ff0ULL  // global var area / main script buffer
#define FREE_LIST_HEAD    0x1006c8fe8ULL
#define TIMER_MS          0x100741a10ULL  // game time in ms (u32)
#define PED_POOL          0x100734fd8ULL  // CPool<CPed>* (obj[0]=objects base, obj[8]=flags)
#define SIZEOF_PED        0x9c8
#define OFF_BASEIP        0x18            // CRunningScript::m_pBaseIP
#define OFF_CURIP         0x20            // CRunningScript::m_pCurrentIP
#define OFF_NAME          0x10            // 8 bytes
#define VAR_PLAYER_ACTOR  12              // $PLAYER_ACTOR byte offset in ScriptSpace
#define OP_TERMINATE      0x004E
#define PLACEHOLDER_OP    2699            // opcode number we patch CLEO opcodes to (reaches group 26)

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
typedef void (*Collect_t)(void *script, int n);
typedef int32_t *(*GetVarPtr_t)(void *script);
typedef void (*SetCond_t)(void *script, int cond);
static Handler_t g_orig[TABLE_N];

#define MAX_SCRIPTS 16
#define MAX_PATCHES 512
typedef struct { uint32_t pos; uint16_t id; } Patch;
typedef struct { uint8_t *buf; size_t size; int npatch; Patch p[MAX_PATCHES]; } ScriptInfo;
static void       *g_scripts[MAX_SCRIPTS];
static ScriptInfo  g_info[MAX_SCRIPTS];
static int     g_nscripts;
static int     g_started;
static uint32_t g_t0;
static void maybe_patch(int idx);

// ---- read-only diagnostics: dump the player ped struct + what its pointers point to ----
static int readable(uintptr_t p) {
    uint8_t b; vm_size_t out = 0;
    return vm_read_overwrite(mach_task_self(), p, 1, (vm_address_t)&b, &out) == KERN_SUCCESS;
}
static void hexdump(const char *tag, uintptr_t addr, size_t len) {
    uint8_t buf[0xa00]; vm_size_t out = 0;
    if (len > sizeof(buf)) len = sizeof(buf);
    if (vm_read_overwrite(mach_task_self(), addr, len, (vm_address_t)buf, &out) != KERN_SUCCESS) { LOG("%s: unreadable", tag); return; }
    for (size_t i = 0; i < len; i += 16) {
        char line[128]; int n = 0;
        for (size_t j = 0; j < 16 && i + j < len; j++) n += snprintf(line + n, sizeof(line) - n, "%02x ", buf[i + j]);
        LOG("%s +%03zx: %s", tag, i, line);
    }
}
__attribute__((unused)) static void dump_player(void) {
    uint64_t pool = *(uint64_t *)VA(PED_POOL);
    if (!pool || !readable(pool)) { LOG("dump: ped pool unreadable"); return; }
    uint64_t objs = *(uint64_t *)pool;
    uint64_t flags = *(uint64_t *)(pool + 8);
    if (!objs || !flags || !readable(objs) || !readable(flags)) { LOG("dump: pool contents unreadable"); return; }
    int32_t handle = *(int32_t *)(VA(SCRIPT_SPACE) + VAR_PLAYER_ACTOR);
    uintptr_t ped = (uintptr_t)(objs + (uint64_t)(handle >> 8) * SIZEOF_PED);
    LOG("dump: pool=%#llx objs=%#llx flags=%#llx handle=%#x ped=%#lx flagbyte=%02x", (unsigned long long)pool,
        (unsigned long long)objs, (unsigned long long)flags, handle, (long)ped, *(uint8_t *)(flags + (handle >> 8)));
    hexdump("PED", ped, SIZEOF_PED);
    int shown = 0;
    for (size_t off = 0; off < SIZEOF_PED && shown < 40; off += 8) {
        uint64_t v = *(uint64_t *)(ped + off);
        if (v < 0x100000000ULL || v > 0x400000000ULL || !readable(v)) continue;
        char tag[32]; snprintf(tag, sizeof(tag), "PED+%03zx->%#llx", off, (unsigned long long)v);
        hexdump(tag, v, 0x60); shown++;
    }
    LOG("dump: done (%d pointers followed)", shown);
}


// ============ optional external folder (a folder the user picks once in the Files app) ============
#if ENABLE_EXTERNAL_DIR
static NSString *g_ext_base;                       // chosen folder path (security scoped), or nil
static NSString * const kBookmarkKey = @"cleo_ext_bookmark";
static NSString * const kDeclinedKey = @"cleo_ext_declined";

static void switch_log_to(NSString *base) {
    FILE *f = fopen([base stringByAppendingPathComponent:@"cleo_probe.log"].fileSystemRepresentation, "w");
    if (!f) { LOG("cannot create log in %s", base.UTF8String); return; }
    LOG("log continues in %s/cleo_probe.log", base.UTF8String);
    FILE *old = g_log; g_log = f;
    if (old) fclose(old);
    LOG("log is now in the chosen folder");
}
static void resolve_external(void) {
    NSData *bm = [[NSUserDefaults standardUserDefaults] dataForKey:kBookmarkKey];
    if (!bm) return;
    BOOL stale = NO; NSError *err = nil;
    NSURL *u = [NSURL URLByResolvingBookmarkData:bm options:0 relativeToURL:nil bookmarkDataIsStale:&stale error:&err];
    if (!u) { LOG("bookmark could not be resolved: %s", err.localizedDescription.UTF8String); return; }
    BOOL ok = [u startAccessingSecurityScopedResource];
    g_ext_base = u.path;
    LOG("external folder: %s (access=%d stale=%d)", g_ext_base.UTF8String, ok, stale);
    switch_log_to(g_ext_base);
}

@interface CleoPick : NSObject <UIDocumentPickerDelegate>
@end
@implementation CleoPick
- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    NSURL *u = urls.firstObject; if (!u) return;
    BOOL ok = [u startAccessingSecurityScopedResource];
    NSError *err = nil;
    NSData *bm = [u bookmarkDataWithOptions:0 includingResourceValuesForKeys:nil relativeToURL:nil error:&err];
    if (bm) [[NSUserDefaults standardUserDefaults] setObject:bm forKey:kBookmarkKey];
    g_ext_base = u.path;
    LOG("picked folder %s (access=%d, bookmark=%d)", g_ext_base.UTF8String, ok, bm != nil);
    switch_log_to(g_ext_base);
    LOG("restart the game once so the scripts in this folder are loaded");
}
- (void)documentPickerWasCancelled:(UIDocumentPickerViewController *)controller {
    [[NSUserDefaults standardUserDefaults] setBool:YES forKey:kDeclinedKey];
    LOG("folder picker cancelled - using Newthings iOS/CLEO from now on");
}
@end
static CleoPick *g_pick;

static UIViewController *top_vc(void) {
    UIWindow *win = nil;
    for (UIScene *sc in UIApplication.sharedApplication.connectedScenes) {
        if (![sc isKindOfClass:UIWindowScene.class]) continue;
        for (UIWindow *w in ((UIWindowScene *)sc).windows) if (w.isKeyWindow) { win = w; break; }
        if (win) break;
    }
    UIViewController *vc = win.rootViewController;
    while (vc.presentedViewController) vc = vc.presentedViewController;
    return vc;
}
static void maybe_ask_folder(void) {
    if (g_ext_base || [[NSUserDefaults standardUserDefaults] boolForKey:kDeclinedKey]) return;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 6 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
        if (g_ext_base) return;
        UIViewController *vc = top_vc();
        if (!vc) { LOG("no view controller available for the folder picker"); return; }
        UIDocumentPickerViewController *p = nil;
        if (@available(iOS 14.0, *)) {
            p = [[UIDocumentPickerViewController alloc] initForOpeningContentTypes:@[UTTypeFolder]];   // proper folder picker
            p.allowsMultipleSelection = NO;
        } else {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
            p = [[UIDocumentPickerViewController alloc] initWithDocumentTypes:@[@"public.folder"] inMode:UIDocumentPickerModeOpen];
#pragma clang diagnostic pop
        }
        g_pick = [CleoPick new]; p.delegate = g_pick;
        LOG("showing the folder picker");
        [vc presentViewController:p animated:YES completion:nil];
    });
}
#endif

static void cl_lua_add_script(const char *path, const char *name);
static void make_tp_script(StartNewScript_t St);
static char g_cleo_dir[1024];
static void start_scripts(void) {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *dir = [docs stringByAppendingPathComponent:@"CLEO"];
#if ENABLE_EXTERNAL_DIR
    if (g_ext_base) dir = g_ext_base;                 // scripts live directly in the folder the user picked
#endif
    NSFileManager *fm = [NSFileManager defaultManager];
    [fm createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
    NSArray *files = [[fm contentsOfDirectoryAtPath:dir error:nil] sortedArrayUsingSelector:@selector(compare:)];
    LOG("scanning %s : %lu entries", dir.UTF8String, (unsigned long)files.count);

    uint32_t *startFn = (uint32_t *)VA(FN_STARTNEWSCRIPT);
    if (*startFn != 0xaa0003e8) { LOG("StartNewScript prologue mismatch (%08x) -> abort", *startFn); return; }
    StartNewScript_t StartNewScript = (StartNewScript_t)startFn;
    strlcpy(g_cleo_dir, dir.fileSystemRepresentation, sizeof(g_cleo_dir));
    make_tp_script(StartNewScript);

    for (NSString *f in files) {
        NSString *ext = f.pathExtension.lowercaseString;
        if ([ext isEqualToString:@"lua"]) { cl_lua_add_script([dir stringByAppendingPathComponent:f].fileSystemRepresentation, f.UTF8String); continue; }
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
        int idx = g_nscripts;
        g_info[idx].buf = buf; g_info[idx].size = data.length; g_info[idx].npatch = 0;
        g_scripts[idx] = s; g_nscripts++;
        maybe_patch(idx);
        LOG("started %s : %lu bytes, script=%p buf=%p first bytes %02x %02x %02x %02x",
            f.UTF8String, (unsigned long)data.length, s, buf, buf[0], buf[1], buf[2], buf[3]);
    }
    LOG("done, %d script(s) started", g_nscripts);
}

// ---- memory helpers ----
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

// ---- CLEO opcode implementations ----
static int g_oplogs, g_ae1logs;
static int g_find_idx[MAX_SCRIPTS];
static int script_index(void *self);
static int exec_cleo(void *self, int id) {
    Collect_t Collect = (Collect_t)VA(FN_COLLECTPARAMS);
    GetVarPtr_t GetVar = (GetVarPtr_t)VA(FN_GETVARPTR);
    int32_t *P = (int32_t *)VA(SCRIPT_PARAMS);
    uintptr_t base = (uintptr_t)_dyld_get_image_header(0);
    switch (id) {
    case 0x0A8C: {  // write_memory addr size value vp
        Collect(self, 4);
        uintptr_t addr = base + (uint32_t)P[0]; int size = P[1]; uint32_t val = (uint32_t)P[2];
        int r = (size == 1 || size == 2 || size == 4) ? safe_write(addr, &val, size) : -5;
        if (g_oplogs++ < 40) LOG("0A8C write_memory off=%#x size=%d val=%#x -> %d", (uint32_t)P[0], size, val, r);
        return 0; }
    case 0x0A8D: {  // read_memory addr size vp -> var
        Collect(self, 3);
        uintptr_t addr = base + (uint32_t)P[0]; int size = P[1];
        uint32_t val = 0; vm_size_t out = 0; kern_return_t kr = KERN_INVALID_ARGUMENT;
        if (size == 1 || size == 2 || size == 4) kr = vm_read_overwrite(mach_task_self(), addr, size, (vm_address_t)&val, &out);
        *GetVar(self) = (kr == KERN_SUCCESS) ? (int32_t)val : 0;
        if (g_oplogs++ < 40) LOG("0A8D read_memory off=%#x size=%d -> kr=%d val=%#x", (uint32_t)P[0], size, kr, val);
        return 0; }
    case 0x0A8E: case 0x0A8F: case 0x0A90: case 0x0A91: {  // int: res = a (+,-,*,/) b
        Collect(self, 2);
        int32_t a = P[0], b = P[1], r = 0;
        if (id == 0x0A8E) r = (int32_t)((uint32_t)a + (uint32_t)b);
        else if (id == 0x0A8F) r = (int32_t)((uint32_t)a - (uint32_t)b);
        else if (id == 0x0A90) r = (int32_t)((uint32_t)a * (uint32_t)b);
        else r = b ? a / b : 0;
        *GetVar(self) = r;
        if (g_oplogs++ < 40) LOG("CLEO %04X (%d, %d) -> %d", id, a, b, r);
        return 0; }
    case 0x0AE1: {  // 0AE1: res = random_actor_near_point x y z radius find_next pass_deads   (player excluded)
        Collect(self, 6);
        float x, y, z, r; memcpy(&x, &P[0], 4); memcpy(&y, &P[1], 4); memcpy(&z, &P[2], 4); memcpy(&r, &P[3], 4);
        int passDeads = P[5];
        int si = script_index(self);
        int start = (P[4] && si >= 0 && si < MAX_SCRIPTS) ? g_find_idx[si] + 1 : 0;   // find_next: continue after last result
        uint64_t pool = *(uint64_t *)VA(PED_POOL);
        int32_t found = -1; int cnt = 0, n = 0, used = 0; float best = 1e30f;
        if (pool && readable(pool)) {
            uint64_t objs = *(uint64_t *)pool, flags = *(uint64_t *)(pool + 8);
            n = *(int32_t *)(pool + 0x10);
            if (n < 0 || n > 4000) n = 0;                       // sanity: unknown layout -> find nothing
            int32_t player = *(int32_t *)(VA(SCRIPT_SPACE) + VAR_PLAYER_ACTOR);
            for (int i = start; i < n && objs && flags; i++) {
                uint8_t fb = *(uint8_t *)(flags + i);
                if (fb & 0x80) continue;                         // free slot
                int32_t handle = (i << 8) | fb;
                if (handle == player) continue;
                uintptr_t ped = (uintptr_t)(objs + (uint64_t)i * SIZEOF_PED);
                uint64_t mp = *(uint64_t *)(ped + 0x18);         // CMatrix*, position at +0x30
                if (!mp || !readable(mp) || !readable(mp + 0x3f)) continue;
                float *pos = (float *)(mp + 0x30);
                float dx = pos[0] - x, dy = pos[1] - y, dz = pos[2] - z;
                float d2 = dx * dx + dy * dy + dz * dz;
                used++; if (d2 < best) best = d2;
                if (d2 > r * r) continue;
                if (!passDeads && *(float *)(ped + 0x6ac) <= 0.0f) continue;   // health
                cnt++; found = handle; if (si >= 0 && si < MAX_SCRIPTS) g_find_idx[si] = i; break;
            }
        }
        *GetVar(self) = found;
        ((SetCond_t)VA(FN_UPDATECOMPARE))(self, found != -1);
        if (found != -1 && g_ae1logs++ < 25) LOG("CLEO 0AE1 near (%.1f %.1f %.1f) r=%.2f pool=%d others_alive=%d nearest=%.1f -> candidates=%d found=%#x", x, y, z, r, n, used, used ? sqrtf(best) : -1.0f, cnt, found);
        return 0; }
    case 0x0AB0: {  // key_pressed key -> condition (no keyboard on iOS: always false)
        Collect(self, 1);
        ((SetCond_t)VA(FN_UPDATECOMPARE))(self, 0);
        if (g_oplogs++ < 40) LOG("CLEO 0AB0 key_pressed %d -> false", P[0]);
        return 0; }
    default: {
        LOG("UNSUPPORTED CLEO opcode %04X -> terminating this script", id);
        return g_orig[0](self, OP_TERMINATE); }
    }
}

// ---- patching CLEO opcodes in our own script buffers ----
static int script_index(void *self) {
    for (int i = 0; i < g_nscripts; i++)
        if (g_scripts[i] == self && *(uint8_t **)((uint8_t *)self + OFF_BASEIP) == g_info[i].buf) return i;
    return -1;
}
static int find_patch(ScriptInfo *si, uint32_t pos) {
    for (int i = 0; i < si->npatch; i++) if (si->p[i].pos == pos) return i;
    return -1;
}
static int g_patchlogs;
static void maybe_patch(int idx) {
    ScriptInfo *si = &g_info[idx];
    uint8_t *ip = *(uint8_t **)((uint8_t *)g_scripts[idx] + OFF_CURIP);
    if (ip < si->buf || ip + 2 > si->buf + si->size) return;
    uint16_t raw = *(uint16_t *)ip;
    uint16_t id = raw & 0x7fff;
    if (id < 2700) return;
    if (si->npatch >= MAX_PATCHES) { *(uint16_t *)ip = (raw & 0x8000) | OP_TERMINATE; return; }
    si->p[si->npatch].pos = (uint32_t)(ip - si->buf);
    si->p[si->npatch].id = id;
    si->npatch++;
    *(uint16_t *)ip = (raw & 0x8000) | PLACEHOLDER_OP;
    if (g_patchlogs++ < 40) LOG("patched CLEO opcode %04X at script %d pos %u", id, idx, (unsigned)(ip - si->buf));
}


// ============================ Lua scripting (.lua in Documents/CLEO) ============================
// Each .lua file runs as a coroutine on the game's script thread. Scripts MUST call wait(ms) in loops.
// API:  log(x)  wait(ms)  time()  player()  ped_pos(h)->x,y,z  ped_health(h)  set_ped_health(h,hp)
//       peds_near(x,y,z,r[,include_dead]) -> {handles}   mem_read(off[,size])   mem_write(off,size,value)
//       teleport(x,y,z)  file_read(name)  file_write(name,text)  file_append(name,text)  (files live in Documents/CLEO)
//       (mem offsets are relative to the game image base, like the CLEO opcodes 0A8C/0A8D)
#define MAX_LUA 16
typedef struct { lua_State *co; int ref; uint32_t wake; int dead; char name[48]; } LuaThread;
static lua_State *g_L;
static LuaThread g_lt[MAX_LUA];
static int g_nlt, g_in_lua;
static uint32_t g_lua_last_ms;

static uintptr_t ped_of(int32_t h) {
    uint64_t pool = *(uint64_t *)VA(PED_POOL);
    if (!pool || !readable(pool)) return 0;
    uint64_t objs = *(uint64_t *)pool, flags = *(uint64_t *)(pool + 8);
    int n = *(int32_t *)(pool + 0x10), i = h >> 8;
    if (!objs || !flags || n <= 0 || n > 4000 || i < 0 || i >= n) return 0;
    uint8_t fb = *(uint8_t *)(flags + i);
    if ((fb & 0x80) || fb != (uint8_t)(h & 0xff)) return 0;
    return (uintptr_t)(objs + (uint64_t)i * SIZEOF_PED);
}
static float *ped_xyz(uintptr_t ped) {
    uint64_t mp = *(uint64_t *)(ped + 0x18);
    if (!mp || !readable(mp) || !readable(mp + 0x3f)) return NULL;
    return (float *)(mp + 0x30);
}
static int l_log(lua_State *L) { const char *s = luaL_tolstring(L, 1, NULL); LOG("[lua] %s", s); return 0; }
static int l_wait(lua_State *L) { lua_pushinteger(L, luaL_optinteger(L, 1, 0)); return lua_yield(L, 1); }
static int l_time(lua_State *L) { lua_pushinteger(L, *(volatile uint32_t *)VA(TIMER_MS)); return 1; }
static int l_player(lua_State *L) { lua_pushinteger(L, *(volatile int32_t *)(VA(SCRIPT_SPACE) + VAR_PLAYER_ACTOR)); return 1; }
static int l_ped_pos(lua_State *L) {
    uintptr_t p = ped_of((int32_t)luaL_checkinteger(L, 1)); float *xyz = p ? ped_xyz(p) : NULL;
    if (!xyz) { lua_pushnil(L); return 1; }
    lua_pushnumber(L, xyz[0]); lua_pushnumber(L, xyz[1]); lua_pushnumber(L, xyz[2]); return 3;
}
static int l_ped_health(lua_State *L) {
    uintptr_t p = ped_of((int32_t)luaL_checkinteger(L, 1));
    if (!p) { lua_pushnil(L); return 1; }
    lua_pushnumber(L, *(float *)(p + 0x6ac)); return 1;
}
static int l_set_ped_health(lua_State *L) {
    uintptr_t p = ped_of((int32_t)luaL_checkinteger(L, 1)); float hp = (float)luaL_checknumber(L, 2);
    if (!p) { lua_pushboolean(L, 0); return 1; }
    *(float *)(p + 0x6ac) = hp; lua_pushboolean(L, 1); return 1;
}
static int l_peds_near(lua_State *L) {
    float x = (float)luaL_checknumber(L, 1), y = (float)luaL_checknumber(L, 2), z = (float)luaL_checknumber(L, 3), r = (float)luaL_checknumber(L, 4);
    int dead = lua_toboolean(L, 5), k = 0;
    lua_newtable(L);
    uint64_t pool = *(uint64_t *)VA(PED_POOL);
    if (!pool || !readable(pool)) return 1;
    uint64_t objs = *(uint64_t *)pool, flags = *(uint64_t *)(pool + 8);
    int n = *(int32_t *)(pool + 0x10);
    int32_t player = *(int32_t *)(VA(SCRIPT_SPACE) + VAR_PLAYER_ACTOR);
    if (!objs || !flags || n <= 0 || n > 4000) return 1;
    for (int i = 0; i < n; i++) {
        uint8_t fb = *(uint8_t *)(flags + i);
        if (fb & 0x80) continue;
        int32_t h = (i << 8) | fb; if (h == player) continue;
        uintptr_t ped = (uintptr_t)(objs + (uint64_t)i * SIZEOF_PED);
        float *p = ped_xyz(ped); if (!p) continue;
        float dx = p[0] - x, dy = p[1] - y, dz = p[2] - z;
        if (dx * dx + dy * dy + dz * dz > r * r) continue;
        if (!dead && *(float *)(ped + 0x6ac) <= 0.0f) continue;
        lua_pushinteger(L, h); lua_rawseti(L, -2, ++k);
    }
    return 1;
}
static int l_mem_read(lua_State *L) {
    uint32_t off = (uint32_t)luaL_checkinteger(L, 1); int size = (int)luaL_optinteger(L, 2, 4);
    uint32_t val = 0; vm_size_t out = 0;
    if ((size != 1 && size != 2 && size != 4) ||
        vm_read_overwrite(mach_task_self(), (uintptr_t)_dyld_get_image_header(0) + off, size, (vm_address_t)&val, &out) != KERN_SUCCESS) { lua_pushnil(L); return 1; }
    lua_pushinteger(L, val); return 1;
}
static int l_mem_write(lua_State *L) {
    uint32_t off = (uint32_t)luaL_checkinteger(L, 1); int size = (int)luaL_checkinteger(L, 2); uint32_t val = (uint32_t)luaL_checkinteger(L, 3);
    int r = (size == 1 || size == 2 || size == 4) ? safe_write((uintptr_t)_dyld_get_image_header(0) + off, &val, size) : -5;
    lua_pushboolean(L, r == 0); return 1;
}

// ---- teleport support: run a vanilla opcode from native code through a hidden helper script ----
static void *g_tp_script; static uint8_t *g_tp_buf;
static void make_tp_script(StartNewScript_t St) {
    if (*(void **)VA(FREE_LIST_HEAD) == NULL) { LOG("tp helper: no free script slot"); return; }
    static const uint8_t code[] = { 0x00,0x00, 0x01,0x00,0x05,0xff,0x7f, 0x02,0x00,0x01,0xfe,0xff,0xff,0xff };  // NOP; loop: WAIT 32767; GOTO -2
    uint8_t *buf = (uint8_t *)calloc(1, 160);
    memcpy(buf, code, sizeof(code));
    uint8_t *s = (uint8_t *)St(buf);
    if (!s) { free(buf); LOG("tp helper: StartNewScript failed"); return; }
    *(uint8_t **)(s + OFF_BASEIP) = buf; *(uint8_t **)(s + OFF_CURIP) = buf;
    memset(s + OFF_NAME, 0, 8); strncpy((char *)(s + OFF_NAME), "TELEPRT", 7);
    g_tp_script = s; g_tp_buf = buf;
    LOG("tp helper script ready: %p", (void *)s);
}
// operands: optional player-actor variable, then nf float literals
static int run_opcode(int op, int with_actor, const float *f, int nf) {
    if (!g_tp_script) return -1;
    uint8_t *p = g_tp_buf + 32; int n = 0;
    if (with_actor) { p[n++] = 2; p[n++] = VAR_PLAYER_ACTOR; p[n++] = 0; }
    for (int i = 0; i < nf; i++) { p[n++] = 6; memcpy(p + n, &f[i], 4); n += 4; }
    uint8_t *s = (uint8_t *)g_tp_script;
    uint8_t *saved = *(uint8_t **)(s + OFF_CURIP);
    *(uint8_t **)(s + OFF_CURIP) = p;
    int r = g_orig[op / 100](g_tp_script, op);
    *(uint8_t **)(s + OFF_CURIP) = saved;
    return r;
}
static int l_teleport(lua_State *L) {
    float x = (float)luaL_checknumber(L, 1), y = (float)luaL_checknumber(L, 2), z = (float)luaL_checknumber(L, 3);
    float xyz[3] = { x, y, z }, xy[2] = { x, y };
    if (!g_tp_script) { lua_pushboolean(L, 0); return 1; }
    run_opcode(0x03CB, 0, xyz, 3);   // load_scene x y z   (stream the destination in first)
    run_opcode(0x04E4, 0, xy, 2);    // request collision at x y
    run_opcode(0x00A1, 1, xyz, 3);   // set_char_coordinates player x y z
    LOG("[teleport] -> %.1f %.1f %.1f", x, y, z);
    lua_pushboolean(L, 1); return 1;
}
// text files, restricted to Documents/CLEO/
static int safe_fname(const char *n) { return n && *n && !strchr(n, '/') && !strstr(n, ".."); }
static int l_file_read(lua_State *L) {
    const char *n = luaL_checkstring(L, 1); char path[1300]; static char data[65536];
    if (!safe_fname(n) || !g_cleo_dir[0]) { lua_pushnil(L); return 1; }
    snprintf(path, sizeof(path), "%s/%s", g_cleo_dir, n);
    FILE *f = fopen(path, "rb"); if (!f) { lua_pushnil(L); return 1; }
    size_t k = fread(data, 1, sizeof(data), f); fclose(f);
    lua_pushlstring(L, data, k); return 1;
}
static int file_put(lua_State *L, const char *mode) {
    const char *n = luaL_checkstring(L, 1); size_t len; const char *txt = luaL_checklstring(L, 2, &len); char path[1300];
    if (!safe_fname(n) || !g_cleo_dir[0]) { lua_pushboolean(L, 0); return 1; }
    snprintf(path, sizeof(path), "%s/%s", g_cleo_dir, n);
    FILE *f = fopen(path, mode); if (!f) { lua_pushboolean(L, 0); return 1; }
    fwrite(txt, 1, len, f); fclose(f); lua_pushboolean(L, 1); return 1;
}
static int l_file_write(lua_State *L)  { return file_put(L, "wb"); }
static int l_file_append(lua_State *L) { return file_put(L, "ab"); }

// ---- research tool: snapshot the game's global data and diff it (to locate the map waypoint) ----
#define SNAP_BASE 0x1004b8000ULL
#define SNAP_SIZE 0x4ec000
static uint32_t *g_snap[5];
static int l_snap(lua_State *L) {
    int i = (int)luaL_checkinteger(L, 1);
    if (i < 1 || i > 4) return 0;
    if (!g_snap[i]) g_snap[i] = (uint32_t *)malloc(SNAP_SIZE);
    if (!g_snap[i]) { LOG("snap %d: out of memory", i); return 0; }
    uintptr_t base = VA(SNAP_BASE);
    for (size_t off = 0; off < SNAP_SIZE; off += 0x10000) {
        vm_size_t out = 0, n = (SNAP_SIZE - off) < 0x10000 ? (SNAP_SIZE - off) : 0x10000;
        if (vm_read_overwrite(mach_task_self(), base + off, n, (vm_address_t)((uint8_t *)g_snap[i] + off), &out) != KERN_SUCCESS)
            memset((uint8_t *)g_snap[i] + off, 0, n);
    }
    LOG("snapshot %d taken (%d KB)", i, SNAP_SIZE / 1024);
    return 0;
}
static int coordish(uint32_t v) {
    float f; memcpy(&f, &v, 4);
    return f == f && f > -3500.0f && f < 3500.0f && fabsf(f) >= 1.0f && (v & 0x7f800000) != 0;
}
// words stable between snapshots b and c, different from a and from d, that look like world coordinates
static int l_report(lua_State *L) {
    int a = (int)luaL_checkinteger(L, 1), b = (int)luaL_checkinteger(L, 2), c = (int)luaL_checkinteger(L, 3), d = (int)luaL_checkinteger(L, 4);
    if (!g_snap[a] || !g_snap[b] || !g_snap[c] || !g_snap[d]) { LOG("report: missing snapshot"); return 0; }
    uint32_t *A = g_snap[a], *B = g_snap[b], *C = g_snap[c], *D = g_snap[d];
    size_t n = SNAP_SIZE / 4; int shown = 0, singles = 0;
    #define CAND(j) (B[j] == C[j] && A[j] != B[j] && D[j] != B[j] && coordish(B[j]))
    for (size_t j = 0; j + 1 < n; j++) {
        if (!CAND(j)) continue;
        if (CAND(j + 1) && shown < 80) {
            float f[4]; memcpy(&f[0], &A[j], 4); memcpy(&f[1], &A[j+1], 4); memcpy(&f[2], &B[j], 4); memcpy(&f[3], &B[j+1], 4);
            float g0, g1; memcpy(&g0, &D[j], 4); memcpy(&g1, &D[j+1], 4);
            LOG("PAIR off=%#llx  before=(%g,%g) with=(%g,%g) after=(%g,%g)  third=%s",
                (unsigned long long)(SNAP_BASE + j * 4 - 0x100000000ULL), f[0], f[1], f[2], f[3], g0, g1, (j + 2 < n && CAND(j + 2)) ? "yes" : "no");
            shown++;
        } else singles++;
    }
    LOG("report done: %d pairs shown, %d other single candidates", shown, singles);
    return 0;
}

// ---- waypoint finder: snapshot the game's data segment several times and report words that go A -> B -> A ----
#define SCAN_START 0x1004b8000ULL
#define SCAN_SIZE  0x4ec000
#define SCAN_MAX   16
static uint32_t *g_scan[SCAN_MAX]; static int g_nscan;
static int l_scan_snap(lua_State *L) {
    if (g_nscan >= SCAN_MAX) { lua_pushboolean(L, 0); return 1; }
    uint32_t *buf = (uint32_t *)malloc(SCAN_SIZE);
    if (!buf) { lua_pushboolean(L, 0); return 1; }
    for (size_t off = 0; off < SCAN_SIZE; off += 0x10000) {
        size_t chunk = SCAN_SIZE - off < 0x10000 ? SCAN_SIZE - off : 0x10000; vm_size_t out = 0;
        if (vm_read_overwrite(mach_task_self(), VA(SCAN_START) + off, chunk, (vm_address_t)((uint8_t *)buf + off), &out) != KERN_SUCCESS)
            memset((uint8_t *)buf + off, 0, chunk);
    }
    g_scan[g_nscan++] = buf; lua_pushinteger(L, g_nscan); return 1;
}
static int l_scan_analyze(lua_State *L) {
    int n = g_nscan;
    if (n < 6) { LOG("scan: need at least 6 snapshots, have %d", n); return 0; }
    size_t words = SCAN_SIZE / 4; int total = 0;
    for (int pass = 0; pass < 2; pass++) {              // pass 0: values that look like map coordinates, pass 1: the rest
        int shown = 0;
        for (size_t w = 0; w < words && shown < 200; w++) {
            uint32_t rv[4]; int rl[4], nr = 0;
            for (int i = 0; i < n; i++) {
                uint32_t v = g_scan[i][w];
                if (nr == 0 || rv[nr - 1] != v) { if (nr == 3) { nr = 4; break; } rv[nr] = v; rl[nr] = 1; nr++; }
                else rl[nr - 1]++;
            }
            if (nr != 3 || rv[0] != rv[2] || rl[0] < 2 || rl[1] < 2 || rl[2] < 2) continue;
            float f; memcpy(&f, &rv[1], 4);
            int floaty = (isfinite(f) && fabsf(f) > 1.0f && fabsf(f) <= 3500.0f);
            if ((pass == 0) != floaty) continue;
            LOG("WPCAND%s off=%#llx before/after=%08x -> %08x (as float %.3f) runs=%d,%d,%d", floaty ? "*" : " ",
                (unsigned long long)(SCAN_START - 0x100000000ULL) + w * 4, rv[0], rv[1], f, rl[0], rl[1], rl[2]);
            shown++; total++;
        }
    }
    LOG("scan: %d candidate word(s) listed (snapshots=%d)", total, n);
    return 0;
}

// ---- radar blips: CRadar::ms_RadarTrace (found via the create-blip opcode 0167 -> SetCoordBlip at 0x1001f47d4) ----
// entry = 0x30 bytes, 250 entries: +0 color, +4 entity, +8 x,y,z (floats), +0x14 counter(u16), +0x28 sprite(u8),
//         +0x29 flags (bit1 = in use), +0x2a more flags.  Handle = counter<<16 | index.
#define RADAR_TRACE  0x100791bf0ULL
#define RADAR_N      250
#define RADAR_STRIDE 0x30
static int l_blips(lua_State *L) {
    lua_newtable(L);
    uint8_t *base = (uint8_t *)VA(RADAR_TRACE); int k = 0;
    if (!readable((uintptr_t)base) || !readable((uintptr_t)base + RADAR_N * RADAR_STRIDE - 1)) return 1;
    for (int i = 0; i < RADAR_N; i++) {
        uint8_t *e = base + i * RADAR_STRIDE;
        if (!(e[0x29] & 2)) continue;                              // not in use
        float x, y, z; uint32_t color, ent; uint16_t counter;
        memcpy(&color, e, 4); memcpy(&ent, e + 4, 4); memcpy(&x, e + 8, 4); memcpy(&y, e + 12, 4); memcpy(&z, e + 16, 4); memcpy(&counter, e + 0x14, 2);
        lua_newtable(L);
        lua_pushinteger(L, i);              lua_setfield(L, -2, "i");
        lua_pushnumber(L, x);               lua_setfield(L, -2, "x");
        lua_pushnumber(L, y);               lua_setfield(L, -2, "y");
        lua_pushnumber(L, z);               lua_setfield(L, -2, "z");
        lua_pushinteger(L, color);          lua_setfield(L, -2, "color");
        lua_pushinteger(L, ent);            lua_setfield(L, -2, "entity");
        lua_pushinteger(L, e[0x28]);        lua_setfield(L, -2, "sprite");
        lua_pushinteger(L, e[0x29]);        lua_setfield(L, -2, "flags");
        lua_pushinteger(L, e[0x2a]);        lua_setfield(L, -2, "flags2");
        lua_pushinteger(L, ((int)counter << 16) | i); lua_setfield(L, -2, "handle");
        lua_rawseti(L, -2, ++k);
    }
    return 1;
}

// ---- hitbox research: locate CPedModelInfo objects and look for the hit sphere arrays ----
#define PEDMODELINFO_VPTR 0x1004a6a50ULL   // vptr value of CPedModelInfo objects (from RTTI)
static int find_spheres(const uint8_t *buf, size_t len, const char *tag) {
    int found = 0;
    for (size_t o = 0; o + 20 * 6 <= len; o += 4) {
        int k = 0;
        while (o + 20 * (k + 1) <= len) {
            float f[4]; memcpy(f, buf + o + 20 * k, 16);
            if (!(isfinite(f[0]) && isfinite(f[1]) && isfinite(f[2]) && isfinite(f[3]))) break;
            if (fabsf(f[0]) > 2.5f || fabsf(f[1]) > 2.5f || fabsf(f[2]) > 2.5f || f[3] < 0.04f || f[3] > 0.8f) break;
            k++;
        }
        if (k >= 6) {
            float f0[4]; memcpy(f0, buf + o, 16);
            LOG("  SPHERES? %s +%#zx: %d records, first (%.2f %.2f %.2f r=%.3f)", tag, o, k, f0[0], f0[1], f0[2], f0[3]);
            found++; o += 20 * k - 4;
        }
    }
    return found;
}
static int l_hit_probe(lua_State *L) {
    uintptr_t V = VA(PEDMODELINFO_VPTR);
    uint8_t *start = (uint8_t *)VA(SCAN_START);
    int hits = 0; uint64_t firstptr = 0;
    LOG("hit_probe: looking for CPedModelInfo (vptr %#lx)", (long)V);
    for (size_t off = 0; off + 8 <= SCAN_SIZE; off += 8) {
        uint64_t v = *(uint64_t *)(start + off);
        if (v < 0x100000000ULL || v > 0x400000000ULL || (v & 7)) continue;
        uint64_t vp = 0; vm_size_t out = 0;
        if (vm_read_overwrite(mach_task_self(), v, 8, (vm_address_t)&vp, &out) != KERN_SUCCESS || vp != V) continue;
        if (hits < 40) LOG("  modelinfo ref at data+%#zx (image off %#llx) -> %#llx", off, (unsigned long long)(SCAN_START - 0x100000000ULL) + off, (unsigned long long)v);
        if (!hits) firstptr = v;
        hits++;
    }
    LOG("hit_probe: %d reference(s) to CPedModelInfo objects", hits);
    if (firstptr) {
        uint8_t obj[0x100]; vm_size_t out = 0;
        if (vm_read_overwrite(mach_task_self(), firstptr, sizeof(obj), (vm_address_t)obj, &out) == KERN_SUCCESS) {
            for (size_t i = 0; i < sizeof(obj); i += 16) {
                char line[96]; int n = 0; for (size_t j = 0; j < 16; j++) n += snprintf(line + n, sizeof(line) - n, "%02x ", obj[i + j]);
                LOG("MI +%03zx: %s", i, line);
            }
            for (size_t i = 8; i < sizeof(obj); i += 8) {
                uint64_t p; memcpy(&p, obj + i, 8);
                if (p < 0x100000000ULL || p > 0x400000000ULL || !readable(p)) continue;
                uint8_t reg[0x400]; vm_size_t o2 = 0; char tag[48];
                if (vm_read_overwrite(mach_task_self(), p, sizeof(reg), (vm_address_t)reg, &o2) != KERN_SUCCESS) continue;
                snprintf(tag, sizeof(tag), "MI+%zx->%#llx", i, (unsigned long long)p);
                find_spheres(reg, o2, tag);
                for (size_t k = 0; k + 8 <= 0x100 && k + 8 <= o2; k += 8) {          // second level pointers
                    uint64_t p2; memcpy(&p2, reg + k, 8);
                    if (p2 < 0x100000000ULL || p2 > 0x400000000ULL || !readable(p2)) continue;
                    uint8_t reg2[0x400]; vm_size_t o3 = 0; char tag2[80];
                    if (vm_read_overwrite(mach_task_self(), p2, sizeof(reg2), (vm_address_t)reg2, &o3) != KERN_SUCCESS) continue;
                    snprintf(tag2, sizeof(tag2), "MI+%zx->%#llx +%zx->%#llx", i, (unsigned long long)p, k, (unsigned long long)p2);
                    find_spheres(reg2, o3, tag2);
                }
            }
        }
    }
    LOG("hit_probe: done");
    return 0;
}

// ---- hitbox scaling: CPedModelInfo+0x60 = hit colmodel; two sphere arrays (colmodel+0x30 / +0x68 -> data at +0x58) ----
typedef struct { uint64_t c2; int n[2]; uint64_t addr[2]; float orig[2][16]; } HitRec;
static HitRec g_hit[800]; static int g_nhit;
static uint64_t g_mi[1024]; static int g_nmi, g_mi_scanned;
static int sphere_ok(const float *f) {
    return isfinite(f[0]) && isfinite(f[1]) && isfinite(f[2]) && isfinite(f[3]) &&
           fabsf(f[0]) < 3.0f && fabsf(f[1]) < 3.0f && fabsf(f[2]) < 3.0f && f[3] > 0.03f && f[3] < 1.0f;
}
static void scan_modelinfos(void) {
    uintptr_t V = VA(PEDMODELINFO_VPTR); uint8_t *start = (uint8_t *)VA(SCAN_START);
    for (size_t off = 0; off + 8 <= SCAN_SIZE && g_nmi < 1024; off += 8) {
        uint64_t v = *(uint64_t *)(start + off);
        if (v < 0x100000000ULL || v > 0x400000000ULL || (v & 7)) continue;
        uint64_t vp = 0; vm_size_t out = 0;
        if (vm_read_overwrite(mach_task_self(), v, 8, (vm_address_t)&vp, &out) != KERN_SUCCESS || vp != V) continue;
        int dup = 0; for (int i = 0; i < g_nmi; i++) if (g_mi[i] == v) { dup = 1; break; }
        if (!dup) g_mi[g_nmi++] = v;
    }
    LOG("hit_scale: %d distinct ped model infos", g_nmi);
}
static int l_hit_scale(lua_State *L) {
    float factor = (float)luaL_checknumber(L, 1);
    if (!(factor > 0.2f && factor < 4.0f)) { lua_pushinteger(L, 0); return 1; }
    if (!g_mi_scanned) { g_mi_scanned = 1; scan_modelinfos(); }
    int touched = 0, newrec = 0;
    for (int i = 0; i < g_nmi; i++) {
        uint8_t hdr[0x70]; vm_size_t out = 0;
        if (vm_read_overwrite(mach_task_self(), g_mi[i], sizeof(hdr), (vm_address_t)hdr, &out) != KERN_SUCCESS) continue;
        if (!strncmp((const char *)hdr + 0x0c, "player", 6)) continue;                 // never touch CJ
        uint64_t c2; memcpy(&c2, hdr + 0x60, 8);
        if (c2 < 0x100000000ULL || c2 > 0x400000000ULL || !readable(c2)) continue;
        HitRec *r = NULL;
        for (int k = 0; k < g_nhit; k++) if (g_hit[k].c2 == c2) { r = &g_hit[k]; break; }
        if (!r) {
            if (g_nhit >= 800) continue;
            r = &g_hit[g_nhit]; memset(r, 0, sizeof(*r)); r->c2 = c2;
            uint8_t ch[0x70];
            if (vm_read_overwrite(mach_task_self(), c2, sizeof(ch), (vm_address_t)ch, &out) != KERN_SUCCESS) continue;
            uint64_t ptrs[2]; memcpy(&ptrs[0], ch + 0x30, 8); memcpy(&ptrs[1], ch + 0x68, 8);
            for (int a = 0; a < 2; a++) {
                if (ptrs[a] < 0x100000000ULL || ptrs[a] > 0x400000000ULL) continue;
                uint8_t buf[20 * 16]; vm_size_t o2 = 0;
                if (vm_read_overwrite(mach_task_self(), ptrs[a] + 0x58, sizeof(buf), (vm_address_t)buf, &o2) != KERN_SUCCESS) continue;
                int n = 0;
                while (n < 16) { float f[4]; memcpy(f, buf + 20 * n, 16); if (!sphere_ok(f)) break; r->orig[a][n] = f[3]; n++; }
                if (n >= 6) { r->n[a] = n; r->addr[a] = ptrs[a] + 0x58; }
            }
            g_nhit++; newrec++;
        }
        for (int a = 0; a < 2; a++) {
            if (!r->n[a]) continue;
            for (int j = 0; j < r->n[a]; j++) {
                float *rad = (float *)(r->addr[a] + 20 * j + 12);
                float want = r->orig[a][j] * factor;
                if (*rad != want) { *rad = want; touched++; }
            }
        }
    }
    static int logs; if (logs++ < 20 || touched) { static int lg2; if (lg2++ < 40) LOG("hit_scale x%.2f: %d model(s) known, %d new, %d sphere(s) written", factor, g_nhit, newrec, touched); }
    lua_pushinteger(L, touched); return 1;
}
static void cl_lua_ensure(void) {
    if (g_L) return;
    g_L = luaL_newstate();
    luaL_requiref(g_L, "_G", luaopen_base, 1); lua_pop(g_L, 1);
    luaL_requiref(g_L, LUA_COLIBNAME, luaopen_coroutine, 1); lua_pop(g_L, 1);
    luaL_requiref(g_L, LUA_TABLIBNAME, luaopen_table, 1); lua_pop(g_L, 1);
    luaL_requiref(g_L, LUA_STRLIBNAME, luaopen_string, 1); lua_pop(g_L, 1);
    luaL_requiref(g_L, LUA_MATHLIBNAME, luaopen_math, 1); lua_pop(g_L, 1);
    luaL_requiref(g_L, LUA_UTF8LIBNAME, luaopen_utf8, 1); lua_pop(g_L, 1);
    lua_register(g_L, "log", l_log);           lua_register(g_L, "wait", l_wait);
    lua_register(g_L, "time", l_time);         lua_register(g_L, "player", l_player);
    lua_register(g_L, "ped_pos", l_ped_pos);   lua_register(g_L, "ped_health", l_ped_health);
    lua_register(g_L, "set_ped_health", l_set_ped_health); lua_register(g_L, "peds_near", l_peds_near);
    lua_register(g_L, "mem_read", l_mem_read); lua_register(g_L, "mem_write", l_mem_write);
    lua_register(g_L, "teleport", l_teleport);
    lua_register(g_L, "blips", l_blips); lua_register(g_L, "hit_probe", l_hit_probe); lua_register(g_L, "hit_scale", l_hit_scale);
    lua_register(g_L, "scan_snap", l_scan_snap); lua_register(g_L, "scan_analyze", l_scan_analyze);
    lua_register(g_L, "snap", l_snap); lua_register(g_L, "report", l_report);
    lua_register(g_L, "file_read", l_file_read); lua_register(g_L, "file_write", l_file_write); lua_register(g_L, "file_append", l_file_append);
    LOG("lua state ready (%s)", LUA_RELEASE);
}
static void cl_lua_add_script(const char *path, const char *name) {
    if (g_nlt >= MAX_LUA) { LOG("too many lua scripts, skipping %s", name); return; }
    cl_lua_ensure();
    if (luaL_loadfile(g_L, path) != LUA_OK) { LOG("lua load error in %s: %s", name, lua_tostring(g_L, -1)); lua_pop(g_L, 1); return; }
    lua_State *co = lua_newthread(g_L);
    lua_pushvalue(g_L, -2); lua_xmove(g_L, co, 1);
    int ref = luaL_ref(g_L, LUA_REGISTRYINDEX);   // pops the thread (keeps it alive)
    lua_pop(g_L, 1);                              // pops the function
    LuaThread *t = &g_lt[g_nlt++]; t->co = co; t->ref = ref; t->wake = 0; t->dead = 0;
    strlcpy(t->name, name, sizeof(t->name));
    LOG("lua script loaded: %s", name);
}
static void cl_lua_tick(void) {
    if (!g_L || !g_nlt || g_in_lua) return;
    uint32_t now = *(volatile uint32_t *)VA(TIMER_MS);
    if (now == g_lua_last_ms) return;            // run once per game-time step
    g_lua_last_ms = now; g_in_lua = 1;
    for (int i = 0; i < g_nlt; i++) {
        LuaThread *t = &g_lt[i];
        if (t->dead || now < t->wake) continue;
        int nres = 0, st = lua_resume(t->co, g_L, 0, &nres);
        if (st == LUA_YIELD) {
            lua_Integer ms = nres > 0 ? lua_tointeger(t->co, -1) : 0; lua_pop(t->co, nres);
            t->wake = now + (uint32_t)(ms > 0 ? ms : 0);
        } else {
            t->dead = 1;
            if (st == LUA_OK) LOG("lua script finished: %s", t->name);
            else LOG("lua error in %s: %s", t->name, lua_tostring(t->co, -1));
        }
    }
    g_in_lua = 0;
}

// ---- group hooks ----
static int group_hook(void *self, int op, int g) {
    if (g_L) cl_lua_tick();
    if (g == 0 && !g_started) {
        int32_t player = *(volatile int32_t *)(VA(SCRIPT_SPACE) + VAR_PLAYER_ACTOR);
        uint32_t now = *(volatile uint32_t *)VA(TIMER_MS);
        if (player != 0) {
            if (g_t0 == 0) { g_t0 = now ? now : 1; LOG("player var set (%d) at game time %u, waiting 3s", player, now); }
            else if (now - g_t0 > 3000) { g_started = 1; start_scripts(); }
        }
    }
    int idx = g_nscripts ? script_index(self) : -1;
    if (idx < 0) return g_orig[g](self, op);

    if (op == PLACEHOLDER_OP || op == 2698) {
        uint8_t *ip = *(uint8_t **)((uint8_t *)self + OFF_CURIP);
        int k = find_patch(&g_info[idx], (uint32_t)(ip - 2 - g_info[idx].buf));
        int id = (k >= 0) ? g_info[idx].p[k].id : (op == 2698 ? 0x0A8C : 0x0A8D);   // legacy numbering
        int r = exec_cleo(self, id);
        maybe_patch(idx);
        return r;
    }
    int r = g_orig[g](self, op);
    maybe_patch(idx);
    return r;
}
#define HK(N) static int hook_g##N(void *s, int o) { return group_hook(s, o, N); }
HK(0)
HK(1)
HK(2)
HK(3)
HK(4)
HK(5)
HK(6)
HK(7)
HK(8)
HK(9)
HK(10)
HK(11)
HK(12)
HK(13)
HK(14)
HK(15)
HK(16)
HK(17)
HK(18)
HK(19)
HK(20)
HK(21)
HK(22)
HK(23)
HK(24)
HK(25)
HK(26)
static Handler_t g_hooks[TABLE_N] = { hook_g0, hook_g1, hook_g2, hook_g3, hook_g4, hook_g5, hook_g6, hook_g7, hook_g8, hook_g9, hook_g10, hook_g11, hook_g12, hook_g13, hook_g14, hook_g15, hook_g16, hook_g17, hook_g18, hook_g19, hook_g20, hook_g21, hook_g22, hook_g23, hook_g24, hook_g25, hook_g26 };


// ============================ shader tools (graphics) ============================
// Hooks glShaderSource (imported symbol -> we rebind the game's pointer, no code patching).
//  * every distinct shader source is saved to  Documents/shaders/NNN_VS.txt / NNN_FS.txt
//  * text rules from Documents/CLEO/shader_patch.txt are applied before the shader is compiled:
//        one rule per line:   find text ==> replace text        ('#' starts a comment)
typedef void (*glShaderSource_t)(unsigned int shader, int count, const char *const *string, const int *length);
static glShaderSource_t g_orig_glShaderSource;
typedef struct { char *find; char *repl; } PatchRule;
static PatchRule g_rules[64]; static int g_nrules = -1;
static unsigned g_shader_hashes[512]; static int g_nshaders;
static char g_shader_dir[1024];

static int rebind_symbol(const char *name, void *replacement, void **original) {
    const struct mach_header_64 *h = (const struct mach_header_64 *)_dyld_get_image_header(0);
    const struct load_command *lc = (const struct load_command *)(h + 1);
    const struct symtab_command *st = NULL; const struct dysymtab_command *dst = NULL;
    const struct segment_command_64 *linkedit = NULL;
    for (uint32_t i = 0; i < h->ncmds; i++, lc = (const struct load_command *)((const uint8_t *)lc + lc->cmdsize)) {
        if (lc->cmd == LC_SYMTAB) st = (const void *)lc;
        else if (lc->cmd == LC_DYSYMTAB) dst = (const void *)lc;
        else if (lc->cmd == LC_SEGMENT_64 && !strcmp(((const struct segment_command_64 *)lc)->segname, "__LINKEDIT")) linkedit = (const void *)lc;
    }
    if (!st || !dst || !linkedit) return 0;
    uintptr_t le = (uintptr_t)g_slide + linkedit->vmaddr - linkedit->fileoff;
    const struct nlist_64 *syms = (const void *)(le + st->symoff);
    const char *strtab = (const char *)(le + st->stroff);
    const uint32_t *indirect = (const void *)(le + dst->indirectsymoff);
    int patched = 0;
    lc = (const struct load_command *)(h + 1);
    for (uint32_t i = 0; i < h->ncmds; i++, lc = (const struct load_command *)((const uint8_t *)lc + lc->cmdsize)) {
        if (lc->cmd != LC_SEGMENT_64) continue;
        const struct segment_command_64 *seg = (const void *)lc;
        if (strcmp(seg->segname, "__DATA") && strcmp(seg->segname, "__DATA_CONST")) continue;
        const struct section_64 *sec = (const void *)(seg + 1);
        for (uint32_t k = 0; k < seg->nsects; k++, sec++) {
            uint32_t type = sec->flags & 0xff;
            if (type != 0x6 && type != 0x7) continue;          // non-lazy / lazy symbol pointers
            const uint32_t *idx = indirect + sec->reserved1;
            void **ptrs = (void **)((uintptr_t)g_slide + sec->addr);
            for (uint32_t j = 0; j < sec->size / sizeof(void *); j++) {
                uint32_t si = idx[j];
                if (si == 0x80000000u || si == 0x40000000u) continue;   // INDIRECT_SYMBOL_ABS / LOCAL
                const char *sn = strtab + syms[si].n_un.n_strx;
                if (strcmp(sn, name) != 0) continue;
                if (original && !*original) *original = ptrs[j];
                void *val = replacement;
                int r = safe_write((uintptr_t)&ptrs[j], &val, sizeof(val));
                LOG("rebind %s in %s,%s slot %u -> %d", name, seg->segname, sec->sectname, j, r);
                if (r == 0) patched++;
            }
        }
    }
    return patched;
}

static void load_rules(void) {
    g_nrules = 0;
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    NSString *txt = [NSString stringWithContentsOfFile:[docs stringByAppendingPathComponent:@"CLEO/shader_patch.txt"] encoding:NSUTF8StringEncoding error:nil];
    for (NSString *line in [txt componentsSeparatedByString:@"\n"]) {
        NSString *l = [line stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
        if (!l.length || [l hasPrefix:@"#"]) continue;
        NSRange r = [l rangeOfString:@"==>"];
        if (r.location == NSNotFound || g_nrules >= 64) continue;
        NSString *f = [[l substringToIndex:r.location] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        NSString *t = [[l substringFromIndex:r.location + 3] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        if (!f.length) continue;
        g_rules[g_nrules].find = strdup(f.UTF8String); g_rules[g_nrules].repl = strdup(t.UTF8String); g_nrules++;
    }
    LOG("shader rules loaded: %d", g_nrules);
}

static char *replace_all(char *src, const char *find, const char *repl, int *count) {
    size_t fl = strlen(find), rl = strlen(repl), n = 0; const char *p = src;
    while ((p = strstr(p, find))) { n++; p += fl; }
    if (!n) return src;
    char *out = (char *)malloc(strlen(src) + n * (rl > fl ? rl - fl : 0) + 1), *o = out; p = src;
    const char *q;
    while ((q = strstr(p, find))) { memcpy(o, p, q - p); o += q - p; memcpy(o, repl, rl); o += rl; p = q + fl; }
    strcpy(o, p); free(src); *count += (int)n; return out;
}

static void my_glShaderSource(unsigned int shader, int count, const char *const *string, const int *length) {
    size_t total = 0;
    for (int i = 0; i < count; i++) total += (length && length[i] >= 0) ? (size_t)length[i] : strlen(string[i]);
    char *buf = (char *)malloc(total + 1); size_t pos = 0;
    for (int i = 0; i < count; i++) {
        size_t l = (length && length[i] >= 0) ? (size_t)length[i] : strlen(string[i]);
        memcpy(buf + pos, string[i], l); pos += l;
    }
    buf[pos] = 0;
    // 1) dump each distinct source once
    unsigned hsh = 5381; for (size_t i = 0; i < pos; i++) hsh = hsh * 33 + (unsigned char)buf[i];
    int seen = 0; for (int i = 0; i < g_nshaders; i++) if (g_shader_hashes[i] == hsh) { seen = 1; break; }
    if (!seen && g_nshaders < 512) {
        g_shader_hashes[g_nshaders] = hsh;
        char path[1200]; snprintf(path, sizeof(path), "%s/%03d_%s.txt", g_shader_dir, g_nshaders, strstr(buf, "gl_Position") ? "VS" : "FS");
        FILE *f = fopen(path, "w"); if (f) { fwrite(buf, 1, pos, f); fclose(f); }
        g_nshaders++;
    }
    // 2) apply user rules
    if (g_nrules < 0) load_rules();
    int hits = 0;
    for (int i = 0; i < g_nrules; i++) buf = replace_all(buf, g_rules[i].find, g_rules[i].repl, &hits);
    if (hits && !seen) LOG("shader %u: %d patch hit(s)", shader, hits);
    const char *one = buf; int len = (int)strlen(buf);
    if (g_orig_glShaderSource) g_orig_glShaderSource(shader, 1, &one, &len);
    free(buf);
}

static void install_shader_hook(void) {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    // opt-in: the shader hook is only installed when Documents/CLEO/shader_patch.txt exists
    if (![[NSFileManager defaultManager] fileExistsAtPath:[docs stringByAppendingPathComponent:@"CLEO/shader_patch.txt"]]) {
        LOG("shader hook: OFF (no CLEO/shader_patch.txt) - the game's shaders are untouched");
        return;
    }
    NSString *dir = [docs stringByAppendingPathComponent:@"shaders"];
    [[NSFileManager defaultManager] createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
    strlcpy(g_shader_dir, dir.fileSystemRepresentation, sizeof(g_shader_dir));
    int n = rebind_symbol("_glShaderSource", (void *)my_glShaderSource, (void **)&g_orig_glShaderSource);
    LOG("glShaderSource hook: %d slot(s) rebound, orig=%p", n, (void *)g_orig_glShaderSource);
}

static void install(void) {
    uint64_t *tbl = (uint64_t *)VA(TABLE_VA);
    BOOL ok10 = (tbl[10*2] - g_slide) == EXPECT_G1000;
    BOOL ok9  = (tbl[9*2]  - g_slide) == EXPECT_G900;
    BOOL ok26 = (tbl[26*2] - g_slide) == EXPECT_G2600;
    LOG("VERSION CHECK: group1000=%s group900=%s group2600=%s", ok10 ? "OK" : "MISMATCH", ok9 ? "OK" : "MISMATCH", ok26 ? "OK" : "MISMATCH");
    if (!ok10 || !ok9 || !ok26) { LOG("not the expected binary -> nothing patched"); return; }
    {   // which build is this?  1.0.10 has normal prologues at 0x10003bbe4; 1.0.13 redirects it through a pointer in .bss
        uint32_t w = *(uint32_t *)VA(0x10003bbe4ULL);
        const char *variant = (w == 0xa9be4ff4) ? "1.0.10 layout" : (w == 0x90004790) ? "1.0.13 layout" : "unknown variant";
        uint64_t s1 = *(uint64_t *)VA(0x10092bfd0ULL), s2 = *(uint64_t *)VA(0x10092bfc8ULL);
        LOG("build variant: %s (word %08x); vendor hook slots 0x10092bfd0=%#llx 0x10092bfc8=%#llx", variant, w, (unsigned long long)s1, (unsigned long long)s2);
    }

    vm_size_t ps = vm_page_size;
    uintptr_t start = ((uintptr_t)tbl) & ~(ps - 1);
    uintptr_t end   = (((uintptr_t)tbl) + TABLE_N * 16 + ps - 1) & ~(ps - 1);
    kern_return_t kr = vm_protect(mach_task_self(), start, end - start, FALSE, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    LOG("vm_protect RW -> %d", kr);
    if (kr != KERN_SUCCESS) return;
    for (int i = 0; i < TABLE_N; i++) {
        g_orig[i] = (Handler_t)tbl[i * 2];
        tbl[i * 2] = (uint64_t)(uintptr_t)g_hooks[i];
    }
    vm_protect(mach_task_self(), start, end - start, FALSE, VM_PROT_READ);
    LOG("all %d group handlers hooked", TABLE_N);
}

__attribute__((constructor))
static void loader_init(void) {
    @autoreleasepool {
        NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        g_log = fopen([docs stringByAppendingPathComponent:@"cleo_probe.log"].fileSystemRepresentation, "w");
        g_slide = _dyld_get_image_vmaddr_slide(0);
#if ENABLE_EXTERNAL_DIR
        resolve_external();
        maybe_ask_folder();
#endif
        LOG("cleo-loader v1.7 loaded, slide=%#lx", (long)g_slide);
        install();
#if ENABLE_SHADER_HOOK
        install_shader_hook();
#else
        LOG("shader hook disabled in this build");
#endif
    }
}
