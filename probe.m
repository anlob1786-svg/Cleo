// cleo-probe v2: tests whether code patching works (SideStore + StikDebug JIT)
// Writes Documents/cleo_probe2.log. Writes only identical bytes back; no gameplay change.
#import <Foundation/Foundation.h>
#import <mach-o/dyld.h>
#import <mach/mach.h>
#include <sys/mman.h>
#include <libkern/OSCacheControl.h>
#include <stdarg.h>
#include <stdio.h>
#include <unistd.h>

extern int csops(pid_t pid, unsigned int ops, void *useraddr, size_t usersize);
#define CS_OPS_STATUS 0
#define CS_DEBUGGED   0x10000000

// dispatcher instruction: cmp w1, #2699  (0x712a2c3f), file VA found by static analysis
#define CMP_VA        0x1000dcd98ULL
#define CMP_EXPECT    0x712a2c3fu
// opcode table (known-good from probe v1)
#define TABLE_VA      0x10049ab08ULL
#define EXPECT_G1000  0x10010472cULL

static FILE *g_log;
static intptr_t g_slide;
static int g_try;
static BOOL g_done;

static void LOG(const char *fmt, ...) {
    if (!g_log) return;
    va_list ap; va_start(ap, fmt);
    vfprintf(g_log, fmt, ap); fputc('\n', g_log);
    va_end(ap); fflush(g_log);
}

static unsigned int cs_flags(void) {
    unsigned int f = 0;
    csops(getpid(), CS_OPS_STATUS, &f, sizeof(f));
    return f;
}

static void test_text_patch(void) {
    uint32_t *p = (uint32_t *)(CMP_VA + g_slide);
    LOG("cmp insn @%p = %#x (expect %#x) -> %s", (void *)p, *p, CMP_EXPECT, *p == CMP_EXPECT ? "MATCH" : "MISMATCH");
    if (*p != CMP_EXPECT) { LOG("-> binary differs, stop text test"); return; }

    uintptr_t page = ((uintptr_t)p) & ~(uintptr_t)(vm_page_size - 1);
    kern_return_t kr = vm_protect(mach_task_self(), page, vm_page_size, FALSE,
                                  VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    LOG("vm_protect text RW|COPY -> kr=%d (%s)", kr, kr == KERN_SUCCESS ? "OK" : mach_error_string(kr));
    if (kr != KERN_SUCCESS) return;

    uint32_t old = *p;
    *p = old;                                  // identical bytes
    LOG("text write-back: %s", *p == old ? "OK" : "FAILED");

    kr = vm_protect(mach_task_self(), page, vm_page_size, FALSE, VM_PROT_READ | VM_PROT_EXECUTE);
    LOG("vm_protect text restore R|X -> kr=%d (%s)", kr, kr == KERN_SUCCESS ? "OK" : mach_error_string(kr));
    sys_icache_invalidate((void *)page, vm_page_size);
    LOG("icache invalidated (if the game is still running after this line, text patching works)");
}

static void test_exec_memory(void) {
    void *m = mmap(NULL, vm_page_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (m == MAP_FAILED) { LOG("mmap failed"); return; }
    ((uint32_t *)m)[0] = 0xd65f03c0;           // ret
    int r = mprotect(m, vm_page_size, PROT_READ | PROT_EXEC);
    LOG("mmap+mprotect R|X -> %d", r);
    if (r == 0) {
        sys_icache_invalidate(m, 4);
        ((void (*)(void))m)();
        LOG("called trampoline page: OK (executable memory works)");
    }
}

static void attempt(void) {
    unsigned int f = cs_flags();
    LOG("try %d: cs_flags=%#x CS_DEBUGGED=%d", g_try, f, (f & CS_DEBUGGED) ? 1 : 0);
    if (f & CS_DEBUGGED) {
        g_done = YES;
        test_text_patch();
        test_exec_memory();
        LOG("DONE");
        return;
    }
    if (++g_try < 40) {   // retry every 3s for ~2 minutes
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC),
                       dispatch_get_main_queue(), ^{ attempt(); });
    } else {
        LOG("GAVE UP: CS_DEBUGGED never set. Enable JIT in StikDebug for this app, then relaunch.");
    }
}

__attribute__((constructor))
static void probe_init(void) {
    @autoreleasepool {
        NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        NSString *path = [docs stringByAppendingPathComponent:@"cleo_probe2.log"];
        g_log = fopen(path.fileSystemRepresentation, "w");
        g_slide = _dyld_get_image_vmaddr_slide(0);
        LOG("cleo-probe v2 loaded, slide=%#lx", (long)g_slide);
        uint64_t *tbl = (uint64_t *)(TABLE_VA + g_slide);
        LOG("version check group1000: %s", (tbl[20] - g_slide) == EXPECT_G1000 ? "OK" : "MISMATCH");
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC),
                       dispatch_get_main_queue(), ^{ attempt(); });
    }
}
