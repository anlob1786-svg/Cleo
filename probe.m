// cleo-probe: harmless test dylib for GTA SA iOS "Newthings" 1.0.10 (arm64)
// Writes Documents/cleo_probe.log. Changes nothing in the game.
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <mach/mach.h>
#import <mach/mach_vm.h>
#include <stdarg.h>
#include <stdio.h>

#define IMG_BASE     0x100000000ULL
#define TABLE_VA     0x10049ab08ULL   // opcode group handler table (27 x 16 bytes)
#define TABLE_N      27
#define EXPECT_G1000 0x10010472cULL   // entry [10] (opcodes 1000-1099)
#define EXPECT_G900  0x1000fd868ULL   // entry [9]  (opcodes 900-999)

static FILE *g_log;
static intptr_t g_slide;

static void LOG(const char *fmt, ...) {
    if (!g_log) return;
    va_list ap; va_start(ap, fmt);
    vfprintf(g_log, fmt, ap); fputc('\n', g_log);
    va_end(ap); fflush(g_log);
}

static void check_table(void) {
    uint64_t *tbl = (uint64_t *)(TABLE_VA + g_slide);
    LOG("table runtime addr = %p", (void *)tbl);
    for (int i = 0; i < TABLE_N; i++) {
        uint64_t v = tbl[i * 2];
        LOG("  [%2d] ops %4d-%4d -> %#llx (file-VA %#llx)", i, i*100, i*100+99,
            (unsigned long long)v, (unsigned long long)(v - g_slide));
    }
    BOOL ok10 = (tbl[10*2] - g_slide) == EXPECT_G1000;
    BOOL ok9  = (tbl[9*2]  - g_slide) == EXPECT_G900;
    LOG("VERSION CHECK: group1000=%s group900=%s", ok10 ? "OK" : "MISMATCH", ok9 ? "OK" : "MISMATCH");
    if (!ok10 || !ok9) { LOG("-> this is NOT the binary the addresses were found in. Stop."); return; }

    // Can we make the table writable? (write the same value back, no real change)
    vm_size_t ps = vm_page_size;
    uintptr_t start = ((uintptr_t)tbl) & ~(ps - 1);
    uintptr_t end   = (((uintptr_t)tbl) + TABLE_N * 16 + ps - 1) & ~(ps - 1);
    kern_return_t kr = vm_protect(mach_task_self(), start, end - start, FALSE,
                                  VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    LOG("vm_protect RW|COPY -> kr=%d (%s)", kr, kr == KERN_SUCCESS ? "OK" : mach_error_string(kr));
    if (kr == KERN_SUCCESS) {
        uint64_t old = tbl[10*2];
        tbl[10*2] = old;                       // same value, harmless
        LOG("write-back test: %s", tbl[10*2] == old ? "OK" : "FAILED");
        kr = vm_protect(mach_task_self(), start, end - start, FALSE, VM_PROT_READ);
        LOG("restore R -> kr=%d", kr);
    }
}

// ---- per-frame tick test: swizzle -[EAGLContext presentRenderbuffer:] ----
static IMP g_orig_present;
static unsigned long g_frames;
static BOOL my_present(id self, SEL _cmd, NSUInteger target) {
    g_frames++;
    if (g_frames == 1 || g_frames == 300 || g_frames == 3000)
        LOG("frame tick #%lu (mainThread=%d)", g_frames, [NSThread isMainThread]);
    return ((BOOL (*)(id, SEL, NSUInteger))g_orig_present)(self, _cmd, target);
}

static void install_tick(void) {
    Class c = objc_getClass("EAGLContext");
    Method m = c ? class_getInstanceMethod(c, sel_registerName("presentRenderbuffer:")) : NULL;
    if (!m) { LOG("tick: EAGLContext presentRenderbuffer: NOT FOUND"); return; }
    g_orig_present = method_setImplementation(m, (IMP)my_present);
    LOG("tick: swizzle installed");
}

__attribute__((constructor))
static void probe_init(void) {
    @autoreleasepool {
        NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
        NSString *path = [docs stringByAppendingPathComponent:@"cleo_probe.log"];
        g_log = fopen(path.fileSystemRepresentation, "w");
        g_slide = _dyld_get_image_vmaddr_slide(0);
        LOG("cleo-probe loaded");
        LOG("image0 = %s", _dyld_get_image_name(0));
        LOG("header = %p  slide = %#lx", (void *)_dyld_get_image_header(0), (long)g_slide);
        LOG("Documents = %s", docs.UTF8String);
        BOOL isDir = NO;
        NSString *cleo = [docs stringByAppendingPathComponent:@"CLEO"];
        LOG("Documents/CLEO exists=%d isDir=%d", [[NSFileManager defaultManager] fileExistsAtPath:cleo isDirectory:&isDir], isDir);
        check_table();
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{ install_tick(); });
    }
}
