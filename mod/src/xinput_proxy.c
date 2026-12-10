/* xinput9_1_0.dll proxy for Generation Zero: Apex Connect prompt suppression (in memory, nothing on disk).
   xinput9_1_0.dll proxy (the exe imports XInputGetState/XInputSetState by name; it does not import dwmapi).
   Forwards every export to the system xinput9_1_0. All features default OFF (see gz_offline.ini). */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdarg.h>
#include "gz_core.h"

#define DWM_EXPORTS(X) \
 X(XInputGetState) X(XInputSetState) X(XInputGetCapabilities) \
 X(XInputGetDSoundAudioDeviceGuids)

static long long __stdcall dwm_notimpl(void) { return (long long)1167; } /* ERROR_DEVICE_NOT_CONNECTED if the real xinput failed to load */
#define X(n) void *p_##n = (void*)dwm_notimpl;
DWM_EXPORTS(X)
#undef X
#define X(n) __asm__(".text\n.globl " #n "\n" #n ":\n\tjmp *p_" #n "(%rip)\n");
DWM_EXPORTS(X)
#undef X

static char g_dir[MAX_PATH], g_log[MAX_PATH], g_ini[MAX_PATH];

static void logf_(const char *fmt, ...)
{
    FILE *f; va_list ap; SYSTEMTIME t;
    f = fopen(g_log, "a"); if (!f) return;
    GetLocalTime(&t);
    fprintf(f, "[%02d:%02d:%02d.%03d] ", t.wHour, t.wMinute, t.wSecond, t.wMilliseconds);
    va_start(ap, fmt); vfprintf(f, fmt, ap); va_end(ap);
    fputc('\n', f); fclose(f);
}

static int readable(const void *p, size_t len)
{
    const uint8_t *a = (const uint8_t*)p, *end = a + len;
    MEMORY_BASIC_INFORMATION mbi;
    while (a < end) {
        if (!VirtualQuery(a, &mbi, sizeof mbi)) return 0;
        if (mbi.State != MEM_COMMIT) return 0;
        if (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) return 0;
        if (!(mbi.Protect & (PAGE_READONLY|PAGE_READWRITE|PAGE_WRITECOPY|
              PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|PAGE_EXECUTE_WRITECOPY))) return 0;
        a = (const uint8_t*)mbi.BaseAddress + mbi.RegionSize;
    }
    return 1;
}
/* keeper writes to the manager, so also require a writable page */
static int readable_rw(const void *p, size_t len)
{
    MEMORY_BASIC_INFORMATION mbi;
    if (!readable(p, len)) return 0;
    if (!VirtualQuery(p, &mbi, sizeof mbi)) return 0;
    return (mbi.Protect & (PAGE_READWRITE|PAGE_EXECUTE_READWRITE|PAGE_WRITECOPY|PAGE_EXECUTE_WRITECOPY)) != 0;
}
static void sleep_ms(int ms) { Sleep((DWORD)ms); }
static unsigned now_ms(void) { return (unsigned)GetTickCount(); }

static int find_text(const uint8_t **base, size_t *len, uint32_t *rva)
{
    HMODULE m = GetModuleHandleA(NULL);
    const IMAGE_DOS_HEADER *dh = (const IMAGE_DOS_HEADER*)m;
    const IMAGE_NT_HEADERS64 *nt; const IMAGE_SECTION_HEADER *s; int i;
    if (!m || !readable(dh, sizeof *dh) || dh->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    nt = (const IMAGE_NT_HEADERS64*)((const uint8_t*)m + dh->e_lfanew);
    if (!readable(nt, sizeof *nt) || nt->Signature != IMAGE_NT_SIGNATURE
        || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return 0;
    s = IMAGE_FIRST_SECTION(nt);
    for (i = 0; i < nt->FileHeader.NumberOfSections; i++)
        if (!memcmp(s[i].Name, ".text", 6)) {
            *base = (const uint8_t*)m + s[i].VirtualAddress;
            *len = s[i].Misc.VirtualSize; *rva = s[i].VirtualAddress;
            return 1;
        }
    return 0;
}

static struct { int persist, persist_dry, pa, pa_dry, pb, pb_dry;
                int delay_ms, timeout_ms, poll_ms, stable_s, wait_s, max_s; } cfg;

/* Returns 1 when done (patched / dry run / aborted), 0 when .text not scannable yet. */
static int do_patch(const gz_patch *p, int dry, const uint8_t *tb, size_t tl, uint32_t trva)
{
    size_t first, n = gz_scan(tb, tl, p->pat, p->mask, p->len, &first);
    uint8_t *tgt, *bp; uint32_t rva; DWORD old, tmp; int ok;
    if (n == 0) { logf_("%s: pattern not found (%s); nothing patched", p->name, "already patched or other build"); return 1; }
    if (n > 1)  { logf_("%s: ABORT: pattern matched %lu times (not unique); nothing patched", p->name, (unsigned long)n); return 1; }
    tgt = (uint8_t*)tb + first; bp = tgt + p->off; rva = trva + (uint32_t)first;
    logf_("%s: pattern unique at RVA 0x%x (expected 0x%x), patch byte(s) at RVA 0x%x, current %02x %02x",
          p->name, rva, p->rva, rva + (uint32_t)p->off, bp[0], p->nbytes > 1 ? bp[1] : 0);
    if (dry) { logf_("%s: dry_run=1: not patching", p->name); return 1; }
    if (!VirtualProtect(bp, p->nbytes, PAGE_EXECUTE_READWRITE, &old)) { logf_("%s: VirtualProtect failed err=%lu; nothing patched", p->name, GetLastError()); return 1; }
    ok = gz_poke(tgt, p);
    VirtualProtect(bp, p->nbytes, old, &tmp);
    FlushInstructionCache(GetCurrentProcess(), bp, p->nbytes);
    if (ok) logf_("%s: PATCHED (%02x%s -> %02x%s)", p->name, p->old_[0], p->nbytes > 1 ? " 85" : "", p->new_[0], p->nbytes > 1 ? " E9" : "");
    else logf_("%s: ABORT: old bytes differ; nothing patched", p->name);
    return 1;
}

static DWORD WINAPI worker(LPVOID arg)
{
    DWORD t0 = GetTickCount(); int pa = cfg.pa, pb = cfg.pb, keep = cfg.persist;
    const uint8_t *tb = NULL; size_t tl = 0; uint32_t trva = 0;
    gz_ops ops = { sleep_ms, now_ms, logf_, readable_rw };
    (void)arg;
    logf_("worker started: persist_optout=%d(dry=%d) patch_pa=%d(dry=%d) patch_pb=%d(dry=%d) delay_ms=%d timeout_ms=%d",
          cfg.persist, cfg.persist_dry, cfg.pa, cfg.pa_dry, cfg.pb, cfg.pb_dry, cfg.delay_ms, cfg.timeout_ms);
    for (;;) {
        DWORD el = GetTickCount() - t0;
        if ((int)el > cfg.timeout_ms) { logf_("GIVE UP: .text not scannable within %d ms; nothing done", cfg.timeout_ms); return 0; }
        if ((int)el >= cfg.delay_ms && find_text(&tb, &tl, &trva) && readable(tb, tl)) break;
        Sleep(100);
    }
    if (pa) do_patch(&GZ_PA, cfg.pa_dry, tb, tl, trva);
    if (pb) do_patch(&GZ_PB, cfg.pb_dry, tb, tl, trva);
    if (keep) {
        HMODULE m = GetModuleHandleA(NULL); uint32_t grva; const char *why; gz_keep_cfg kc;
        if (!gz_resolve_global((const uint8_t*)m, tb, tl, trva, &grva, &why)) {
            logf_("persist_optout: wrong or unrecognised build (%s); doing nothing", why);
            return 0;
        }
        logf_("persist_optout: build verified; manager global at RVA 0x%x (addr %p)", grva, (void*)((uint8_t*)m + grva));
        if (!readable((uint8_t*)m + grva, 8)) { logf_("persist_optout: global slot not readable; nothing done"); return 0; }
        kc.dry_run = cfg.persist_dry; kc.poll_ms = cfg.poll_ms; kc.stable_ms = cfg.stable_s * 1000;
        kc.wait_ms = cfg.wait_s * 1000; kc.max_ms = cfg.max_s * 1000;
        logf_("persist_optout: keeper result %d", gz_keep_run((uint8_t *volatile *)((uint8_t*)m + grva), &kc, &ops, NULL));
    }
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE h, DWORD why, LPVOID res)
{
    (void)res;
    if (why == DLL_PROCESS_ATTACH) {
        char *sl; HMODULE sys; char p[MAX_PATH]; int i;
        static const char *names[] = {
#define X(n) #n,
            DWM_EXPORTS(X)
#undef X
        };
        void **slots[] = {
#define X(n) &p_##n,
            DWM_EXPORTS(X)
#undef X
        };
        DisableThreadLibraryCalls(h);
        GetSystemDirectoryA(p, MAX_PATH);
        strncat(p, "\\xinput9_1_0.dll", MAX_PATH - strlen(p) - 1);
        sys = LoadLibraryA(p);
        if (sys)
            for (i = 0; i < (int)(sizeof names / sizeof *names); i++) {
                FARPROC f = GetProcAddress(sys, names[i]);
                if (f) *slots[i] = (void*)f;
            }
        GetModuleFileNameA(h, g_dir, MAX_PATH);
        sl = strrchr(g_dir, '\\'); if (!sl) sl = strrchr(g_dir, '/');
        if (sl) sl[1] = 0; else g_dir[0] = 0;
        snprintf(g_log, MAX_PATH, "%sgz_offline.log", g_dir);
        snprintf(g_ini, MAX_PATH, "%sgz_offline.ini", g_dir);
#define I(k, d) GetPrivateProfileIntA("gz_offline", k, d, g_ini)
        cfg.persist = I("persist_optout", 0); cfg.persist_dry = I("persist_optout_dry_run", 0);
        cfg.pa = I("patch_pa", 0); cfg.pa_dry = I("patch_pa_dry_run", 0);
        cfg.pb = I("patch_pb", 0); cfg.pb_dry = I("patch_pb_dry_run", 0);
        cfg.delay_ms = I("delay_ms", 1000); cfg.timeout_ms = I("timeout_ms", 120000);
        cfg.poll_ms = I("keep_poll_ms", 250); cfg.stable_s = I("keep_stable_s", 60);
        cfg.wait_s = I("keep_wait_s", 600); cfg.max_s = I("keep_max_s", 1800);
        if (cfg.poll_ms < 50) cfg.poll_ms = 50;
#undef I
        logf_("gz_offline proxy loaded; system xinput9_1_0 %s", sys ? "ok" : "MISSING");
        if (cfg.persist || cfg.pa || cfg.pb) {
            HANDLE t = CreateThread(NULL, 0, worker, NULL, 0, NULL);
            if (t) CloseHandle(t); else logf_("CreateThread failed; nothing done");
        } else logf_("all features disabled (set persist_optout=1 / patch_pa=1 / patch_pb=1 in gz_offline.ini)");
    }
    return TRUE;
}
