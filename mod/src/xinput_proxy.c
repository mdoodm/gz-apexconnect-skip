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
static CRITICAL_SECTION g_lock; /* log + seen-host table: called from game threads too */

static void logf_(const char *fmt, ...)
{
    FILE *f; va_list ap; SYSTEMTIME t;
    EnterCriticalSection(&g_lock);
    f = fopen(g_log, "a");
    if (f) {
        GetLocalTime(&t);
        fprintf(f, "[%02d:%02d:%02d.%03d] ", t.wHour, t.wMinute, t.wSecond, t.wMilliseconds);
        va_start(ap, fmt); vfprintf(f, fmt, ap); va_end(ap);
        fputc('\n', f); fclose(f);
    }
    LeaveCriticalSection(&g_lock);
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
                int delay_ms, timeout_ms, poll_ms, stable_s, wait_s, max_s;
                int http_log, block_dry; char block_hosts[512]; } cfg;

/* ---- WinHttpConnect hook: log / block telemetry hosts (IAT patch of the exe's WINHTTP import) ---- */
typedef void *(WINAPI *WinHttpConnect_t)(void *session, LPCWSTR server, WORD port, DWORD reserved);
static WinHttpConnect_t g_real_connect;
static volatile LONG g_hook_state; /* 0 not installed, 1 installed, -1 gave up */
#define SEEN_MAX 64
static char g_seen[SEEN_MAX][280]; static int g_nseen;

/* log each host:port|decision once, so a chatty game does not flood the log */
static void log_once(const char *key, const char *fmt, const char *host, unsigned port)
{
    int i, fresh = 1;
    EnterCriticalSection(&g_lock);
    for (i = 0; i < g_nseen; i++) if (!strcmp(g_seen[i], key)) { fresh = 0; break; }
    if (fresh && g_nseen < SEEN_MAX) { strncpy(g_seen[g_nseen], key, sizeof g_seen[0] - 1); g_seen[g_nseen][sizeof g_seen[0] - 1] = 0; g_nseen++; }
    else if (fresh) fresh = 0;
    LeaveCriticalSection(&g_lock);
    if (fresh) logf_(fmt, host, port);
}

static void *WINAPI hook_WinHttpConnect(void *session, LPCWSTR server, WORD port, DWORD reserved)
{
    char host[256]; char key[280]; int i = 0;
    if (server) for (; i < 255 && server[i]; i++) host[i] = (server[i] < 128) ? (char)server[i] : '?';
    host[i] = 0;
    if (cfg.http_log) { snprintf(key, sizeof key, "L|%s|%u", host, (unsigned)port); log_once(key, "http: connect %s:%u", host, (unsigned)port); }
    if (cfg.block_hosts[0] && gz_host_listed(cfg.block_hosts, host)) {
        if (cfg.block_dry) {
            snprintf(key, sizeof key, "D|%s|%u", host, (unsigned)port);
            log_once(key, "http: block_dry_run=1: would block %s:%u", host, (unsigned)port);
        } else {
            snprintf(key, sizeof key, "B|%s|%u", host, (unsigned)port);
            log_once(key, "http: BLOCKED %s:%u", host, (unsigned)port);
            /* Returning NULL here makes the game exit (seen live: exit code -1). Hand back a valid handle that
               points at a closed local port instead: WinHTTP only touches the network when a request is sent,
               so the game sees an ordinary "connection refused", the same as being offline. Nothing leaves the PC. */
            return g_real_connect(session, L"127.0.0.1", 1, reserved);
        }
    }
    return g_real_connect(session, server, port, reserved);
}

/* 1 = installed, 0 = not yet (retry), -1 = give up */
static int try_install_hook(void)
{
    HMODULE exe = GetModuleHandleA(NULL), wh = GetModuleHandleA("winhttp.dll");
    uint64_t *slot; FARPROC real; DWORD old, tmp;
    if (g_hook_state) return (int)g_hook_state;
    if (!exe || !wh) return 0;
    real = GetProcAddress(wh, "WinHttpConnect");
    if (!real) return -1;
    if (!readable(exe, 0x1000)) return 0;
    slot = gz_iat_slot((const uint8_t*)exe, "WINHTTP.dll", "WinHttpConnect");
    if (!slot) { logf_("http: exe has no WinHttpConnect import; hook not installed"); return -1; }
    if ((FARPROC)(uintptr_t)*slot != real) return 0; /* import not resolved yet */
    if (!VirtualProtect(slot, 8, PAGE_READWRITE, &old)) { logf_("http: VirtualProtect on IAT failed err=%lu; hook not installed", GetLastError()); return -1; }
    g_real_connect = (WinHttpConnect_t)real;
    *slot = (uint64_t)(uintptr_t)hook_WinHttpConnect;
    VirtualProtect(slot, 8, old, &tmp);
    logf_("http: WinHttpConnect hook installed (log=%d block_dry_run=%d block_hosts=\"%s\")", cfg.http_log, cfg.block_dry, cfg.block_hosts);
    return 1;
}
static DWORD WINAPI hook_retry(LPVOID arg)
{
    int i, r; (void)arg;
    for (i = 0; i < 200; i++) {            /* up to ~20 s */
        r = try_install_hook();
        if (r) { g_hook_state = r; if (r < 0) logf_("http: hook not installed"); return 0; }
        Sleep(100);
    }
    logf_("http: GIVE UP: WinHttpConnect import never resolved; hook not installed");
    g_hook_state = -1;
    return 0;
}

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
        InitializeCriticalSection(&g_lock);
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
        cfg.http_log = I("http_log", 0); cfg.block_dry = I("block_dry_run", 0);
        GetPrivateProfileStringA("gz_offline", "block_hosts", "", cfg.block_hosts, (DWORD)sizeof cfg.block_hosts, g_ini);
#undef I
        logf_("gz_offline proxy loaded; system xinput9_1_0 %s", sys ? "ok" : "MISSING");
        if (cfg.persist || cfg.pa || cfg.pb) {
            HANDLE t = CreateThread(NULL, 0, worker, NULL, 0, NULL);
            if (t) CloseHandle(t); else logf_("CreateThread failed; nothing done");
        } else if (!cfg.http_log && !cfg.block_hosts[0])
            logf_("all features disabled (set persist_optout=1 / patch_pa=1 / patch_pb=1 / block_hosts=... in gz_offline.ini)");
        if (cfg.http_log || cfg.block_hosts[0]) {
            int r = try_install_hook();
            if (r) { g_hook_state = r; if (r < 0) logf_("http: hook not installed"); }
            else { HANDLE t = CreateThread(NULL, 0, hook_retry, NULL, 0, NULL); if (t) CloseHandle(t); }
        }
    }
    return TRUE;
}
