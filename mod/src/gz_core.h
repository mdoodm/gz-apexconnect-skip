/* Portable core for the Generation Zero proxy: masked patterns, scanner, build check,
   and the opt-out keeper loop. No OS headers: the OS bits are injected through gz_ops,
   so the same code runs in the proxy DLL and in the host test harness.
   Verified build: Steam buildid 17040772 (exe sha256 prefix f8db1f45df1f83fc). */
#ifndef GZ_CORE_H
#define GZ_CORE_H
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* ---- verified build identity (work/gz.exe) ---- */
#define GZ_TIMESTAMP   0x678a4e5bu
#define GZ_SIZEOFIMAGE 0x02d0d000u
#define GZ_MGR_GLOBAL_RVA 0x2abebe8u   /* CSocialManager* global */
#define GZ_OPTOUT_OFF  0x44            /* sticky "opted out / social disabled" byte */

static size_t gz_scan(const uint8_t *buf, size_t len, const uint8_t *pat,
                      const uint8_t *mask, size_t plen, size_t *first)
{
    size_t i, j, n = 0;
    *first = (size_t)-1;
    if (len < plen) return 0;
    for (i = 0; i + plen <= len; i++) {
        if (buf[i] != pat[0]) continue;
        for (j = 1; j < plen; j++)
            if (mask[j] && buf[i + j] != pat[j]) break;
        if (j == plen) { if (!n) *first = i; n++; }
    }
    return n;
}

/* ---- patch descriptors (patterns built with tools/pat.py, rel/disp wildcarded) ---- */
typedef struct {
    const char *name; const uint8_t *pat, *mask; size_t len;
    size_t off;                 /* patch offset inside the match */
    size_t nbytes; uint8_t old_[2], new_[2];
    uint32_t rva;               /* expected match RVA on the verified build (informational) */
} gz_patch;

/* PA: CSocialManager::Update 0xa0327e: cmp [rsi+0x44],bl ; jne skip ; ... state in {0xe,0xf} -> RequestSignup.
   75 -> EB: never re-request the screen in state 0xe/0xf. */
static const uint8_t GZ_PA_PAT[19]  = {0x38,0x5E,0x44,0x75,0,0x8B,0x86,0xC0,0,0,0,0x83,0xE8,0x0E,0x83,0xF8,0x01,0x77,0};
static const uint8_t GZ_PA_MASK[19] = {1,1,1,1,0,1,1,1,1,1,1,1,1,1,1,1,1,1,0};
static const gz_patch GZ_PA = {"PA", GZ_PA_PAT, GZ_PA_MASK, 19, 3, 1, {0x75,0}, {0xEB,0}, 0xa0327e};

/* PB: Update 0xa031c6: state 0x11 && [+0x3d]==0 && [+0x44]==0 -> post signup UI event.
   second 0F 85 rel32 (jne when +0x44!=0) -> 90 E9 rel32: same end address, so the rel32 stays unchanged
   (the notes' "rel32+1" is not needed): always jump over the event post. */
static const uint8_t GZ_PB_PAT[18]  = {0x38,0x5E,0x3D,0x0F,0x85,0,0,0,0,0x38,0x5E,0x44,0x0F,0x85,0,0,0,0};
static const uint8_t GZ_PB_MASK[18] = {1,1,1,1,1,0,0,0,0,1,1,1,1,1,0,0,0,0};
static const gz_patch GZ_PB = {"PB", GZ_PB_PAT, GZ_PB_MASK, 18, 12, 2, {0x0F,0x85}, {0x90,0xE9}, 0xa031c6};

/* GL: tiny function 0x764c20 that loads the manager global twice (mov rcx,[rip+d]).
   Used to derive the global's RVA from code and check it equals GZ_MGR_GLOBAL_RVA.
   Loads at match+15 (disp at +18, insn end +22) and match+28 (disp at +31, end +35). */
static const uint8_t GZ_GL_PAT[51] = {
 0x40,0x53,0x48,0x83,0xEC,0x30,0x48,0xC7,0x44,0x24,0x20,0xFE,0xFF,0xFF,0xFF,
 0x48,0x8B,0x0D,0,0,0,0, 0xE8,0,0,0,0, 0x90,
 0x48,0x8B,0x0D,0,0,0,0, 0x48,0x85,0xC9,0x74,0, 0x48,0x8B,0x01,0xBA,0x01,0,0,0,0xFF,0x10,0x90};
static const uint8_t GZ_GL_MASK[51] = {
 1,1,1,1,1,1,1,1,1,1,1,1,1,1,1, 1,1,1,0,0,0,0, 1,0,0,0,0, 1,
 1,1,1,0,0,0,0, 1,1,1,1,0, 1,1,1,1,1,1,1,1,1,1,1};

/* Apply a patch at a match start. Returns 1 if written, 0 if old bytes differ (nothing written). */
static int gz_poke(uint8_t *match, const gz_patch *p)
{
    size_t i;
    for (i = 0; i < p->nbytes; i++) if (match[p->off + i] != p->old_[i]) return 0;
    for (i = 0; i < p->nbytes; i++) match[p->off + i] = p->new_[i];
    return 1;
}

/* ---- build / global resolution ----
   Returns 1 and *rva_out = GZ_MGR_GLOBAL_RVA only if: PE timestamp + SizeOfImage match the verified
   build, GL is unique in .text, both loads in GL resolve to the same RVA, and it equals the
   expected RVA. Anything else -> 0 with *why set. */
static int gz_resolve_global(const uint8_t *image_hdr, const uint8_t *text, size_t tlen,
                             uint32_t text_rva, uint32_t *rva_out, const char **why)
{
    uint32_t lf, ts, soi; size_t first, n; const uint8_t *m; int32_t d1, d2; uint32_t r1, r2;
    *why = "";
    memcpy(&lf, image_hdr + 0x3c, 4);
    if (lf > 0x1000 || memcmp(image_hdr + lf, "PE\0\0", 4)) { *why = "bad PE header"; return 0; }
    memcpy(&ts, image_hdr + lf + 8, 4);
    memcpy(&soi, image_hdr + lf + 24 + 56, 4);
    if (ts != GZ_TIMESTAMP || soi != GZ_SIZEOFIMAGE) { *why = "PE timestamp/SizeOfImage differ from build 17040772"; return 0; }
    n = gz_scan(text, tlen, GZ_GL_PAT, GZ_GL_MASK, sizeof GZ_GL_PAT, &first);
    if (n != 1) { *why = n ? "global-anchor pattern not unique" : "global-anchor pattern not found"; return 0; }
    m = text + first;
    memcpy(&d1, m + 18, 4); memcpy(&d2, m + 31, 4);
    r1 = (uint32_t)((int64_t)text_rva + (int64_t)first + 22 + d1);
    r2 = (uint32_t)((int64_t)text_rva + (int64_t)first + 35 + d2);
    if (r1 != r2) { *why = "anchor loads disagree"; return 0; }
    if (r1 != GZ_MGR_GLOBAL_RVA) { *why = "derived global RVA differs from expected"; return 0; }
    *rva_out = r1;
    return 1;
}

/* ---- opt-out keeper ---- */
typedef struct {
    void (*sleep_ms)(int);
    unsigned (*now_ms)(void);
    void (*log)(const char *fmt, ...);
    int  (*readable)(const void *p, size_t len);
} gz_ops;
typedef struct {
    int dry_run;
    int poll_ms;      /* poll period (low rate) */
    int stable_ms;    /* stop after this long with the byte unchanged at 1 */
    int wait_ms;      /* give up if the manager pointer is not non-null within this */
    int max_ms;       /* hard cap on total keeper lifetime */
} gz_keep_cfg;
enum { GZ_K_STABLE = 0, GZ_K_DRYRUN = 1, GZ_K_NOMGR = 2, GZ_K_MAXTIME = 3, GZ_K_STOPPED = 4 };

/* slot = address of the CSocialManager* global. Writes ONLY byte manager+0x44. */
static int gz_keep_run(uint8_t *volatile *slot, const gz_keep_cfg *c, const gz_ops *o, volatile int *stop)
{
    unsigned t0 = o->now_ms(), tw = t0, ts = t0, bad_logged = 0; unsigned writes = 0;
    uint8_t *cur = NULL;
    for (;;) {
        unsigned now = o->now_ms(); uint8_t *m;
        if (stop && *stop) { o->log("keeper: stopped by request"); return GZ_K_STOPPED; }
        if ((int)(now - t0) > c->max_ms) { o->log("keeper: max_ms reached; stopping (writes=%u)", writes); return GZ_K_MAXTIME; }
        m = *slot;
        if (!m) {
            if (cur) { o->log("keeper: manager pointer became null"); cur = NULL; tw = now; }
            if ((int)(now - tw) > c->wait_ms) { o->log("keeper: GIVE UP: manager pointer still null after %d ms; nothing written", c->wait_ms); return GZ_K_NOMGR; }
        } else if (!o->readable(m + GZ_OPTOUT_OFF, 1)) {
            if (bad_logged != (unsigned)(uintptr_t)m) { bad_logged = (unsigned)(uintptr_t)m; o->log("keeper: manager pointer %p not readable; not touching it", (void*)m); }
            if ((int)(now - tw) > c->wait_ms) { o->log("keeper: GIVE UP: manager pointer unusable; nothing written"); return GZ_K_NOMGR; }
        } else {
            if (m != cur) {
                cur = m;
                o->log("keeper: manager at %p, +0x44=%u +0x3e=%u (+0x3e is never written)", (void*)m, m[GZ_OPTOUT_OFF], m[0x3e]);
                if (c->dry_run) { o->log("keeper: persist_optout_dry_run=1: would set +0x44=1; not writing"); return GZ_K_DRYRUN; }
                ts = now;
            }
            if (m[GZ_OPTOUT_OFF] != 1) {
                o->log("keeper: +0x44 was %u -> writing 1 (write #%u)", m[GZ_OPTOUT_OFF], ++writes);
                m[GZ_OPTOUT_OFF] = 1; ts = now;
            } else if ((int)(now - ts) >= c->stable_ms) {
                o->log("keeper: +0x44 stable at 1 for %d ms; stopping (writes=%u)", c->stable_ms, writes);
                return GZ_K_STABLE;
            }
        }
        o->sleep_ms(c->poll_ms);
    }
}

/* ---- network host blocking (telemetry) ---- */
static int gz_lc(int c) { return (c >= 'A' && c <= 'Z') ? c + 32 : c; }
static int gz_ieq(const char *a, size_t al, const char *b, size_t bl)
{
    size_t i;
    if (al != bl) return 0;
    for (i = 0; i < al; i++) if (gz_lc((unsigned char)a[i]) != gz_lc((unsigned char)b[i])) return 0;
    return 1;
}
/* list: entries separated by ',' ';' or whitespace. "host" matches exactly (case-insensitive);
   "*.example.com" matches any subdomain of example.com, not example.com itself. */
static int gz_host_listed(const char *list, const char *host)
{
    size_t hl = host ? strlen(host) : 0;
    const char *p = list;
    if (!list || !host || !hl) return 0;
    while (*p) {
        const char *s; size_t n;
        while (*p == ',' || *p == ';' || *p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        s = p;
        while (*p && *p != ',' && *p != ';' && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') p++;
        n = (size_t)(p - s);
        if (!n) continue;
        if (n > 2 && s[0] == '*' && s[1] == '.') {
            if (hl > n - 1 && gz_ieq(host + hl - (n - 1), n - 1, s + 1, n - 1)) return 1;
        } else if (gz_ieq(host, hl, s, n)) return 1;
    }
    return 0;
}

/* Locate the IAT slot of an import by name inside a LOADED PE64 image (img = module base, offsets are RVAs).
   Returns a pointer to the 8-byte slot or NULL. Every read is bounds-checked against SizeOfImage. */
static uint32_t gz_rd32(const uint8_t *img, uint32_t size, uint32_t off)
{ uint32_t v = 0; if ((uint64_t)off + 4 <= size) memcpy(&v, img + off, 4); return v; }
static uint64_t gz_rd64(const uint8_t *img, uint32_t size, uint32_t off)
{ uint64_t v = 0; if ((uint64_t)off + 8 <= size) memcpy(&v, img + off, 8); return v; }
static int gz_cstr_ieq(const uint8_t *img, uint32_t size, uint32_t off, const char *want)
{
    size_t n = strlen(want), i;
    if (!off || (uint64_t)off + n + 1 > size) return 0;
    for (i = 0; i < n; i++) if (gz_lc(img[off + i]) != gz_lc((unsigned char)want[i])) return 0;
    return img[off + n] == 0;
}
static uint64_t *gz_iat_slot(const uint8_t *img, const char *dll, const char *func)
{
    uint32_t lfanew, size, impva, d, maxd;
    if (!img || gz_rd32(img, 0x1000, 0) == 0) return NULL;
    if ((gz_rd32(img, 0x1000, 0) & 0xffffu) != 0x5a4du) return NULL;
    lfanew = gz_rd32(img, 0x1000, 0x3c);
    if (lfanew > 0x1000 - 0x120 || gz_rd32(img, 0x1000, lfanew) != 0x00004550u) return NULL;
    if ((gz_rd32(img, 0x1000, lfanew + 24) & 0xffffu) != 0x20bu) return NULL;
    size = gz_rd32(img, 0x1000, lfanew + 24 + 56);          /* SizeOfImage */
    impva = gz_rd32(img, 0x1000, lfanew + 24 + 0x70 + 8);   /* import directory RVA */
    if (!size || !impva || impva >= size) return NULL;
    for (d = impva, maxd = 0; maxd < 512; d += 20, maxd++) {
        uint32_t name = gz_rd32(img, size, d + 12), oft = gz_rd32(img, size, d), ft = gz_rd32(img, size, d + 16), k;
        if (!name) break;
        if (!gz_cstr_ieq(img, size, name, dll)) continue;
        if (!oft) oft = ft;
        if (!ft || !oft) return NULL;
        for (k = 0; k < 4096; k++) {
            uint64_t th = gz_rd64(img, size, oft + 8 * k);
            if (!th) break;
            if (th >> 63) continue;                          /* ordinal import */
            if (gz_cstr_ieq(img, size, (uint32_t)th + 2, func))
                return ((uint64_t)ft + 8 * k + 8 <= size) ? (uint64_t *)(uintptr_t)(img + ft + 8 * k) : NULL;
        }
        return NULL;
    }
    return NULL;
}
#endif
