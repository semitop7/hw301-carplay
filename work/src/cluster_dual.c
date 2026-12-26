/* HW301 native second-screen proxy replacement (stock v129 ABI).
 * Stock CPAAProxyEx keeps its main display/socket. This shim owns stream 111:
 * it consumes the car's normal /info display, adds a separate native SETUP,
 * hides 111 from the single-screen stock parser, and relays authenticated
 * phone video with the car session's independently derived stream key.
 * Controls travel through /command in both directions, without a private
 * head-unit protocol. See FINDINGS.md for ABI evidence and validation limits.
 */
#define _GNU_SOURCE
#include "cluster.h"
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#define UTF8         0x08000100
#define TYPE_MAIN    110
#define TYPE_CLUSTER 111
/* The car owns the complete display descriptor. No local geometry fallback:
 * an older/malformed head-unit profile leaves normal CarPlay available. */
#define MAX_VIEWS    64
#define URL_CAP      1024

#define OFF_FILE     "/mnt/UDISK/cluster_dual.off"
#define NORELAY_FILE "/mnt/UDISK/cluster_dual.norelay"
#define DUMP_FILE    "/mnt/UDISK/cluster_dump.on"
#define DUMP_PATH    "/mnt/UDISK/c111.h264"

#define PHONE_PORT    7100          /* preferred phone-facing listener port */
#define HU_CONNECT_MS 1000       /* runs on the phone read path: keep it short */
#define HU_RETRY_S    5             /* pre-connect retry interval */
#define HU_MAX_TRIES  12          /* per head-unit key generation (~1 min) */
#define FRAME_STALL_MS 4000        /* no progress on a partial 111 header or its announced body */
#define HU_WRITE_MS   60           /* max per-frame wait for the head-unit socket; else drop */
#define KF_LATE_S     3              /* one more key frame this long after the relay attaches */
#define SPSSI_SIZE    0x2b8         /* SetupProxyScreenSecurityInfo span, v129 */

#define HDR_SIZE        128
#define OP_VIDEO_FRAME  0
#define OP_VIDEO_CONFIG 1
#define MAX_BODY        (8u * 1024u * 1024u)
#define DESYNC_LIMIT    5           /* consecutive 111 verify fails -> drop the stream, let iOS re-SETUP */
#define DUMP_LIMIT      (2u * 1024u * 1024u)

typedef void *CFRef;
typedef int OSStatus;

typedef struct {
    uint32_t bodySize;
    uint8_t opcode;
    uint8_t smallParam[3];
    uint8_t params[15 * 8];
} ScreenHeader;

typedef union {
    uint64_t align;
    unsigned char bytes[512];
} AesCtx;

_Static_assert(sizeof(ScreenHeader) == HDR_SIZE, "screen header must be 128 bytes");

/* ---- real functions (resolved lazily) ---------------------------------- */
static int64_t (*r_get_i64)(CFRef, CFRef, OSStatus *);
static OSStatus (*r_ctr_init)(void *, const uint8_t *, const uint8_t *);
static OSStatus (*r_ctr_update)(void *, const void *, size_t, void *);
static void (*r_ctr_final)(void *);
static CFRef (*r_info)(void *, void *, void *, OSStatus *);
static OSStatus (*r_setup)(void *, CFRef, CFRef *);
static void (*r_teardown)(void *, CFRef, OSStatus, void *);
static OSStatus (*r_send_cmd)(void *, CFRef, void *, void *);
static void (*r_derive)(const void *, size_t, uint64_t, uint8_t *, uint8_t *);

#if STEP_DECRYPT
/* ChaCha state in libCoreUtils v129 writes through offset 0xe8 (233 bytes). */
typedef union {
    uint64_t align;
    unsigned char b[256];
} ChaChaCtx;
static OSStatus (*r_pair_derive)(void *, const void *, size_t, const void *, size_t, size_t, uint8_t *);
static void (*r_cc_init)(void *, const uint8_t *, const uint8_t *);
static void (*r_cc_aad)(void *, const void *, size_t);
static size_t (*r_cc_dec)(void *, const void *, size_t, void *);
static size_t (*r_cc_verify)(void *, void *, const uint8_t *, OSStatus *);
#endif

static void (*cf_release)(CFRef);
static CFRef (*cf_retain)(CFRef);
static CFRef (*cf_string)(CFRef, const char *, uint32_t);
static unsigned long (*cf_get_type)(CFRef);
static unsigned long (*cf_dict_type)(void);
static unsigned long (*cf_array_type)(void);
static unsigned long (*cf_string_type)(void);
static CFRef (*cf_dict_get)(CFRef, CFRef);
static void (*cf_dict_set)(CFRef, CFRef, CFRef);
static void (*cf_dict_remove)(CFRef, CFRef);
static void (*cf_dict_set_i64)(CFRef, CFRef, int64_t);
static CFRef (*cf_dict_copy)(CFRef, long, CFRef);
static CFRef (*cf_dict_new)(CFRef, long, const void *, const void *);
static CFRef (*cf_array_new)(CFRef, long, const void *);
static CFRef (*cf_array_copy)(CFRef, long, CFRef);
static void (*cf_array_append)(CFRef, const void *);
static CFRef (*cf_array_get)(CFRef, long);
static long (*cf_array_count)(CFRef);
static const char *(*cf_cstr_ptr)(CFRef, uint32_t);
static int (*cf_cstr_get)(CFRef, char *, long, uint32_t);
static const void *array_cb, *dict_key_cb, *dict_val_cb, *bool_false;

/* introspection (optional; resolved best-effort, not required by the hooks) */
static void (*cf_dict_apply)(CFRef, void (*)(CFRef, CFRef, void *), void *);
static int64_t (*cf_get_i64)(CFRef, OSStatus *);
static unsigned long (*cf_number_type)(void);
static unsigned long (*cf_boolean_type)(void);
static unsigned long (*cf_data_type)(void);

static CFRef k_type, k_conn, k_streams, k_displays, k_features;
static CFRef (*r_plist_read)(const void *, size_t, OSStatus *);
static CFRef g_car_display;             /* owned immutable snapshot, under g_lock */
static int g_car_port;
static void *(*r_plist_write)(CFRef, size_t *, OSStatus *);
static void (*r_client_invalidate)(void *);
static OSStatus (*r_peer_address)(void *, void *, size_t, void *);
static void **r_car_client;
static const uint8_t *r_car_master;
static void **r_car_pair;
/* v129 exports a distinct pairing API for the USB client. */
static OSStatus (*car_derive)(void *, const void *, size_t, const void *, size_t, size_t, uint8_t *);
static void (*car_seal)(const uint8_t *, const uint8_t *, const void *, size_t, const void *, size_t, void *,
                        uint8_t *);
static int car_paired;
static uint8_t car_tx_key[32], car_tx_nonce[8];

static void wipe_tx(uint8_t *p, size_t n) {
    volatile uint8_t *v = p;
    while (n--) *v++ = 0;
}
static struct sockaddr_storage g_car_addr;
static socklen_t g_car_addr_len;
static uint64_t g_car_cid, g_car_main_cid;
static uint8_t g_car_master[16];
static int g_car_pending;
static void car_reset(int forget_display);
static void car_reset_stream(void);

static int car_needs_setup_for(uint64_t main_cid);
static void capture_car_command(CFRef request);
static void service_car_commands(void *session, unsigned gen);

/* address range of CPAAProxyEx's SetupProxyScreenSecurityInfo, for caller test */
static uintptr_t g_spssi_lo, g_spssi_hi;
static uintptr_t g_createplist_lo, g_createplist_hi;
static void *g_cpaa_base;        /* dli_fbase of a CPAAProxyEx symbol */

static pthread_once_t g_once = PTHREAD_ONCE_INIT;
static int g_ok;
static __thread int t_busy;

/* ---- shared session state ---------------------------------------------- */
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static uint8_t g_hu_key[16], g_hu_iv[16];   /* car stream-111 key: independent connection ID */
static int g_hu_key_valid;
/* Two independent generations. A phone-side 111 SETUP or teardown retires the
 * receiver thread (g_rx_gen). A head-unit screen re-setup only re-keys the
 * relay (g_hu_gen). They must not share a counter: a HU re-setup ~190s into a
 * session would otherwise kill the live phone 111 stream. */
static unsigned g_rx_gen;
static int g_rx_active; /* current g_rx_gen receiver accepted peer and polls car commands */
static unsigned g_hu_gen;

/* ---- logging ----------------------------------------------------------- */
#if CLUSTER_DIAG
CLUSTER_INTERNAL void dlog(const char *fmt, ...) {
    char b[256], line[288];
    va_list ap;
    int n;
    int fd = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
    if (fd < 0) return;
    va_start(ap, fmt);
    vsnprintf(b, sizeof b, fmt, ap);
    va_end(ap);
    n = snprintf(line, sizeof line, "cluster_dual: %s\n", b);
    if (n > 0) {
        ssize_t w = write(fd, line, (size_t)(n < (int)sizeof line ? n : (int)sizeof line - 1));
        (void)w;
    }
    close(fd);
}
#endif

CLUSTER_INTERNAL int flag(const char *path) {
    return access(path, F_OK) == 0;
}
CLUSTER_INTERNAL int disabled(void) {
    const char *e = getenv("CLUSTER_DUAL");
    if (e && e[0] == '0') return 1;
    return flag(OFF_FILE);
}

/* The dongle's musl predates the time64 ABI: no stock binary imports any
 * *time64 symbol. The toolchain's newer musl headers rename dlsym() and time()
 * to __dlsym_time64 / __time64 once <bits/alltypes.h> has been included (here
 * via <arpa/inet.h> before <dlfcn.h>). musl refuses to load a library with an
 * unresolved symbol, so CPAAProxyEx would exit at startup: no hostapd (AP),
 * no USB gadget, no Wi-Fi flashing. Bind the original names explicitly;
 * build.sh also rejects any shim that imports a *time64 symbol. */
#ifdef HW301_HOST_TEST
#define dlsym_plain dlsym
#define time_plain  time
#define clock_plain clock_gettime
typedef struct timespec PlainTime;
#else
void *dlsym_plain(void *__restrict, const char *__restrict) __asm__("dlsym");
long time_plain(long *) __asm__("time");
typedef struct { int32_t tv_sec, tv_nsec; } PlainTime;
int clock_plain(int, PlainTime *) __asm__("clock_gettime");
#endif

CLUSTER_INTERNAL void *next_sym(const char *name) {
    void *p = dlsym_plain(RTLD_NEXT, name);
    return p ? p : dlsym_plain(RTLD_DEFAULT, name);
}

/* Interposed exported symbols must never fall back to RTLD_DEFAULT or resolve to
 * themselves: missing RTLD_NEXT fails closed instead of recursing to overflow. */
CLUSTER_INTERNAL void *next_hook(const char *name, uintptr_t self) {
    void *p = dlsym_plain(RTLD_NEXT, name);
    return p && (uintptr_t)p != self ? p : 0;
}

CLUSTER_INTERNAL void *cluster_default_sym(const char *name) {
    return dlsym_plain(RTLD_DEFAULT, name);
}

static void clamp_deadline(long *deadline, long now, long max_wait) {
    if (*deadline && (*deadline < 0 || now < 0 || (*deadline > now && *deadline - now > max_wait))) *deadline = now;
}

OSStatus AES_CTR_Init(void *ctx, const uint8_t *key, const uint8_t *iv);
CFRef AirPlayCopyServerInfo(void *session, void *properties, void *mac, OSStatus *err);
OSStatus AirPlayReceiverSessionSetup(void *session, CFRef request, CFRef *response);
void AirPlayReceiverSessionTearDown(void *session, CFRef request, OSStatus reason, void *done);
OSStatus AirPlayReceiverSessionSendCommand(void *session, CFRef request, void *completion, void *context);

#if STEP_DECRYPT
/* Optional symbols: a missing one disables decrypt and leaves the shim up.
 * next_sym only, so check_imports.sh does not grow a hard NEEDED entry. */
static int chacha_resolve(void) {
    if (!r_pair_derive) *(void **)&r_pair_derive = next_sym("PairingSessionDeriveKey");
    if (!r_cc_init) *(void **)&r_cc_init = next_sym("chacha20_poly1305_init_64x64");
    if (!r_cc_aad) *(void **)&r_cc_aad = next_sym("chacha20_poly1305_add_aad");
    if (!r_cc_dec) *(void **)&r_cc_dec = next_sym("chacha20_poly1305_decrypt");
    if (!r_cc_verify) *(void **)&r_cc_verify = next_sym("chacha20_poly1305_verify");
    if (r_pair_derive && r_cc_init && r_cc_aad && r_cc_dec && r_cc_verify) return 1;
    dlog("chacha missing derive=%d init=%d aad=%d dec=%d verify=%d", r_pair_derive != 0, r_cc_init != 0, r_cc_aad != 0,
         r_cc_dec != 0, r_cc_verify != 0);
    return 0;
}
#endif

static CFRef s_cf(const char *text) {
    return cf_string ? cf_string(0, text, UTF8) : 0;
}

/* ---- bind ------------------------------------------------------------- */
static ssize_t (*r_sendmsg)(int, const struct msghdr *, int);
static void bind_all(void) {
    Dl_info di;
    void *spssi;
#define NEED(dst, name)                    \
    do {                                   \
        *(void **)&(dst) = next_sym(name); \
        if (!(dst)) {                      \
            dlog("missing %s", name);      \
            return;                        \
        }                                  \
    } while (0)
#define NEED_HOOK(dst, name, fn)                             \
    do {                                                     \
        *(void **)&(dst) = next_hook(name, (uintptr_t)(fn)); \
        if (!(dst)) {                                        \
            dlog("missing %s", name);                        \
            return;                                          \
        }                                                    \
    } while (0)
    *(void **)&r_sendmsg = next_sym("sendmsg");
    NEED(r_get_i64, "CFDictionaryGetInt64");
    NEED_HOOK(r_ctr_init, "AES_CTR_Init", AES_CTR_Init);
    NEED(r_ctr_update, "AES_CTR_Update");
    NEED(r_ctr_final, "AES_CTR_Final");
    NEED_HOOK(r_info, "AirPlayCopyServerInfo", AirPlayCopyServerInfo);
    NEED_HOOK(r_setup, "AirPlayReceiverSessionSetup", AirPlayReceiverSessionSetup);
    NEED_HOOK(r_teardown, "AirPlayReceiverSessionTearDown", AirPlayReceiverSessionTearDown);
    NEED_HOOK(r_send_cmd, "AirPlayReceiverSessionSendCommand", AirPlayReceiverSessionSendCommand);
    NEED(r_derive, "AirPlay_DeriveAESKeySHA512ForScreen");
    NEED(cf_release, "CFRelease");
    NEED(cf_retain, "CFRetain");
    NEED(cf_string, "CFStringCreateWithCString");
    NEED(cf_get_type, "CFGetTypeID");
    NEED(cf_dict_type, "CFDictionaryGetTypeID");
    NEED(cf_array_type, "CFArrayGetTypeID");
    NEED(cf_string_type, "CFStringGetTypeID");
    NEED(cf_dict_get, "CFDictionaryGetValue");
    NEED(cf_dict_set, "CFDictionarySetValue");
    NEED(cf_dict_remove, "CFDictionaryRemoveValue");
    NEED(cf_dict_set_i64, "CFDictionarySetInt64");
    NEED(cf_dict_copy, "CFDictionaryCreateMutableCopy");
    NEED(cf_dict_new, "CFDictionaryCreateMutable");
    NEED(cf_array_new, "CFArrayCreateMutable");
    NEED(cf_array_copy, "CFArrayCreateMutableCopy");
    NEED(cf_array_append, "CFArrayAppendValue");
    NEED(cf_array_get, "CFArrayGetValueAtIndex");
    NEED(cf_array_count, "CFArrayGetCount");
    NEED(array_cb, "kCFLArrayCallBacksCFLTypes");
    NEED(dict_key_cb, "kCFLDictionaryKeyCallBacksCFLTypes");
    NEED(dict_val_cb, "kCFLDictionaryValueCallBacksCFLTypes");
    NEED(bool_false, "kCFLBooleanFalse");
    /* kCFLBooleanFalse is a 4-byte pointer VARIABLE (libCoreUtils .data, size 4),
     * not the boolean object: dlsym gives the variable's address. The callback
     * tables above are real structs (20/24 bytes), so they are used by address.
     * v1143 put the variable's address into viewAreas -> malformed /info. */
    bool_false = *(const void *const *)bool_false;
    if (!bool_false) {
        dlog("kCFLBooleanFalse is NULL");
        return;
    }
#undef NEED
#undef NEED_HOOK
    *(void **)&cf_cstr_ptr = next_sym("CFStringGetCStringPtr");
    *(void **)&cf_cstr_get = next_sym("CFStringGetCString");
    *(void **)&cf_dict_apply = next_sym("CFDictionaryApplyFunction");
    *(void **)&cf_get_i64 = next_sym("CFGetInt64");
    *(void **)&cf_number_type = next_sym("CFNumberGetTypeID");
    *(void **)&cf_boolean_type = next_sym("CFBooleanGetTypeID");
    *(void **)&cf_data_type = next_sym("CFDataGetTypeID");

    *(void **)&r_peer_address = next_sym("HTTPClientGetPeerAddress");
    r_car_client = dlsym_plain(RTLD_DEFAULT, "gAirPlayClient");
    r_car_master = dlsym_plain(RTLD_DEFAULT, "gSessionAesKey");
    r_car_pair = dlsym_plain(RTLD_DEFAULT, "gPairVerifySessionHomeKit");
    *(void **)&car_derive = dlsym_plain(RTLD_DEFAULT, "ProxyPairingSessionDeriveKey");
    *(void **)&car_seal = next_sym("chacha20_poly1305_encrypt_all_64x64");

    /* SetupProxyScreenSecurityInfo is a CPAAProxyEx (executable) export */
    spssi = dlsym_plain(RTLD_DEFAULT, "SetupProxyScreenSecurityInfo");
    if (spssi && dladdr(spssi, &di)) {
        g_spssi_lo = (uintptr_t)spssi;
        g_spssi_hi = (uintptr_t)spssi + SPSSI_SIZE;
        g_cpaa_base = di.dli_fbase;
    }
    spssi = dlsym_plain(RTLD_DEFAULT, "CreateHTTPRequestMsgWithPList");
    g_createplist_lo = (uintptr_t)spssi;
    g_createplist_hi = g_createplist_lo + 0x190; /* verified v129 symbol size */

#if STEP_DECRYPT
    chacha_resolve();   /* best-effort; decrypt bails later if any pointer is NULL */
#endif
    k_type = s_cf("type");
    k_conn = s_cf("streamConnectionID");
    k_streams = s_cf("streams");
    k_displays = s_cf("displays");
    k_features = s_cf("enabledFeatures");
    g_ok = k_type && k_conn && k_streams && k_displays && k_features;
    if (!g_ok) dlog("CF key alloc failed");
    /* step-1 readiness signal for step 3: both must be non-zero, otherwise the
     * head-unit key capture and the 111 injection are silently inactive */
    dlog("bind ok=%d step=%d spssi=%p cpaa_base=%p", g_ok, CLUSTER_STEP, (void *)g_spssi_lo, g_cpaa_base);
}

static int ready(void) {
    pthread_once(&g_once, bind_all);
    return g_ok;
}

/* ---- CF helpers -------------------------------------------------------- */
static int is_type(CFRef v, unsigned long (*type_fn)(void)) {
    return v && type_fn && cf_get_type(v) == type_fn();
}

static int dict_type(CFRef d) {
    OSStatus err = 0;
    int64_t t;
    if (!is_type(d, cf_dict_type)) return -1;
    t = r_get_i64(d, k_type, &err);
    return err ? -1 : (int)t;
}

static uint64_t dict_cid(CFRef d) {
    OSStatus err = 0;
    int64_t v;
    if (!is_type(d, cf_dict_type)) return 0;
    v = r_get_i64(d, k_conn, &err);
    return err ? 0 : (uint64_t)v;
}

static int set_i64(CFRef d, const char *key, int64_t v) {
    CFRef k = s_cf(key);
    if (!k) return 0;
    cf_dict_set_i64(d, k, v);
    cf_release(k);
    return 1;
}
static int set_str(CFRef d, const char *key, const char *v) {
    CFRef k = s_cf(key), s = s_cf(v);
    int ok = k && s;
    if (ok) cf_dict_set(d, k, s);
    if (s) cf_release(s);
    if (k) cf_release(k);
    return ok;
}
static int set_value(CFRef d, const char *key, CFRef v) {
    CFRef k = s_cf(key);
    if (!k || !v) {
        if (k) cf_release(k);
        return 0;
    }
    cf_dict_set(d, k, v);
    cf_release(k);
    return 1;
}
static int ascii_eq(CFRef v, const char *want) {
    char buf[64];
    const char *p = 0;
    if (!is_type(v, cf_string_type)) return 0;
    if (cf_cstr_ptr) p = cf_cstr_ptr(v, UTF8);
    if (!p && cf_cstr_get && cf_cstr_get(v, buf, (long)sizeof buf, UTF8)) p = buf;
    return p && strcmp(p, want) == 0;
}
static CFRef streams_of(CFRef d) {
    CFRef s;
    if (!is_type(d, cf_dict_type)) return 0;
    s = cf_dict_get(d, k_streams);
    return is_type(s, cf_array_type) ? s : 0;
}
static CFRef find_stream(CFRef dict, int type) {
    CFRef s = streams_of(dict);
    long i, n;
    if (!s) return 0;
    n = cf_array_count(s);
    for (i = 0; i < n; i++) {
        CFRef sd = cf_array_get(s, i);
        if (dict_type(sd) == type) return sd;
    }
    return 0;
}
/* ---- caller identity --------------------------------------------------- */
static int caller_is_cpaa(void *ra) {
    Dl_info di;
    if (!g_cpaa_base) return 0;
    return dladdr(ra, &di) && di.dli_fbase == g_cpaa_base;
}

/* ---- car-owned profile, captured at CPAAProxyEx's /info plist decode ---- */
static CFRef get_value(CFRef d, const char *name) {
    CFRef k, v = 0;
    if (!is_type(d, cf_dict_type)) return 0;
    k = s_cf(name);
    if (k) {
        v = cf_dict_get(d, k);
        cf_release(k);
    }
    return v;
}

static int get_int(CFRef d, const char *name, int64_t lo, int64_t hi, int64_t *out) {
    CFRef k, v;
    OSStatus e = -1;
    int64_t n;
    if (!is_type(d, cf_dict_type)) return 0;
    k = s_cf(name);
    if (!k) return 0;
    v = cf_dict_get(d, k);
    if (!is_type(v, cf_number_type)) {
        cf_release(k);
        return 0;
    }
    n = r_get_i64(d, k, &e);
    cf_release(k);
    if (e || n < lo || n > hi) return 0;
    *out = n;
    return 1;
}

static int get_string(CFRef d, const char *name, char *out, size_t cap) {
    CFRef v = get_value(d, name);
    out[0] = 0;
    return is_type(v, cf_string_type) && cf_cstr_get && cf_cstr_get(v, out, (long)cap, UTF8) && out[0];
}

static int valid_rect(CFRef d, int64_t w, int64_t h) {
    int64_t x, y, rw, rh;
    return get_int(d, "originXPixels", 0, w - 1, &x) && get_int(d, "originYPixels", 0, h - 1, &y) &&
           get_int(d, "widthPixels", 1, w - x, &rw) && get_int(d, "heightPixels", 1, h - y, &rh);
}

/* Validate the fields we consume; preserve every other car-provided field.
 * viewAreas and initialURL are optional in the native display descriptor. */
static int valid_car_display(CFRef d) {
    int64_t w, h, initial;
    CFRef areas;
    char uuid[64];
    long i, count;
    if (dict_type(d) != TYPE_CLUSTER || !get_int(d, "widthPixels", 1, 16384, &w) ||
        !get_int(d, "heightPixels", 1, 16384, &h) || !get_string(d, "uuid", uuid, sizeof uuid) || strlen(uuid) != 36)
        return 0;
    areas = get_value(d, "viewAreas");
    if (!areas) return 1;
    if (!is_type(areas, cf_array_type)) return 0;
    count = cf_array_count(areas);
    if (count < 1 || count > MAX_VIEWS || !get_int(d, "initialViewArea", 0, count - 1, &initial)) return 0;
    for (i = 0; i < count; ++i) {
        CFRef area = cf_array_get(areas, i), safe = get_value(area, "safeArea");
        int64_t aw, ah;
        if (!valid_rect(area, w, h) || !get_int(area, "widthPixels", 1, w, &aw) ||
            !get_int(area, "heightPixels", 1, h, &ah) || (safe && !valid_rect(safe, aw, ah)))
            return 0;
    }
    return 1;
}

/* Own the returned copy; never mutate a caller's array/dictionary. In particular,
 * an empty streams array must not accidentally become a full stock TEARDOWN. */
static CFRef without_cluster(CFRef root, const char *field) {
    CFRef key = !strcmp(field, "displays") ? k_displays : !strcmp(field, "streams") ? k_streams : 0;
    CFRef old = key ? (is_type(root, cf_dict_type) ? cf_dict_get(root, key) : 0) : get_value(root, field);
    CFRef copy, arr;
    long i;
    int ok;
    if (!is_type(old, cf_array_type)) return 0;
    copy = cf_dict_copy(0, 0, root);
    arr = cf_array_new(0, 0, array_cb);
    if (!copy || !arr) {
        if (copy) cf_release(copy);
        if (arr) cf_release(arr);
        return 0;
    }
    for (i = 0; i < cf_array_count(old); ++i) {
        CFRef item = cf_array_get(old, i);
        if (dict_type(item) != TYPE_CLUSTER) cf_array_append(arr, item);
    }
    if (key) {
        cf_dict_set(copy, key, arr);
        ok = 1;
    } else {
        ok = set_value(copy, field, arr);
    }
    cf_release(arr);
    if (!ok) {
        cf_release(copy);
        return 0;
    }
    return copy;
}

static void capture_car_info(CFRef info) {
    CFRef displays = is_type(info, cf_dict_type) ? cf_dict_get(info, k_displays) : 0, copy = 0, old;
    long i;
    if (!is_type(displays, cf_array_type)) return;
    for (i = 0; i < cf_array_count(displays); ++i) {
        CFRef d = cf_array_get(displays, i);
        if (valid_car_display(d)) {
            copy = cf_dict_copy(0, 0, d);
            break;
        }
    }
    pthread_mutex_lock(&g_lock);
    old = g_car_display;
    g_car_display = copy;
    pthread_mutex_unlock(&g_lock);
    if (old) cf_release(old);
    if (!copy) car_reset(0);
    dlog("native car display %s", copy ? "accepted" : "unavailable");
}

/* Caller holds g_lock. Release a pending/failed 111 SETUP so a later screen
 * SETUP negotiates 111 again with a fresh ID/key. */
static void clear_pending_car_locked(void) {
    g_car_pending = 0;
    g_car_cid = 0;
    g_car_main_cid = 0;
    g_car_port = 0;
    g_car_addr_len = 0;
    g_hu_key_valid = 0;
    car_paired = 0;
    wipe_tx(car_tx_key, sizeof car_tx_key);
    memset(car_tx_nonce, 0, sizeof car_tx_nonce);
    memset(g_car_master, 0, sizeof g_car_master);
    memset(g_hu_key, 0, sizeof g_hu_key);
    memset(g_hu_iv, 0, sizeof g_hu_iv);
}

static void capture_car_setup(CFRef response) {
    CFRef sd = find_stream(response, TYPE_CLUSTER);
    int64_t port;
    uint64_t cid;
    struct sockaddr_storage sa;
    int peer_ok = 0;
    if (!sd) return;
    memset(&sa, 0, sizeof sa);
    if (r_peer_address && r_car_client && *r_car_client)
        peer_ok = r_peer_address(*r_car_client, &sa, sizeof sa, 0) == 0;
    cid = dict_cid(sd);
    pthread_mutex_lock(&g_lock);
    if (g_car_pending && (!cid || cid == g_car_cid)) {
        g_car_pending = 0;
        if (get_int(sd, "dataPort", 1, 65535, &port) && peer_ok &&
            (sa.ss_family == AF_INET || sa.ss_family == AF_INET6)) {
            g_car_port = (int)port;
            g_car_addr = sa;
            g_car_addr_len = sa.ss_family == AF_INET6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
            dlog("native car SETUP 111 cid=%llu port=%d", (unsigned long long)g_car_cid, g_car_port);
        } else {
            /* No usable transport was established. Release the pending ID so
             * a later main SETUP negotiates 111 again with a fresh ID/key. */
            clear_pending_car_locked();
            dlog("native car SETUP 111 invalid port/peer; retry on next screen SETUP");
        }
    }
    pthread_mutex_unlock(&g_lock);
}

static void capture_car_main_only_setup(CFRef response) {
    CFRef main_sd = find_stream(response, TYPE_MAIN);
    int64_t port;
    if (!main_sd || !get_int(main_sd, "dataPort", 1, 65535, &port)) return;
    pthread_mutex_lock(&g_lock);
    if (g_car_pending) {
        clear_pending_car_locked();
        dlog("native car SETUP omitted 111; retry on next screen SETUP");
    }
    pthread_mutex_unlock(&g_lock);
}

CFRef CFBinaryPlistV0CreateWithData(const void *data, size_t len, OSStatus *err) {
    CFRef result, filtered = 0;
    void *ra = __builtin_return_address(0);
    if (!r_plist_read)
        *(void **)&r_plist_read = next_hook("CFBinaryPlistV0CreateWithData", (uintptr_t)CFBinaryPlistV0CreateWithData);
    if (!r_plist_read) {
        if (err) *err = -1;
        return 0;
    }
    result = r_plist_read(data, len, err);
    if (result && !t_busy && ready() && !disabled() && caller_is_cpaa(ra)) {
        int should_filter = 0;
        t_busy = 1;
        if (is_type(result, cf_dict_type) && is_type(cf_dict_get(result, k_displays), cf_array_type)) {
            should_filter = 1;
            capture_car_info(result);
            filtered = without_cluster(result, "displays");
        } else if (find_stream(result, TYPE_CLUSTER)) {
            should_filter = 1;
            capture_car_setup(result);
            filtered = without_cluster(result, "streams");
        } else if (streams_of(result)) {
            capture_car_main_only_setup(result);
        } else {
            capture_car_command(result);
        }
        /* Never expose 111 to the stock parser on an allocation failure. */
        if (should_filter) {
            cf_release(result);
            result = filtered;
            if (!result && err) *err = -1;
        }
        t_busy = 0;
    }
    return result;
}

static int car_available(void) {
    int have;
    pthread_mutex_lock(&g_lock);
    have = g_car_display != 0;
    pthread_mutex_unlock(&g_lock);
    return have;
}

static int car_view_count(void) {
    int count = 0;
    CFRef areas;
    pthread_mutex_lock(&g_lock);
    areas = g_car_display ? get_value(g_car_display, "viewAreas") : 0;
    if (is_type(areas, cf_array_type)) count = (int)cf_array_count(areas);
    pthread_mutex_unlock(&g_lock);
    return count;
}

static void set_car_uuid(CFRef params) {
    pthread_mutex_lock(&g_lock);
    if (g_car_display) set_value(params, "uuid", get_value(g_car_display, "uuid"));
    pthread_mutex_unlock(&g_lock);
}

/* ============ PHONE SIDE: /info advertisement ============ */
static void merge_features(CFRef info, int want_va) {
    CFRef existing = cf_dict_get(info, k_features), copy, alt = 0, va = 0;
    long i, n = 0;
    int have_alt = 0, have_va = 0;
    if (is_type(existing, cf_array_type)) {
        copy = cf_array_copy(0, 0, existing);
        if (copy) n = cf_array_count(copy);
    } else {
        copy = cf_array_new(0, 0, array_cb);
    }
    if (!copy) return;
    for (i = 0; i < n; i++) {
        CFRef it = cf_array_get(copy, i);
        if (ascii_eq(it, "altScreen"))
            have_alt = 1;
        else if (ascii_eq(it, "viewAreas"))
            have_va = 1;
    }
    if (!have_alt && (alt = s_cf("altScreen"))) cf_array_append(copy, alt);
    if (want_va && !have_va && (va = s_cf("viewAreas"))) cf_array_append(copy, va);
    cf_dict_set(info, k_features, copy);
    if (va) cf_release(va);
    if (alt) cf_release(alt);
    cf_release(copy);
}

static int already_cluster(CFRef displays) {
    long i, n = cf_array_count(displays);
    for (i = 0; i < n; i++) {
        CFRef d = cf_array_get(displays, i);
        if (dict_type(d) == TYPE_CLUSTER) return 1;
    }
    return 0;
}

/* ---- stock /info introspection (diagnostic; see STEP 1 RESULT) ---------- */
static void describe(CFRef v, char *out, size_t cap) {
    unsigned long tid;
    if (!v) {
        snprintf(out, cap, "<null>");
        return;
    }
    tid = cf_get_type ? cf_get_type(v) : 0;
    if (cf_string_type && tid == cf_string_type()) {
        /* Copy into our own buffer. CFStringGetCStringPtr returns an internal
         * (sometimes shared/stale) pointer, which garbled this dump before. */
        char b[96];
        b[0] = 0;
        if (!(cf_cstr_get && cf_cstr_get(v, b, (long)sizeof b, UTF8)) && cf_cstr_ptr) {
            const char *p = cf_cstr_ptr(v, UTF8);
            if (p) {
                strncpy(b, p, sizeof b - 1);
                b[sizeof b - 1] = 0;
            }
        }
        snprintf(out, cap, "\"%s\"", b);
    } else if (cf_number_type && tid == cf_number_type()) {
        snprintf(out, cap, "%lld", (long long)(cf_get_i64 ? cf_get_i64(v, 0) : 0));
    } else if (cf_boolean_type && tid == cf_boolean_type()) {
        snprintf(out, cap, "%s", (v == bool_false) ? "false" : "true");
    } else if (cf_array_type && tid == cf_array_type()) {
        snprintf(out, cap, "[array n=%ld]", cf_array_count(v));
    } else if (cf_dict_type && tid == cf_dict_type()) {
        snprintf(out, cap, "{dict}");
    } else if (cf_data_type && tid == cf_data_type()) {
        snprintf(out, cap, "<data>");
    } else {
        snprintf(out, cap, "<tid=%lu>", tid);   /* unknown type -> show its id */
    }
}

static void log_kv(CFRef key, CFRef val, void *ctx) {
    char k[64], v[128];
    describe(key, k, sizeof k);
    describe(val, v, sizeof v);
    dlog("  %s %s = %s", (const char *)ctx, k, v);
}

static void log_info_dict(CFRef base) {
    CFRef displays;
    long i, n;
    if (!cf_dict_apply || !is_type(base, cf_dict_type)) {
        dlog("stock /info: introspection unavailable");
        return;
    }
    dlog("stock /info root:");
    cf_dict_apply(base, log_kv, (void *)"root");
    displays = cf_dict_get(base, k_displays);
    if (!is_type(displays, cf_array_type)) return;
    n = cf_array_count(displays);
    for (i = 0; i < n && i < 4; i++) {
        CFRef d = cf_array_get(displays, i);
        char tag[16];
        snprintf(tag, sizeof tag, "disp[%ld]", i);
        if (is_type(d, cf_dict_type)) cf_dict_apply(d, log_kv, tag);
    }
}

static int apply_car_view_locked(CFRef alt);

/* Return a new info dict, or 0 to keep base. Caller releases base on success. */
static CFRef augment_info(CFRef base) {
    CFRef info, old, displays, alt;
    int have_profile, view = -1;
    if (!ADVERT_FEATURES && !ADVERT_DISPLAY) return 0;   /* stock /info (log only) */
    if (!is_type(base, cf_dict_type)) return 0;
    old = cf_dict_get(base, k_displays);
    if (!is_type(old, cf_array_type) || cf_array_count(old) < 1) return 0;
    if (already_cluster(old)) return 0;
    pthread_mutex_lock(&g_lock);
    have_profile = g_car_display != 0;
    pthread_mutex_unlock(&g_lock);
    if (!have_profile) return 0;
    info = cf_dict_copy(0, 0, base);
    if (!info) return 0;
    if (ADVERT_FEATURES) merge_features(info, car_view_count() > 0);
    if (!ADVERT_DISPLAY) {
        dlog("/info enabledFeatures merged, display not added (ADVERT=%d)", CLUSTER_ADVERT);
        return info;
    }
    displays = cf_array_copy(0, 0, old);
    pthread_mutex_lock(&g_lock);
    alt = g_car_display ? cf_dict_copy(0, 0, g_car_display) : 0;
    if (alt) view = apply_car_view_locked(alt);
    pthread_mutex_unlock(&g_lock);
    if (!displays || !alt) {
        if (displays) cf_release(displays);
        if (alt) cf_release(alt);
        cf_release(info);
        return 0;
    }
    cf_array_append(displays, alt);
    cf_dict_set(info, k_displays, displays);
    dlog("/info cluster display added displays=%ld", cf_array_count(displays));
    if (view >= 0) dlog("/info initialViewArea=%d from the car's last updateViewArea", view);
    cf_release(alt);
    cf_release(displays);
    return info;
}

CFRef AirPlayCopyServerInfo(void *session, void *properties, void *mac, OSStatus *err) {
    CFRef base, edited;
    if (!ready()) return r_info ? r_info(session, properties, mac, err) : 0;
    if (t_busy) return r_info(session, properties, mac, err);
    t_busy = 1;
    base = r_info(session, properties, mac, err);
    t_busy = 0;
    if (!base || disabled()) return base;
    {
        static int dumped;
        if (CLUSTER_DIAG && dumped < 2) {
            dumped++;
            log_info_dict(base);
        }
    }
    edited = augment_info(base);
    if (!edited) return base;
    cf_release(base);
    return edited;
}

/* ============ SCREEN SECURITY ============ */
/* Which cipher does stock pick for the phone's 110 screen? (log-only; answers
 * U2 in step 1). A wireless session with pair-verify can use ChaCha for the
 * screen even when an AES master was set, and then the step-2 AES derivation
 * for 111 would be wrong. Signatures from libAirPlay v129:
 *   Screen_SetSecurityInfo(screen, key[16], iv[16])        0x1b3a0 -> AES_CTR_Init
 *   Screen_SetChaChaSecurityInfo(screen, key, keyLen==32)  0x1b318 */
static OSStatus (*r_scr_aes)(void *, const uint8_t *, const uint8_t *);
static OSStatus (*r_scr_chacha)(void *, const uint8_t *, size_t);

OSStatus AirPlayReceiverSessionScreen_SetSecurityInfo(void *screen, const uint8_t *key, const uint8_t *iv) {
    if (!r_scr_aes)
        *(void **)&r_scr_aes = next_hook("AirPlayReceiverSessionScreen_SetSecurityInfo",
                                         (uintptr_t)AirPlayReceiverSessionScreen_SetSecurityInfo);
    if (!r_scr_aes) return -1;
    if (!disabled()) dlog("phone screen security: AES-CTR screen=%p", screen);
    return r_scr_aes(screen, key, iv);
}

OSStatus AirPlayReceiverSessionScreen_SetChaChaSecurityInfo(void *screen, const uint8_t *key, size_t len) {
    if (!r_scr_chacha)
        *(void **)&r_scr_chacha = next_hook("AirPlayReceiverSessionScreen_SetChaChaSecurityInfo",
                                            (uintptr_t)AirPlayReceiverSessionScreen_SetChaChaSecurityInfo);
    if (!r_scr_chacha) return -1;
    if (!disabled())
        dlog("phone screen security: ChaCha20-Poly1305 keylen=%u screen=%p (step 2 AES path will not decrypt 111)",
             (unsigned)len, screen);
    return r_scr_chacha(screen, key, len);
}

/* Confirm the car session master against stock's main-screen derivation before
 * using it. gSessionAesKey is the SPSSI SHA512 input (v129 GOT 0x17e1a8).
 * Reusing stream 110's *derived* key or connection ID would reuse CTR keystream. */
static void capture_car_key(const uint8_t *key, const uint8_t *iv) {
    uint8_t check_key[16], check_iv[16];
    pthread_mutex_lock(&g_lock);
    if (g_car_cid && g_car_main_cid && !g_hu_key_valid) {
        r_derive(g_car_master, 16, g_car_main_cid, check_key, check_iv);
        if (!memcmp(key, check_key, 16) && !memcmp(iv, check_iv, 16)) {
            r_derive(g_car_master, 16, g_car_cid, g_hu_key, g_hu_iv);
            g_hu_key_valid = 1;
            dlog("native car 111 independent AES ready gen=%u", g_hu_gen);
        } else
            dlog("car master verification failed; cluster remains closed");
        memset(check_key, 0, sizeof check_key);
        memset(check_iv, 0, sizeof check_iv);
    }
    pthread_mutex_unlock(&g_lock);
}

OSStatus AES_CTR_Init(void *ctx, const uint8_t *key, const uint8_t *iv) {
    OSStatus e;
    void *ra = __builtin_return_address(0);
    if (!ready()) return r_ctr_init ? r_ctr_init(ctx, key, iv) : -1;
    e = r_ctr_init(ctx, key, iv);
    if (!e && key && iv && !disabled() && g_spssi_lo && (uintptr_t)ra >= g_spssi_lo && (uintptr_t)ra < g_spssi_hi)
        capture_car_key(key, iv);
    return e;
}

static int random_cid(uint64_t *cid) {
    size_t off = 0;
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    while (off < sizeof *cid) {
        ssize_t n = read(fd, (uint8_t *)cid + off, sizeof *cid - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            close(fd);
            return 0;
        }
        off += (size_t)n;
    }
    close(fd);
    return *cid != 0;
}

static CFRef car_alt(CFRef display, uint64_t cid, void *pair, uint8_t *tx) {
    CFRef alt = cf_dict_new(0, 0, dict_key_cb, dict_val_cb);
    if (!alt) return NULL;
    {
        CFRef uuid = get_value(display, "uuid");
        CFRef fps = get_value(display, "maxFPS");
        cf_dict_set_i64(alt, k_type, TYPE_CLUSTER);
        if (!set_value(alt, "uuid", uuid)) goto fail;
        cf_dict_set_i64(alt, k_conn, (int64_t)cid);
        if (fps && !set_value(alt, "maxFPS", fps)) goto fail;
    }
    if (pair) {
        static const char info[] = "DataStream-Output-Encryption-Key";
        char salt[48];
        int n = snprintf(salt, sizeof salt, "DataStream-Salt%llu", (unsigned long long)cid);
        if (n <= 0 || (size_t)n >= sizeof salt) goto fail;
        if (car_derive(pair, salt, (size_t)n, info, sizeof info - 1, 32, tx)) goto fail;
    }
    return alt;
fail:
    if (alt) cf_release(alt);
    return NULL;
}

/* Called only for CPAA's HTTP plist serialization. Add 111 to the first screen
 * SETUP. Main-only teardown/re-setup does not own the independent car stream. */
static CFRef car_request(CFRef request) {
    CFRef main = find_stream(request, TYPE_MAIN), out = 0, streams = 0, alt = 0, display = 0;
    uint64_t cid, main_cid = dict_cid(main);
    uint8_t tx[32] = {0};
    if (get_value(request, "model")) {
        car_reset(1);
        out = cf_dict_copy(0, 0, request);
        if (out) {
            /* Only the model changes: the head unit's legacy guard needs both
             * iPhone9,1 and 18D70, and the car keeps the stock iOS build string. */
            if (!set_str(out, "model", "HW301")) {
                cf_release(out);
                return 0;
            }
            /* Both features are implemented; actual display data arrives in /info. */
            merge_features(out, 1);
        }
        return out;
    }
    if (!main_cid || find_stream(request, TYPE_CLUSTER) || !car_needs_setup_for(main_cid)) return 0;
    pthread_mutex_lock(&g_lock);
    if (g_car_display) display = cf_retain(g_car_display);
    pthread_mutex_unlock(&g_lock);
    if (!display) return 0;
    /* Never fall back to AES for a paired session. */
    if (!r_car_master || !r_car_pair) goto done;
    void *const pair = *r_car_pair;
    if (pair && (!car_derive || !car_seal)) goto done;
    out = cf_dict_copy(0, 0, request);
    streams = cf_array_copy(0, 0, streams_of(request));
    if (!out || !streams || !random_cid(&cid) || cid == main_cid) goto fail;
    alt = car_alt(display, cid, pair, tx);
    if (!alt) goto fail;
    cf_array_append(streams, alt);
    cf_dict_set(out, k_streams, streams);
    car_reset_stream();
    pthread_mutex_lock(&g_lock);
    g_car_cid = cid;
    g_car_main_cid = main_cid;
    g_car_pending = 1;
    car_paired = pair != NULL;
    if (car_paired) {
        memcpy(car_tx_key, tx, sizeof tx);
        g_hu_key_valid = 1;
    } else {
        memcpy(g_car_master, r_car_master, 16);
    }
    pthread_mutex_unlock(&g_lock);
    dlog("native SETUP main=%llu cluster=%llu", (unsigned long long)main_cid, (unsigned long long)cid);
    goto done;
fail:
    if (out) cf_release(out);
    out = 0;
done:
    wipe_tx(tx, sizeof tx);
    if (alt) cf_release(alt);
    if (streams) cf_release(streams);
    cf_release(display);
    return out;
}

void *CFBinaryPlistV0Create(CFRef request, size_t *len, OSStatus *err) {
    CFRef edited = 0;
    void *data, *ra = __builtin_return_address(0);
    if (!r_plist_write) *(void **)&r_plist_write = next_hook("CFBinaryPlistV0Create", (uintptr_t)CFBinaryPlistV0Create);
    if (!r_plist_write) {
        if (err) *err = -1;
        return 0;
    }
    if (!t_busy && ready() && !disabled() && caller_is_cpaa(ra) && g_createplist_hi &&
        (uintptr_t)ra >= g_createplist_lo && (uintptr_t)ra < g_createplist_hi) {
        t_busy = 1;
        edited = car_request(request);
        t_busy = 0;
    }
    data = r_plist_write(edited ? edited : request, len, err);
    if (edited) cf_release(edited);
    return data;
}

/* ---- socket helpers ---------------------------------------------------- */
CLUSTER_INTERNAL int64_t monotonic_ms(void) {
    PlainTime ts;
    if (clock_plain(CLOCK_MONOTONIC, &ts) != 0) return -1;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int read_full(int fd, void *buf, size_t len, unsigned gen, int header, int stall_ms) {
    int64_t deadline = 0;
    uint8_t *p = buf;
    size_t off = 0;
    while (off < len) {
        int stale;
        pthread_mutex_lock(&g_lock);
        stale = gen != g_rx_gen;
        pthread_mutex_unlock(&g_lock);
        if (stale) return -1;
        struct pollfd pf = {fd, POLLIN, 0};
        ssize_t r;
        int wait = 100;
        if (off || !header) {
            int64_t now = monotonic_ms();
            if (now < 0) return -1;
            if (!deadline) deadline = now + stall_ms;
            if (now >= deadline) {
                dlog("111 stalled %s %zu/%zu bytes; closing receiver", header ? "header" : "body", off, len);
                errno = ETIMEDOUT;
                return -1;
            }
            if (deadline - now < wait) wait = (int)(deadline - now);
        }
        int pr = poll(&pf, 1, wait);
        if (pr < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (pr == 0) {
            if (off == 0 && header) return 2;
            continue;
        }
        r = read(fd, p + off, len - off);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            return r == 0 ? 0 : -1;
        }
        off += (size_t)r;
        deadline = 0;
    }
    return 1;
}

static int wait_writable_until(int fd, int64_t deadline) {
    for (;;) {
        int64_t now = monotonic_ms();
        struct pollfd pf = {fd, POLLOUT, 0};
        int pr;
        if (now < 0) return -1;
        if (now >= deadline) return 0;
        pr = poll(&pf, 1, (int)(deadline - now));
        if (pr < 0 && errno == EINTR) continue;
        if (pr < 0) return -1;
        if (pr == 0) return 0;
        if (pf.revents & POLLOUT) return 1;
        errno = EIO;
        return -1;
    }
}

static int send_packet(int fd, const ScreenHeader *h, const uint8_t *body, int64_t deadline) {
    struct iovec vec[] = {{(void *)h, sizeof *h}, {(void *)body, h->bodySize}};
    struct msghdr msg = {.msg_iov = vec, .msg_iovlen = h->bodySize ? 2 : 1};
    const int flags = MSG_NOSIGNAL | MSG_DONTWAIT;
    int64_t stall = 0;
    while (msg.msg_iovlen) {
        struct iovec *v = msg.msg_iov;
        int64_t now = monotonic_ms();
        ssize_t w;
        if (now < 0 || (deadline && now >= deadline)) return -1;
        w = r_sendmsg ? r_sendmsg(fd, &msg, flags) : send(fd, v->iov_base, v->iov_len, flags);
        if (w < 0 && errno == EINTR) continue;
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            int writable;
            if (!stall) stall = deadline ? deadline : now + 2000;
            writable = wait_writable_until(fd, stall);
            if (writable != 1) {
                if (!writable) errno = ETIMEDOUT;
                return -1;
            }
            continue;
        }
        if (w <= 0) {
            if (!w) errno = EPIPE;
            return -1;
        }
        stall = 0;
        while (msg.msg_iovlen && (size_t)w >= v->iov_len) {
            w -= v->iov_len;
            v++;
            msg.msg_iovlen--;
        }
        if (w) {
            v->iov_base = (uint8_t *)v->iov_base + w;
            v->iov_len -= w;
        }
        msg.msg_iov = v;
    }
    return 0;
}

/* The control client's negotiated peer preserves IPv6 scope IDs and supports
 * IPv4 too. No socket scan, guessed address or fixed car-side port. */
static int hu_connect(unsigned gen) {
    struct sockaddr_storage sa;
    socklen_t len;
    int fd, one = 1, port, err = 0;
    socklen_t el = sizeof err;
    long fl;
    struct pollfd pf;
    pthread_mutex_lock(&g_lock);
    if (gen != g_hu_gen) {
        pthread_mutex_unlock(&g_lock);
        return -1;
    }
    sa = g_car_addr;
    len = g_car_addr_len;
    port = g_car_port;
    pthread_mutex_unlock(&g_lock);
    if (!len || port <= 0) return -1;
    if (sa.ss_family == AF_INET6)
        ((struct sockaddr_in6 *)&sa)->sin6_port = htons((uint16_t)port);
    else if (sa.ss_family == AF_INET)
        ((struct sockaddr_in *)&sa)->sin_port = htons((uint16_t)port);
    else
        return -1;
    fd = socket(sa.ss_family, SOCK_STREAM, IPPROTO_TCP);
    if (fd < 0) return -1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) {
        close(fd);
        return -1;
    }
    if (connect(fd, (struct sockaddr *)&sa, len) < 0 && errno != EINPROGRESS) {
        close(fd);
        return -1;
    }
    for (;;) {
        int pr;
        pf.fd = fd;
        pf.events = POLLOUT;
        pf.revents = 0;
        pr = poll(&pf, 1, HU_CONNECT_MS);
        if (pr < 0 && errno == EINTR) continue;
        if (pr <= 0 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) < 0 || err) {
            close(fd);
            return -1;
        }
        break;
    }
    dlog("native car 111 connected port=%d", port);
    return fd;
}

/* SendCommand dispatches onto the session queue and the stock callers always
 * pass a completion; give it a no-op one rather than NULL. */
static void kf_done(OSStatus e, CFRef resp, void *ctx) {
    (void)resp;
    (void)ctx;
    if (e) dlog("forceKeyFrame completion rc=%d", e);
}

static void ask_keyframe(void *session) {
    CFRef req, params;
    if (!session || !r_send_cmd) return;
    req = cf_dict_new(0, 0, dict_key_cb, dict_val_cb);
    params = cf_dict_new(0, 0, dict_key_cb, dict_val_cb);
    if (req && params) {
        OSStatus e;
        set_str(req, "type", "forceKeyFrame");
        set_car_uuid(params);
        set_value(req, "params", params);
        e = r_send_cmd(session, req, (void *)kf_done, 0);
        dlog("forceKeyFrame requested rc=%d", e);
    }
    if (params) cf_release(params);
    if (req) cf_release(req);
}

/* ============ PHONE 111 RECEIVER + RELAY ============ */
#if STEP_DECRYPT
/* session+0x3ec is the PairingSession (FUN_0x12dcc, ldr [r0,#0x3ec]).
 * Salt and info match that function: Output info is 32 bytes, Input is 31.
 * The key is the phone's TX key, which is what the dongle decrypts with. */
static int chacha_derive(void *session, uint64_t cid, uint8_t key[32]) {
    void *pair;
    char salt[48];
    const char *info = CLUSTER_KEY_INPUT ? "DataStream-Input-Encryption-Key" : "DataStream-Output-Encryption-Key";
    int n;
    OSStatus e;
    if (!session || !chacha_resolve()) return 0;
    memcpy(&pair, (char *)session + 0x3ec, sizeof pair);
    if (!pair) {
        dlog("pairing session at +0x3ec is NULL");
        return 0;
    }
    n = snprintf(salt, sizeof salt, "DataStream-Salt%llu", (unsigned long long)cid);
    if (n <= 0 || (size_t)n >= sizeof salt) return 0;
    e = r_pair_derive(pair, salt, (size_t)n, info, strlen(info), 32, key);
    if (e != 0) {
        memset(key, 0, 32);
        dlog("PairingSessionDeriveKey rc=%d info=%s", e, info);
        return 0;
    }
    dlog("111 chacha key derived info=%s saltLen=%d", info, n);
    return 1;
}

/* Open one VIDEO_FRAME in place. On success *plain_len is the AU length
 * (tag removed) and the 8-byte little-endian nonce advances by 1.
 * ProcessFrames 0x1bab4: AAD is the 128-byte header, tag is the last 16
 * body bytes, and the nonce advances only after verify succeeds. */
static int chacha_open(const uint8_t key[32], uint8_t nonce[8], const ScreenHeader *hdr, uint8_t *body,
                       uint32_t body_len, uint32_t *plain_len) {
    ChaChaCtx ctx;
    OSStatus verr = -1;
    size_t ct, n1, n2 = 0;
    int i;
    /* stock decrypts when bodySize > 15 (0x1b80c): a tag-only frame (16 bytes,
     * empty AU) still verifies and advances the nonce; rejecting it would
     * desync every frame after it. */
    if (body_len < 16) return 0;
    ct = (size_t)body_len - 16;
    r_cc_init(&ctx, key, nonce);
    r_cc_aad(&ctx, hdr, HDR_SIZE);
    n1 = r_cc_dec(&ctx, body, ct, body);
    if (n1 <= ct) n2 = r_cc_verify(&ctx, body + n1, body + ct, &verr);
    if (verr != 0 || n1 > ct || n2 != ct - n1) {
        static __thread int logged;
        if (!logged) {
            logged = 1;
            dlog("111 chacha verify fail err=%d n=%u+%u ct=%u", verr, (unsigned)n1, (unsigned)n2, (unsigned)ct);
        }
        return 0;
    }
    for (i = 0; i < 8; i++)
        if (++nonce[i]) break;
    *plain_len = (uint32_t)ct;
    return 1;
}
#endif

struct rx_arg {
    int listen_fd;
    unsigned gen;
    uint64_t cid;
    void *session;
    uint8_t key[32];
};

static void dump_au(int *dfd, size_t *dn, const uint8_t *p, size_t n) {
    if (!flag(DUMP_FILE)) return;
    if (*dfd < 0 && *dn == 0) *dfd = open(DUMP_PATH, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (*dfd >= 0 && *dn < DUMP_LIMIT) {
        ssize_t w = write(*dfd, p, n);
        if (w > 0) *dn += (size_t)w;
    }
}

/* ---- car relay (shared) -------------------------------------------------
 * A native streamConnectionID owns one socket and continuous CTR state. The
 * relay survives phone reconnects and main-screen-only teardown/re-setup;
 * replacing its socket requires a fresh native SETUP and independent key/IV.
 * Only the current phone receiver (rx_gen == g_rx_gen) may write, serialized by
 * g_relay_lock. Car invalidation or a new 111 SETUP advances g_hu_gen. */
static pthread_mutex_t g_relay_lock = PTHREAD_MUTEX_INITIALIZER;
static struct {
    int fd;              /* -1 = no socket */
    int enc;             /* independent AES context valid */
    AesCtx ctx;          /* head-unit AES-CTR, continuous for the socket's life */
    unsigned for_gen;    /* g_hu_gen the socket / tries belong to */
    int dead;            /* gave up for for_gen; revived by the next g_hu_gen */
    int tries;           /* connect attempts for for_gen */
    long next_try;       /* seconds, from time_plain() (32-bit time on the dongle) */
    int nokey_logged;
    unsigned long relayed, err, dropped;
    int backlog;             /* consecutive drops; 0 after a successful send */
} g_relay = {.fd = -1};

static void relay_drop_locked(int dead) {
    if (g_relay.fd >= 0) close(g_relay.fd);
    g_relay.fd = -1;
    if (g_relay.enc) {
        r_ctr_final(&g_relay.ctx);
        g_relay.enc = 0;
    }
    g_relay.dead = dead;
    g_relay.backlog = 0;
}

static int car_needs_setup_for(uint64_t main_cid) {
    int need;
    pthread_mutex_lock(&g_relay_lock);
    pthread_mutex_lock(&g_lock);
    need = !g_car_cid || (g_relay.for_gen == g_hu_gen && g_relay.dead) ||
           (main_cid && main_cid != g_car_main_cid && (g_car_pending || !g_hu_key_valid));
    pthread_mutex_unlock(&g_lock);
    pthread_mutex_unlock(&g_relay_lock);
    return need;
}

/* Preserve the complete native command, including UUID, adjacency and any
 * future fields. UI/view intent survives a phone reconnect, but never crosses
 * a car session. Stock's generic phone->car delegate already forwards suggestUI.
 * Acknowledgments below belong to the phone command completion, not submission. */
static struct car_control {
    CFRef request;
    unsigned version, delivered_gen, delivered_version, inflight;
    long next_try;
} g_controls[3]; /* showUI/stopUI, updateViewArea, forceKeyFrame */
/* Issue #68: the phone must start in the car's current view, the state its VIEW presses
 * leave. The car display is captured once per car session, but a phone can reconnect
 * within it; its /info then gets the car's latest updateViewArea (index and adjacency) as
 * initialViewArea/adjacentViewAreas instead of the view the car started in. The head unit
 * declares both in /info from 1.6. Edits alt (a copy) only; the car snapshot is untouched.
 * An adjacency that is not a list of other views of this display is dropped, not sent.
 * Returns the view applied, or -1 (no car view command yet, or one that does not fit this
 * display). Caller holds g_lock. */
static int apply_car_view_locked(CFRef alt) {
    CFRef req = g_controls[1].request, params, areas, adj, k;
    int64_t index;
    long count, i;
    if (!req) return -1;
    areas = get_value(alt, "viewAreas");
    if (!is_type(areas, cf_array_type) || (count = cf_array_count(areas)) < 1) return -1;
    params = get_value(req, "params");
    if (!get_int(params, "viewAreaIndex", 0, count - 1, &index)) return -1;
    adj = get_value(params, "adjacentViewAreas");
    if (!is_type(adj, cf_array_type)) adj = 0;
    for (i = 0; adj && i < cf_array_count(adj); ++i) {
        CFRef n = cf_array_get(adj, i);
        OSStatus e = 0;
        int64_t v;
        if (!is_type(n, cf_number_type)) {
            adj = 0;
            break;
        }
        if (!cf_get_i64) continue;          /* optional symbol: keep the car's list as sent */
        v = cf_get_i64(n, &e);
        if (e || v < 0 || v >= count || v == index) adj = 0;
    }
    set_i64(alt, "initialViewArea", index);
    if (adj)
        set_value(alt, "adjacentViewAreas", adj);
    else if ((k = s_cf("adjacentViewAreas")) != 0) {
        cf_dict_remove(alt, k);
        cf_release(k);
    }
    return (int)index;
}

/* The completion owns its ticket. Do not free it on teardown: stock may still
 * call back, and command_done must safely reject the stale generation. If stock
 * discards the completion, this allocation remains (at most three per abandoned
 * generation, not a process-wide bound across repeated reconnects). */
struct command_ticket {
    unsigned slot, version, gen, car_gen, ui_version;
};

static int cluster_command_slot(CFRef request) {
    CFRef type = get_value(request, "type"), params = get_value(request, "params");
    char uuid[64], expected[64];
    int match;
    if (!get_string(params, "uuid", uuid, sizeof uuid)) return -1;
    pthread_mutex_lock(&g_lock);
    match = get_string(g_car_display, "uuid", expected, sizeof expected) && !strcmp(uuid, expected);
    pthread_mutex_unlock(&g_lock);
    if (!match) return -1;
    if (ascii_eq(type, "showUI")) {
        char url[URL_CAP];
        return get_string(params, "url", url, sizeof url) ? 0 : -1;
    }
    if (ascii_eq(type, "stopUI")) return 0;
    if (ascii_eq(type, "updateViewArea")) return 1;
    if (ascii_eq(type, "forceKeyFrame")) return 2;
    return -1;
}

static void capture_car_command(CFRef request) {
    int slot = cluster_command_slot(request);
    CFRef copy, old;
    if (slot < 0 || !(copy = cf_dict_copy(0, 0, request))) return;
    pthread_mutex_lock(&g_lock);
    old = g_controls[slot].request;
    g_controls[slot].request = copy;
    ++g_controls[slot].version;
    pthread_mutex_unlock(&g_lock);
    if (old) cf_release(old);
}

static void command_done(OSStatus err, CFRef response, void *context) {
    struct command_ticket *t = context;
    struct car_control *c;
    (void)response;
    pthread_mutex_lock(&g_lock);
    c = &g_controls[t->slot];
    if (t->car_gen == g_hu_gen && c->inflight == t->gen) {
        c->inflight = 0;
        if (!err && (t->slot != 1 || t->ui_version == g_controls[0].version)) {
            c->delivered_gen = t->gen;
            c->delivered_version = t->version;
            /* A successful UI change may reset the phone's layout. Reapply the
             * car's exact view command once; failed UI attempts never do this. */
            if (t->slot == 0 && t->version == c->version) g_controls[1].delivered_gen = 0;
        }
    }
    pthread_mutex_unlock(&g_lock);
    if (err) dlog("car command slot=%u completion=%d; retry after 1s", t->slot, err);
    free(t);
}

static void service_car_commands(void *session, unsigned gen) {
    unsigned i;
    long now = time_plain(0);
    for (i = 0; i < 3; ++i) {
        struct command_ticket *t;
        struct car_control *c;
        CFRef request;
        OSStatus e;
        pthread_mutex_lock(&g_lock);
        c = &g_controls[i];
        clamp_deadline(&c->next_try, now, 1);
        if (gen != g_rx_gen || !c->request || c->inflight || now < c->next_try ||
            (c->delivered_gen == gen && c->delivered_version == c->version) ||
            (i == 1 && g_controls[0].request &&
             (g_controls[0].delivered_gen != gen || g_controls[0].delivered_version != g_controls[0].version))) {
            pthread_mutex_unlock(&g_lock);
            continue;
        }
        t = malloc(sizeof *t);
        if (!t) {
            pthread_mutex_unlock(&g_lock);
            return;
        }
        t->slot = i;
        t->version = c->version;
        t->gen = gen;
        t->car_gen = g_hu_gen;
        t->ui_version = g_controls[0].version;
        request = cf_retain(c->request);
        c->next_try = now + 1;
        c->inflight = gen;
        pthread_mutex_unlock(&g_lock);
        e = r_send_cmd(session, request, (void *)command_done, t);
        cf_release(request);
        if (e) command_done(e, 0, t);
    }
}

OSStatus AirPlayReceiverSessionSendCommand(void *session, CFRef request, void *completion, void *context) {
    void *ra = __builtin_return_address(0);
    if (!ready()) return r_send_cmd ? r_send_cmd(session, request, completion, context) : -1;
    /* The CPAA parser already cached these commands at decode. Bypass only its
     * fire-and-forget call when an active relay receiver is polling the cache:
     * our worker supplies a completion and retries errors. */
    if (STEP_DECRYPT && STEP_RELAY && !disabled() && !flag(NORELAY_FILE) && !completion && caller_is_cpaa(ra)) {
        int slot = cluster_command_slot(request);
        if (slot >= 0) {
            int bypass;
            pthread_mutex_lock(&g_lock);
            bypass = g_rx_active && g_controls[slot].request != 0;
            pthread_mutex_unlock(&g_lock);
            if (bypass) return 0;
        }
    }
    return r_send_cmd(session, request, completion, context);
}

#if !CLUSTER_KEY_INPUT
/* One probe per car session. Only the AirPlay queue touches the native client.
 * Keep the old 111 state until the matching reply supplies a usable port. */
static struct {
    unsigned hu, rx;
    int used;
    void *msg;
    uint64_t cid;
    uint8_t key[32];
} probe;

static int probe_current(void) { /* g_lock held */
    return probe.used && probe.hu == g_hu_gen && probe.rx == g_rx_gen && car_paired;
}

static void probe_reply(void *msg) {
    /* v129 HTTPMessage layout, as read by CPAAProxyEx at 0x5c7ec. */
    const uint8_t *m = msg;
    OSStatus status;
    uint32_t len;
    void *body;
    memcpy(&status, m + 0x8e8, sizeof status);
    memcpy(&body, m + 0x49c, sizeof body);
    memcpy(&len, m + 0x4a0, sizeof len);
    CFRef reply = !status && body && len ? r_plist_read(body, len, &status) : NULL;
    CFRef sd = reply ? find_stream(reply, TYPE_CLUSTER) : NULL;
    int64_t port = 0;
    uint64_t cid = dict_cid(sd);
    int valid = !status && sd && get_int(sd, "dataPort", 1, 65535, &port);
    pthread_mutex_lock(&g_relay_lock);
    pthread_mutex_lock(&g_lock);
    int accepted = valid && probe_current() && probe.msg == msg && (!cid || cid == probe.cid) &&
                   g_relay.fd < 0 && !disabled();
    if (accepted) {
        g_car_cid = probe.cid;
        g_car_port = (int)port;
        memcpy(car_tx_key, probe.key, sizeof car_tx_key);
        memset(car_tx_nonce, 0, sizeof car_tx_nonce);
        ++g_hu_gen; /* next frame reconnects, replays configuration and requests IDR */
    }
    if (probe.msg == msg) {
        probe.msg = NULL;
        wipe_tx(probe.key, sizeof probe.key);
    }
    pthread_mutex_unlock(&g_lock);
    pthread_mutex_unlock(&g_relay_lock);
    dlog("111 probe reply status=%d bytes=%u port=%d accepted=%d", status, len, (int)port, accepted);
    if (reply) cf_release(reply);
}

static void probe_send(void *context) {
    const char *(*url)(void) = cluster_default_sym("GetRtspURL");
    OSStatus (*create)(void **, const char *, const char *, CFRef) = cluster_default_sym("CreateHTTPRequestMsgWithPList");
    OSStatus (*send_msg)(void *, void *) = cluster_default_sym("HTTPClientSendMessage");
    CFRef display = NULL, req = NULL, streams = NULL, alt = NULL;
    void *msg = NULL;
    uint8_t key[32] = {0};
    uint64_t cid;
    OSStatus rc = -1;
    pthread_mutex_lock(&g_lock);
    unsigned gen = (unsigned)(uintptr_t)context;
    if (gen == g_hu_gen && probe_current() && g_car_display) display = cf_retain(g_car_display);
    uint64_t main = g_car_main_cid, old = g_car_cid;
    pthread_mutex_unlock(&g_lock);
    if (!display || !url || !create || !send_msg || !r_plist_read || !r_car_client || !*r_car_client ||
        !r_car_pair || !*r_car_pair || disabled() || !random_cid(&cid) || cid == old || cid == main) goto done;
    const char *path = url();
    if (!path) goto done;
    req = cf_dict_new(0, 0, dict_key_cb, dict_val_cb);
    streams = cf_array_new(0, 0, array_cb);
    alt = car_alt(display, cid, *r_car_pair, key);
    if (!req || !streams || !alt) goto done;
    cf_array_append(streams, alt);
    cf_dict_set(req, k_streams, streams);
    rc = create(&msg, "SETUP", path, req);
    if (rc || !msg) goto done;
    void (*completion)(void *) = probe_reply;
    memcpy((uint8_t *)msg + 0x904, &completion, sizeof completion);
    pthread_mutex_lock(&g_relay_lock);
    pthread_mutex_lock(&g_lock);
    int current = gen == g_hu_gen && probe_current() && g_relay.fd < 0 && *r_car_client;
    if (current) {
        probe.cid = cid;
        probe.msg = msg;
        memcpy(probe.key, key, sizeof key);
    }
    pthread_mutex_unlock(&g_lock);
    pthread_mutex_unlock(&g_relay_lock);
    if (!current) { rc = -1; goto done; }
    rc = send_msg(*r_car_client, msg);
    if (rc) {
        pthread_mutex_lock(&g_lock);
        if (probe.msg == msg) {
            probe.msg = NULL;
            wipe_tx(probe.key, sizeof probe.key);
        }
        pthread_mutex_unlock(&g_lock);
    }
done:
    dlog("111 probe SETUP send rc=%d gen=%u", rc, gen);
    wipe_tx(key, sizeof key);
    if (msg) cf_release(msg);
    if (alt) cf_release(alt);
    if (streams) cf_release(streams);
    if (req) cf_release(req);
    if (display) cf_release(display);
}

/* Caller holds g_relay_lock. No timer or extra worker. */
static void probe_schedule(unsigned hu, unsigned rx) {
    pthread_mutex_lock(&g_lock);
    if (!probe.used && hu == g_hu_gen && rx == g_rx_gen && car_paired && g_car_port > 0) {
        probe.used = 1;
        probe.hu = hu;
        probe.rx = rx;
        void **queue = cluster_default_sym("gAirPlayQueue");
        void (*enqueue)(void *, void *, void (*)(void *)) = cluster_default_sym("dispatch_async_f");
        if (queue && *queue && enqueue) {
            dlog("111 probe queued port=%d tries=%d dead=%d", g_car_port, g_relay.tries, g_relay.dead);
            enqueue(*queue, (void *)(uintptr_t)hu, probe_send);
        } else dlog("111 probe queue unavailable");
    }
    pthread_mutex_unlock(&g_lock);
}
#endif

static void car_reset_impl(int forget_display, int clear_controls) {
    unsigned i;
    pthread_mutex_lock(&g_relay_lock);
    relay_drop_locked(1);
    pthread_mutex_lock(&g_lock);
    ++g_hu_gen;
#if !CLUSTER_KEY_INPUT
    if (forget_display) {
        wipe_tx(probe.key, sizeof probe.key);
        memset(&probe, 0, sizeof probe);
    }
#endif
    clear_pending_car_locked();
    if (forget_display) {
        if (g_car_display) cf_release(g_car_display);
        g_car_display = 0;
    }
    for (i = 0; i < 3; ++i) {
        if (clear_controls) {
            if (g_controls[i].request) cf_release(g_controls[i].request);
            memset(&g_controls[i], 0, sizeof g_controls[i]);
        } else {
            g_controls[i].inflight = 0;
            g_controls[i].next_try = 0;
        }
    }
    pthread_mutex_unlock(&g_lock);
    pthread_mutex_unlock(&g_relay_lock);
}

static void car_reset(int forget_display) {
    car_reset_impl(forget_display, 1);
}

static void car_reset_stream(void) {
    car_reset_impl(0, 0);
}

void HTTPClientInvalidate(void *client) {
    if (!r_client_invalidate)
        *(void **)&r_client_invalidate = next_hook("HTTPClientInvalidate", (uintptr_t)HTTPClientInvalidate);
    if (ready() && !disabled() && r_car_client && client == *r_car_client) car_reset(1);
    if (r_client_invalidate) r_client_invalidate(client);
}

static int relay_current(unsigned rx_gen) {
    int cur;
    pthread_mutex_lock(&g_lock);
    cur = (rx_gen == g_rx_gen);
    pthread_mutex_unlock(&g_lock);
    return cur;
}

/* Forward a (plain) VIDEO_CONFIG to an open head-unit socket. Marks this
 * receiver as attached (so relay_frame does not replay it again) and returns 1
 * when the caller should request a key frame (first config on a reused socket). */
static int relay_config(unsigned rx_gen, int *thread_attached, const ScreenHeader *h, const uint8_t *body) {
    int want_kf = 0, current;
    if (!relay_current(rx_gen)) return 0;
    pthread_mutex_lock(&g_relay_lock);
    pthread_mutex_lock(&g_lock);
    current = rx_gen == g_rx_gen && g_relay.for_gen == g_hu_gen;
    pthread_mutex_unlock(&g_lock);
    if (g_relay.fd >= 0 && current) {
        if (send_packet(g_relay.fd, h, body, 0) != 0) {
            g_relay.err++;
            relay_drop_locked(1);
            dlog("head-unit config forward failed; relay waits for the next head-unit SETUP");
        } else if (!*thread_attached) {
            *thread_attached = 1;
            want_kf = 1;
        }
    }
    pthread_mutex_unlock(&g_relay_lock);
    return want_kf;
}

/* g_relay_lock serializes frames and prevents a new car session mid-send.
 * The authenticated phone frame was opened in place, leaving its tag space.
 * Configuration records use the unchanged separate path. */
static int seal_car_frame(ScreenHeader *h, uint8_t *body) {
    size_t n = h->bodySize;
    if (!car_seal || n > MAX_BODY - 16 || !memcmp(car_tx_nonce, "\xff\xff\xff\xff\xff\xff\xff\xff", 8)) return 0;
    h->bodySize += 16;
    car_seal(car_tx_key, car_tx_nonce, h, sizeof *h, body, n, body, body + n);
    for (unsigned i = 0; i < sizeof car_tx_nonce; ++i)
        if (++car_tx_nonce[i]) break;
    return 1;
}

/* Relay one decrypted VIDEO_FRAME (body is re-encrypted in place).
 * Returns 1 when the caller should request a key frame from the iPhone. */
static int relay_frame(unsigned rx_gen, int *thread_attached, ScreenHeader *h, uint8_t *body,
                       const ScreenHeader *cfg_hdr, const uint8_t *cfg, uint32_t cfg_len) {
    unsigned cur;
    int have, want_kf = 0;
    pthread_mutex_lock(&g_relay_lock);
    pthread_mutex_lock(&g_lock);
    if (rx_gen != g_rx_gen) {
        pthread_mutex_unlock(&g_lock);
        pthread_mutex_unlock(&g_relay_lock);
        return 0;
    }
    cur = g_hu_gen;
    have = g_hu_key_valid && g_car_port > 0;
    const int paired = car_paired;
    pthread_mutex_unlock(&g_lock);

    if (cur != g_relay.for_gen) {           /* new head-unit SETUP: fresh key, fresh tries */
        if (g_relay.fd >= 0) dlog("head-unit re-keyed (hu_gen %u->%u); reconnecting", g_relay.for_gen, cur);
        relay_drop_locked(0);
        g_relay.for_gen = cur;
        g_relay.tries = 0;
        g_relay.next_try = 0;
    }
    if (!have && !g_relay.nokey_logged) {
        g_relay.nokey_logged = 1;
        dlog("relay: waiting for native car SETUP port/key");
    }
    if (g_relay.fd < 0 && have && !g_relay.dead) {
        long now = time_plain(0);
        clamp_deadline(&g_relay.next_try, now, HU_RETRY_S);
        if (now >= g_relay.next_try) {
            int cfd, still_valid;
            uint8_t key[16], iv[16];
            g_relay.next_try = now + HU_RETRY_S;
            g_relay.tries++;
            pthread_mutex_unlock(&g_relay_lock);
            cfd = hu_connect(cur);
            pthread_mutex_lock(&g_relay_lock);
            pthread_mutex_lock(&g_lock);
            still_valid = rx_gen == g_rx_gen && cur == g_hu_gen && g_hu_key_valid && g_car_port > 0;
            int usable = still_valid && g_relay.for_gen == cur && !g_relay.dead && g_relay.fd < 0;
            if (usable && !paired && cfd >= 0) {
                memcpy(key, g_hu_key, sizeof key);
                memcpy(iv, g_hu_iv, sizeof iv);
            }
            pthread_mutex_unlock(&g_lock);
            if (!usable) {
                if (cfd >= 0) close(cfd);
                if (!still_valid) {
                    pthread_mutex_unlock(&g_relay_lock);
                    return 0;
                }
            } else if (cfd >= 0) {
                g_relay.fd = cfd;
                memset(&g_relay.ctx, 0, sizeof g_relay.ctx);
                g_relay.enc = !paired && r_ctr_init(&g_relay.ctx, key, iv) == 0;
                memset(key, 0, sizeof key);
                memset(iv, 0, sizeof iv);
                if (!paired && !g_relay.enc) {
                    relay_drop_locked(1);
                    dlog("car stream AES init failed; no video sent");
                } else if (cfg && cfg_len &&        /* replay the real config header + body */
                           send_packet(g_relay.fd, cfg_hdr, cfg, 0) != 0) {
                    g_relay.err++;
                    relay_drop_locked(1);
                    dlog("head-unit config replay failed; relay waits for the next head-unit SETUP");
                } else {
                    *thread_attached = 1;
                    want_kf = 1;
                    if (g_relay.enc) dlog("head-unit relay aes on");
                }
            } else if (g_relay.tries >= HU_MAX_TRIES) {
                /* a failed connect does not consume the HU accept, so retry is
                 * safe; but stop after ~1 min so a dead path stops costing frames */
                g_relay.dead = 1;
                dlog("head-unit connect gave up after %d tries for hu_gen=%u", g_relay.tries, cur);
            }
        }
    }
    if (g_relay.fd >= 0) {
        if (!*thread_attached) {                /* socket reused across an iPhone 111 reconnect */
            *thread_attached = 1;
            want_kf = 1;
            if (cfg && cfg_len && send_packet(g_relay.fd, cfg_hdr, cfg, 0) != 0) {
                g_relay.err++;
                relay_drop_locked(1);
                dlog("head-unit config replay failed; relay waits for the next head-unit SETUP");
            }
        }
    }
    if (g_relay.fd >= 0) {
        /* Backpressure: this runs on the phone read path, so never block per
         * frame waiting for a slow head unit. If the socket is not writable
         * within HU_WRITE_MS, DROP this AU *before* encrypting - the AES-CTR
         * counter must not advance for a frame the head unit never receives, or
         * every later frame desyncs. A drop corrupts the decoder until the next
         * IDR, so ask the phone for a key frame. The common case (head unit
         * keeping up, as in the car test) sends immediately. */
        int64_t now = monotonic_ms();
        int64_t deadline = now >= 0 ? now + HU_WRITE_MS : -1;
        int writable = deadline >= 0 ? wait_writable_until(g_relay.fd, deadline) : -1;
        if (writable < 0) {
            int write_errno = errno;
            g_relay.err++;
            relay_drop_locked(1);
            dlog("head-unit write readiness failed errno=%d; relay waits for the next head-unit SETUP", write_errno);
        } else if (writable) {
            const int sealed = paired ? seal_car_frame(h, body)
                                      : g_relay.enc && r_ctr_update(&g_relay.ctx, body, h->bodySize, body) == 0;
            if (!sealed) {
                g_relay.err++;
                relay_drop_locked(1);
                pthread_mutex_unlock(&g_relay_lock);
                return 0;
            }
            if (send_packet(g_relay.fd, h, body, 0) != 0) {
                int send_errno = errno;
                g_relay.err++;
                relay_drop_locked(1);
                dlog("head-unit send failed errno=%d; relay waits for the next head-unit SETUP (err=%lu)",
                     send_errno, g_relay.err);
            } else {
                g_relay.relayed++;
                g_relay.backlog = 0;
            }
        } else {
            /* not writable in time: drop, un-encrypted, counter untouched */
            g_relay.dropped++;
            if (++g_relay.backlog == 1 || g_relay.backlog % 60 == 0) {
                dlog("head-unit slow: dropped %lu AUs (backlog=%d), requesting key frame", g_relay.dropped,
                     g_relay.backlog);
                want_kf = 1;   /* recover the decoder once the head unit catches up */
            }
        }
    }
#if !CLUSTER_KEY_INPUT
    if (paired && have && g_relay.fd < 0 && (g_relay.dead || g_relay.tries >= 2))
        probe_schedule(cur, rx_gen);
#endif
    pthread_mutex_unlock(&g_relay_lock);
    return want_kf;
}

static void relay_stats(unsigned long *relayed, unsigned long *err, unsigned long *dropped) {
    pthread_mutex_lock(&g_relay_lock);
    *relayed = g_relay.relayed;
    *err = g_relay.err;
    *dropped = g_relay.dropped;
    pthread_mutex_unlock(&g_relay_lock);
}

/* Cache relay switches per receiver. Recheck after potentially slow reads. */
static int relay_enabled(void) {
    static __thread int enabled;
    static __thread int64_t refresh;
    int64_t now = monotonic_ms();
    if (now < 0 || now >= refresh) {
        enabled = STEP_RELAY && !disabled() && !flag(NORELAY_FILE);
        refresh = now + 250;
    }
    return enabled;
}

static void *rx_thread(void *varg) {
    struct rx_arg a = *(struct rx_arg *)varg;
    free(varg);
    int listen_fd = a.listen_fd, c = -1, dfd = -1;
    size_t dn = 0;
    int dec_ok = 0, attached = 0;           /* attached: this thread fed the shared relay */
    int nal_len = 4, cfg_w = 0, cfg_h = 0;
    unsigned long frames = 0, idr = 0, bad = 0, relayed = 0, send_err = 0;
    int log_now = 0;
#if STEP_DECRYPT
    int desync = 0;
    long kf_late = 0;
    uint8_t cc_key[32], cc_nonce[8];
#endif
    /* full cached VIDEO_CONFIG (header + body), replaced on every config */
    ScreenHeader cfg_hdr;
    uint8_t *cfg = NULL, *frame = NULL;
    uint32_t cfg_capacity = 0, frame_capacity = 0;
    memset(&cfg_hdr, 0, sizeof cfg_hdr);

#if STEP_DECRYPT
    /* One key for this stream. The nonce starts at 0 and belongs to this
     * connection (a new SETUP starts a new thread and a new counter). */
    memset(cc_key, 0, sizeof cc_key);
    memset(cc_nonce, 0, sizeof cc_nonce);
    memcpy(cc_key, a.key, sizeof cc_key);
    memset(a.key, 0, sizeof a.key);
    dec_ok = 1; /* key derivation succeeded before SETUP was acknowledged */
#else
    dlog("transport phase: counting 111 frames, not decrypting (ChaCha)");
    (void)au_ok;   /* decrypt check; live only in the STEP_DECRYPT build */
#endif

    /* accept the iPhone 111 connection, then this thread owns and closes its
     * own listen fd (one connection per SETUP is enough). */
    for (;;) {
        struct pollfd pf = {listen_fd, POLLIN, 0};
        int pr = poll(&pf, 1, 1000), stale;
        pthread_mutex_lock(&g_lock);
        stale = (a.gen != g_rx_gen);
        pthread_mutex_unlock(&g_lock);
        if (stale) goto done;
        if (pr < 0) {
            if (errno == EINTR) continue;
            goto done;
        }
        if (pr == 0) continue;
        c = accept(listen_fd, 0, 0);
        if (c < 0) {
            if (errno == EINTR) continue;
            goto done;
        }
        break;
    }
    close(listen_fd);
    listen_fd = -1;
    pthread_mutex_lock(&g_lock);
    if (a.gen == g_rx_gen) g_rx_active = 1;
    pthread_mutex_unlock(&g_lock);
    dlog("111 connected from iPhone cid=%llu", (unsigned long long)a.cid);

    for (;;) {
        ScreenHeader h;
        uint8_t *body = 0;
        int rr;
#if STEP_DECRYPT
        if (relay_enabled()) {
            long now = time_plain(0);
            service_car_commands(a.session, a.gen);
            clamp_deadline(&kf_late, now, KF_LATE_S);
            if (kf_late && now >= kf_late) {
                kf_late = 0;
                ask_keyframe(a.session);
            }
        }
#endif
        rr = read_full(c, &h, sizeof h, a.gen, 1, FRAME_STALL_MS);
        if (rr == 2) continue;
        if (rr <= 0) break;
        if (h.bodySize > MAX_BODY) {
            dlog("reject bodySize=%u", h.bodySize);
            break;
        }
        if (h.bodySize) {
            int config = h.opcode == OP_VIDEO_CONFIG;
            uint8_t **buf = config ? &cfg : &frame;
            uint32_t *capacity = config ? &cfg_capacity : &frame_capacity;
            if (h.bodySize > *capacity) {
                uint8_t *next = realloc(*buf, h.bodySize);
                if (!next) break;
                *buf = next;
                *capacity = h.bodySize;
            }
            body = *buf;
            if (read_full(c, body, h.bodySize, a.gen, 0, FRAME_STALL_MS) <= 0) break;
        }

        if (h.opcode == OP_VIDEO_CONFIG) {
            if (body) {
                cfg_hdr = h;
                nal_len = avcc_parse(cfg, h.bodySize, &cfg_w, &cfg_h);
                dlog("111 video config body=%u sps=%dx%d nal_len=%d", h.bodySize, cfg_w, cfg_h, nal_len);
                /* forward a config update to an already-open head-unit socket (plain) */
                if (dec_ok && relay_enabled() && relay_config(a.gen, &attached, &h, body)) {
                    ask_keyframe(a.session);
#if STEP_DECRYPT
                    kf_late = time_plain(0) + KF_LATE_S;
#endif
                }
            }
        } else if (h.opcode == OP_VIDEO_FRAME) {
            if (body && h.bodySize) {
                int ok = 0, opened = 0;
#if STEP_DECRYPT
                if (dec_ok) {
                    uint32_t plain = 0;
                    int has_idr = 0;
                    if (!chacha_open(cc_key, cc_nonce, &h, body, h.bodySize, &plain)) {
                        bad++;
                        /* A failed verify does not advance the nonce, so the
                         * dongle and the phone are now one frame out of step and
                         * every later frame fails too. Stock tears the stream
                         * down here; do the same so iOS re-SETUPs 111 with a
                         * fresh counter. The shared head-unit relay socket stays
                         * open (its CTR is independent). */
                        if (++desync >= DESYNC_LIMIT) {
                            dlog("111 nonce desync (%d consecutive verify fails); closing stream", desync);
                            break;
                        }
                    } else {
                        desync = 0;
                        opened = 1;
                        h.bodySize = plain;   /* tag stripped; AU is body[0..plain) */
                        ok = au_ok(body, h.bodySize, nal_len, &has_idr);
                        if (!ok) {
                            static __thread int au_logged;
                            bad++;
                            if (!au_logged) {
                                au_logged = 1;
                                dlog("111 chacha mac ok but au_ok=0 plain=%u nal_len=%d", plain, nal_len);
                            }
                        }
                        if (has_idr) idr++;
                    }
                }
#endif
                /* STEP_DECRYPT=0 leaves ok at 0: that is the "still encrypted" signal. */
                frames++;
                if (CLUSTER_DIAG && (opened || !STEP_DECRYPT)) dump_au(&dfd, &dn, body, h.bodySize);
                {   /* also every 10 s, so a slow (static-map) cluster stream still shows a rate */
                    static __thread long last_log;
                    long now = time_plain(0);
                    if (frames == 1 || frames % 300 == 0 || now < last_log || now - last_log >= 10) {
                        last_log = now;
                        log_now = 1;
                    }
                }
                if (log_now) {
                    unsigned long dropped = 0;
                    log_now = 0;
                    relay_stats(&relayed, &send_err, &dropped);
                    dlog("111 frames=%lu bytes=%u nal_ok=%d idr=%lu bad=%lu relayed=%lu dropped=%lu send_err=%lu",
                         frames, h.bodySize, ok, idr, bad, relayed, dropped, send_err);
                }

                /* relay the authenticated AU; relay_frame re-encrypts with the HU AES key. */
                if (dec_ok && opened && relay_enabled() &&
                    relay_frame(a.gen, &attached, &h, body, &cfg_hdr, cfg, cfg_hdr.bodySize)) {
                    ask_keyframe(a.session);           /* outside g_relay_lock */
#if STEP_DECRYPT
                    if (!kf_late) kf_late = time_plain(0) + KF_LATE_S;
#endif
                }
            }
        }
        /* keepalive / forceKeyFrame / ignore: nothing */
    }

done:
    free(frame);
    pthread_mutex_lock(&g_lock);
    if (a.gen == g_rx_gen) g_rx_active = 0;
    pthread_mutex_unlock(&g_lock);
    {
        unsigned long dropped = 0;
        relay_stats(&relayed, &send_err, &dropped);
        dlog("111 receiver exit frames=%lu idr=%lu bad=%lu relayed=%lu dropped=%lu send_err=%lu", frames, idr, bad,
             relayed, dropped, send_err);
    }
    if (listen_fd >= 0) close(listen_fd);   /* only set if we exited before accept */
    if (c >= 0) close(c);
    if (dfd >= 0) close(dfd);
    free(cfg);
#if STEP_DECRYPT
    memset(cc_key, 0, sizeof cc_key);
    memset(cc_nonce, 0, sizeof cc_nonce);
#endif
    /* the head-unit relay socket is shared and intentionally left open */
    if (a.session && cf_release) cf_release(a.session);   /* retained in start_receiver */
    return 0;
}

/* dual-stack IPv6 listener, prefer PHONE_PORT, else ephemeral */
static int open_listener(int *out_port) {
    int fd, one = 1, off = 0;
    struct sockaddr_in6 sa;
    socklen_t sl = sizeof sa;
    fd = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    if (fd < 0) return -1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof off);
    memset(&sa, 0, sizeof sa);
    sa.sin6_family = AF_INET6;
    sa.sin6_port = htons(PHONE_PORT);
    if (bind(fd, (struct sockaddr *)&sa, sizeof sa) < 0) {
        sa.sin6_port = 0;
        if (bind(fd, (struct sockaddr *)&sa, sizeof sa) < 0) {
            close(fd);
            return -1;
        }
    }
    if (listen(fd, 1) < 0) {
        close(fd);
        return -1;
    }
    if (getsockname(fd, (struct sockaddr *)&sa, &sl) != 0) {
        close(fd);
        return -1;
    }
    *out_port = ntohs(sa.sin6_port);
    if (*out_port == 0) {
        close(fd);
        errno = EADDRNOTAVAIL;
        return -1;
    }
    return fd;
}

/* Build a 111 stream entry in the response: clone of the requested desc +
 * dataPort + streamID=111 (same shape as the head-unit hook). */
static int append_response_111(CFRef response, CFRef requested_111, int port) {
    CFRef old, arr, sd;
    int ok = 0;
    if (!is_type(response, cf_dict_type) || !requested_111) return -1;
    old = cf_dict_get(response, k_streams);
    arr = is_type(old, cf_array_type) ? cf_array_copy(0, 0, old) : cf_array_new(0, 0, array_cb);
    sd = cf_dict_copy(0, 0, requested_111);
    if (arr && sd) {
        if (set_i64(sd, "dataPort", port) && set_i64(sd, "streamID", TYPE_CLUSTER)) {
            /* log the stock 110 entry's keys in this response: if iOS wants the 111
             * entry to carry more than dataPort/streamID, this shows what to add. */
            if (CLUSTER_DIAG && cf_dict_apply && is_type(old, cf_array_type)) {   /* 111 SETUP has no stock streams */
                long i, n = cf_array_count(old);
                for (i = 0; old && i < n; i++) {
                    CFRef e = cf_array_get(old, i);
                    if (is_type(e, cf_dict_type) && dict_type(e) == TYPE_MAIN) {
                        dlog("setup response stock 110 entry keys:");
                        cf_dict_apply(e, log_kv, (void *)"110resp");
                        break;
                    }
                }
            }
            cf_array_append(arr, sd);
            cf_dict_set(response, k_streams, arr);
            ok = 1;
        }
    }
    if (sd) cf_release(sd);
    if (arr) cf_release(arr);
    return ok ? 0 : -1;
}

static int start_receiver(uint64_t cid, void *session, CFRef response, CFRef req111) {
    int port = 0, lfd;
    struct rx_arg *arg;
    unsigned gen, i;
    pthread_t th;
    uint8_t key[32] = {0};
#if STEP_DECRYPT
    if (!chacha_derive(session, cid, key)) return -1;
#endif
    /* retire any previous receiver (it polls g_rx_gen and exits within ~1s,
     * closing its own listen fd; until then port 7100 may still be bound, so
     * the new listener falls back to an ephemeral port - fine, the actual port
     * is what we return in the response). */
    pthread_mutex_lock(&g_lock);
    gen = ++g_rx_gen;
    g_rx_active = 0;
    for (i = 0; i < 3; ++i) {
        g_controls[i].inflight = 0;
        g_controls[i].next_try = 0;
    }
    pthread_mutex_unlock(&g_lock);

    lfd = open_listener(&port);
    if (lfd < 0) {
        memset(key, 0, sizeof key);
        dlog("111 listener bind failed: %s", strerror(errno));
        return -1;
    }
    arg = malloc(sizeof *arg);
    if (!arg) {
        memset(key, 0, sizeof key);
        close(lfd);
        return -1;
    }
    arg->listen_fd = lfd;
    arg->gen = gen;
    arg->cid = cid;
    arg->session = (session && cf_retain) ? cf_retain(session) : session;
    memcpy(arg->key, key, sizeof key);
    memset(key, 0, sizeof key);
    if (pthread_create(&th, 0, rx_thread, arg) != 0) {
        if (arg->session && cf_release) cf_release(arg->session);
        close(lfd);
        free(arg);
        dlog("111 receiver thread create failed");
        return -1;
    }
    pthread_detach(th);
    if (append_response_111(response, req111, port) != 0) {
        pthread_mutex_lock(&g_lock);
        ++g_rx_gen;
        g_rx_active = 0;
        pthread_mutex_unlock(&g_lock);
        return -1;
    }
    dlog("111 receiver ready cid=%llu port=%d", (unsigned long long)cid, port);
    return 0;
}

/* ============ SESSION SETUP ============ */
OSStatus AirPlayReceiverSessionSetup(void *session, CFRef request, CFRef *response) {
    OSStatus e;
    CFRef req111, stock = 0;
    int cluster_only = 0;
    if (!ready()) return r_setup ? r_setup(session, request, response) : -1;
    if (t_busy || disabled()) return r_setup(session, request, response);
    req111 = find_stream(request, TYPE_CLUSTER);
    if (req111) {
        stock = without_cluster(request, "streams");
        if (!stock) return -1;
        cluster_only = cf_array_count(streams_of(stock)) == 0;
        if (cluster_only && (!response || !dict_cid(req111) || !car_available())) {
            cf_release(stock);
            return -1;
        }
    }
    t_busy = 1;
    if (cluster_only) {
        *response = cf_dict_new(0, 0, dict_key_cb, dict_val_cb);
        e = *response ? 0 : -1;
    } else
        e = r_setup(session, stock ? stock : request, response);
    if (stock) cf_release(stock);
    if (!e && response && *response) {
        if (car_available()) merge_features(*response, car_view_count() > 0);
        if (req111 && STEP_RECEIVE) {
            OSStatus cluster_e = -1;
            if (dict_cid(req111) && car_available())
                cluster_e = start_receiver(dict_cid(req111), session, *response, req111);
            /* A rejected optional stream must not undo stock's successful
             * main/audio SETUP. Failed starts never append a 111 response. */
            if (cluster_only) {
                e = cluster_e;
                if (e) {
                    cf_release(*response);
                    *response = 0;
                }
            } else if (cluster_e)
                dlog("phone SETUP 111 unavailable rc=%d; preserving stock streams", cluster_e);
        }
    }
    t_busy = 0;
    return e;
}

void AirPlayReceiverSessionTearDown(void *session, CFRef request, OSStatus reason, void *done) {
    int full;
    CFRef stock = 0;
    if (!ready()) {
        if (r_teardown) r_teardown(session, request, reason, done);
        return;
    }
    if (disabled()) {
        r_teardown(session, request, reason, done);
        return;
    }
    full = !streams_of(request) || cf_array_count(streams_of(request)) == 0;
    if (full) cluster_iap2_cancel();
    if (full || find_stream(request, TYPE_CLUSTER)) {
        pthread_mutex_lock(&g_lock);
        ++g_rx_gen;
        g_rx_active = 0;
        pthread_mutex_unlock(&g_lock);
    }
    if (!full && find_stream(request, TYPE_CLUSTER)) {
        stock = without_cluster(request, "streams");
        /* Failure to allocate a filtered request must never tear down stock 110. */
        if (!stock || cf_array_count(streams_of(stock)) == 0) {
            if (stock) cf_release(stock);
            if (done) *(uint8_t *)done = 0;
            return;
        }
    }
    /* Phone teardown does not own the car key/socket. CPAA's full car teardown
     * calls HTTPClientInvalidate before clearing gAirPlayClient; that boundary
     * retires the independent stream if the car session also ends. */
    r_teardown(session, stock ? stock : request, reason, done);
    if (stock) cf_release(stock);
}

__attribute__((constructor)) static void init(void) {
    dlog("LOADED pid=%d step=%d advert=%d", (int)getpid(), CLUSTER_STEP, CLUSTER_ADVERT);
}
