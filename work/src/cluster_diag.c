#define _GNU_SOURCE
#include "cluster_iap2.h"

#if CLUSTER_DIAG
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <unistd.h>

/* Keep the last USB headers in RAM. The stock /getlogs includes /tmp/logs. */
static int (*usb_send)(void *, void *);
enum { USB_HISTORY = 48 };
struct usb_header { unsigned ms, flags, seq, ack, retry, id, len; int written; char dir; };
static struct {
    struct usb_header history[USB_HISTORY];
    unsigned packets, last_ack_ms, eaks, retries, tx_bytes, tx_errors;
    unsigned reads, read_bytes, last_read_ms;
    unsigned rx, ack, timeouts, deferred, blocked;
    int first_guard;
} usb_diag;

/* v129 calls libusb directly. Count successful USB reads before iAP2 parsing.
 * The native read error path logs "Error when reading from usb" in app.log. */
static pthread_once_t reader_once = PTHREAD_ONCE_INIT;
static void (*reader_append)(void *, void *, int);
static uintptr_t usb_read_site;
static unsigned (*reader_ms)(void);
void usb_append(void *, void *, int) __asm__("_ZN12ReaderBuffer11appendDatasEPvi");

static void reader_bind(void) {
    *(void **)&reader_append = next_hook("_ZN12ReaderBuffer11appendDatasEPvi", (uintptr_t)usb_append);
    *(void **)&reader_ms = next_sym("iAP2TimeGetCurTimeMs");
    uintptr_t ref = (uintptr_t)next_sym("iap2_dev_recv_data");
    if (ref) usb_read_site = ref - (0x3ee7c - 0x3b8b8);
}

void usb_append(void *reader, void *data, int len) {
    pthread_once(&reader_once, reader_bind);
    if (len > 0 && usb_read_site && (uintptr_t)__builtin_return_address(0) == usb_read_site) {
        __atomic_add_fetch(&usb_diag.reads, 1, __ATOMIC_RELAXED);
        __atomic_add_fetch(&usb_diag.read_bytes, len, __ATOMIC_RELAXED);
        if (reader_ms) __atomic_store_n(&usb_diag.last_read_ms, reader_ms(), __ATOMIC_RELAXED);
    }
    if (reader_append) reader_append(reader, data, len);
}

static void nav_sample(const uint8_t *m, unsigned len, int seq);

static struct usb_header *usb_record(uint8_t *packet, char dir) {
    uint8_t *h = packet ? iap_ptr(packet, 0x20) : NULL;
    if (!h) return NULL;
    uint16_t len;
    memcpy(&len, packet + 0x18, sizeof len);
    unsigned ms = usb_now_ms(), retry = dir == 'T' ? packet[0x1c] : 0;
    unsigned id = len >= 16 ? iap_msg_id(h + 9, len - 10) : 0;
    if (dir == 'R' && (h[4] & 0x40)) {
        usb_diag.ack = h[6];
        usb_diag.last_ack_ms = ms;
    }
    if (dir == 'R' && (h[4] & 0x20)) ++usb_diag.eaks;
    if (retry) ++usb_diag.retries;
    struct usb_header *entry = &usb_diag.history[usb_diag.packets++ % USB_HISTORY];
    *entry = (struct usb_header){ms, h[4], h[5], h[6], retry, id, len, 0, dir};
    if (dir == 'T' && !retry && (id == RGD_UPDATE || id == RGD_MANEUVER))
        nav_sample(h + 9, len - 10, h[5]);
    return entry;
}

static int usb_trace_send(void *link, void *packet) {
    struct usb_header *entry = usb_record(packet, 'T');
    int rc = usb_send(link, packet);
    if (entry) {
        entry->written = rc;
        if (rc > 0) usb_diag.tx_bytes += rc;
        if (rc != (int)entry->len) ++usb_diag.tx_errors;
    }
    return rc;
}

CLUSTER_INTERNAL void usb_log(int dump, const char *fmt, ...) {
    static unsigned lines;
    if (__atomic_load_n(&lines, __ATOMIC_RELAXED) >= 512) return;
    int fd = open("/tmp/logs/iap2.log", O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (fd < 0) { dlog("rgd iap2 log open failed"); return; }
    char msg[384], buf[6144];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    int n = snprintf(buf, sizeof buf, "%u %s\n", usb_now_ms(), msg);
    if (dump) {
        unsigned first = usb_diag.packets > USB_HISTORY ? usb_diag.packets - USB_HISTORY : 0;
        for (unsigned i = first; i < usb_diag.packets && n > 0 && n < 6000; ++i) {
            const struct usb_header *h = &usb_diag.history[i % USB_HISTORY];
            n += snprintf(buf + n, sizeof buf - n, "%u %c flags=%02x seq=%u ack=%u retry=%u id=%04x len=%u written=%d\n",
                          h->ms, h->dir, h->flags, h->seq, h->ack, h->retry, h->id, h->len, h->written);
        }
    }
    if (n > 0 && n < (int)sizeof buf && write(fd, buf, n) == n) __atomic_add_fetch(&lines, 1, __ATOMIC_RELAXED);
    close(fd);
}

/* Compare the first messages in both directions without saving route text. */
static void nav_sample(const uint8_t *m, unsigned len, int seq) {
    static unsigned samples[2];
    unsigned id = iap_msg_id(m, len);
    if ((id != RGD_UPDATE && id != RGD_MANEUVER) ||
        __atomic_fetch_add(&samples[seq >= 0], 1, __ATOMIC_RELAXED) >= 24) return;
    unsigned sum = 2166136261u, off = 6;
    for (unsigned i = 0; i < len; ++i) sum = (sum ^ m[i]) * 16777619u;
    char fields[144] = "";
    int used = 0, param0 = -1;
    while (off + 4 <= len) {
        unsigned n = be16(m + off), key = be16(m + off + 2);
        if (n < 4 || n > len - off) break;
        if (!key && n == 6) param0 = be16(m + off + 4);
        if (used >= 0 && used < (int)sizeof fields)
            used += snprintf(fields + used, sizeof fields - used, "%u:%u ", key, n);
        off += n;
    }
    usb_log(0, "nav %s seq=%d id=%04x len=%u sum=%08x p0=%d valid=%d fields=%s",
            seq < 0 ? "phone" : "usb", seq, id, len, sum, param0, off == len, fields);
}

/* Trace only numeric guidance fields. Missing state and distance use -1 and "-" respectively. */
CLUSTER_INTERNAL void rgd_trace_rx(const uint8_t *m, uint32_t n, unsigned id, int off) {
    nav_sample(m, n, -1);
    char dist[12] = "-";
    int state = -1;
    if (id == RGD_UPDATE) {
        size_t len;
        const uint8_t *p = iap_param(m, n, 1, &len);
        if (p && len >= 5) state = p[4];
        p = iap_param(m, n, 10, &len);
        if (p && len >= 8) snprintf(dist, sizeof dist, "%u", (be16(p + 4) << 16) | be16(p + 6));
    }
    dlog("rgd rx=%04x len=%u state=%d dist=%s off=%d", id, (unsigned)n, state, dist, off);
}

CLUSTER_INTERNAL void *usb_trace_wrap(void *send) {
    usb_send = send;
    return usb_trace_send;
}

CLUSTER_INTERNAL void usb_trace_guard(enum usb_guard guard) {
    unsigned *count = guard == USB_DEFERRED ? &usb_diag.deferred : &usb_diag.blocked;
    if (++*count == 1) usb_diag.first_guard = 1;
}

CLUSTER_INTERNAL void usb_trace_input(void *packet, unsigned before, unsigned events) {
    if (!before || (events & 1)) {
        usb_diag.packets = usb_diag.last_ack_ms = usb_diag.eaks = usb_diag.retries = 0;
        usb_diag.deferred = usb_diag.blocked = 0;
    }
    usb_diag.first_guard = 0;
    if (events & 16) ++usb_diag.timeouts;
    if (packet && before == USB_CONNECTED && ((uint8_t *)packet)[0x1e] < 12) {
        usb_record(packet, 'R');
        ++usb_diag.rx;
    }
}

CLUSTER_INTERNAL void usb_trace_result(void *loop, uint8_t *l, unsigned before, unsigned after, unsigned events) {
    if (before != after || (events & 16))
        dlog("rgd iap2 state=%u->%u events=%x rx=%u last_ack=%u ack_timers=%u live=%d",
             before, after, events, usb_diag.rx, usb_diag.ack, usb_diag.timeouts, usb_live(loop));
    int sample = (events & 16) && (usb_diag.timeouts <= 3 || !(usb_diag.timeouts % 128));
    if (before != after || sample || usb_diag.first_guard) {
        uint8_t *pending = iap_ptr(l, 0x54);
        uint16_t timeout;
        memcpy(&timeout, l + 0xc2, sizeof timeout);
        usb_log(0, "io reads=%u read_bytes=%u last_read_ms=%u rx_packets=%u tx_bytes=%u tx_errors=%u",
                __atomic_load_n(&usb_diag.reads, __ATOMIC_RELAXED), __atomic_load_n(&usb_diag.read_bytes, __ATOMIC_RELAXED),
                __atomic_load_n(&usb_diag.last_read_ms, __ATOMIC_RELAXED), usb_diag.rx, usb_diag.tx_bytes, usb_diag.tx_errors);
        usb_log(after == USB_FAILED,
                "state=%u->%u events=%x live=%d rx_window=%u tx_window=%u max_retry=%u timeout_ms=%u "
                "pending=%u capacity=%u inflight=%u limit=%u deferred=%u blocked=%u timers=%u retries=%u eak=%u ack=%u last_ack_ms=%u",
                before, after, events, usb_live(loop), l[0xbd], l[0xc7], l[0xbe], timeout,
                pending ? pending[0] : 0, pending ? pending[1] : 0, usb_inflight(l), USB_DATA_LIMIT,
                usb_diag.deferred, usb_diag.blocked, usb_diag.timeouts, usb_diag.retries, usb_diag.eaks,
                usb_diag.ack, usb_diag.last_ack_ms);
    }
    if (!before || after == USB_DETACHED || (events & 2)) usb_diag.rx = usb_diag.ack = usb_diag.timeouts = 0;
}
#endif
