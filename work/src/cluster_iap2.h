#ifndef CLUSTER_IAP2_H
#define CLUSTER_IAP2_H

#include "cluster.h"
#include <string.h>

#define RGD_START          0x5200
#define RGD_UPDATE         0x5201
#define RGD_MANEUVER       0x5202
#define RGD_STOP           0x5203
#define RGD_LANE           0x5204

enum { USB_DETACHED = 1, USB_CONNECTED = 5, USB_FAILED = 7 };
enum { USB_DATA_LIMIT = 2 };
enum usb_guard { USB_DEFERRED, USB_BLOCKED };

static inline unsigned be16(const uint8_t *p) {
    return (unsigned)p[0] << 8 | p[1];
}

/* ID of one complete iAP2 control message (0x4040, BE16 length, BE16 ID), else 0. */
static inline unsigned iap_msg_id(const uint8_t *m, uint32_t n) {
    if (!m || n < 6 || m[0] != 0x40 || m[1] != 0x40 || be16(m + 2) != n) return 0;
    return be16(m + 4);
}

/* Parameter `id` of a well-formed message, header included; NULL otherwise. */
static inline const uint8_t *iap_param(const uint8_t *m, size_t n, unsigned id, size_t *len) {
    size_t off = 6;
    while (off + 4 <= n) {
        size_t pl = be16(m + off);
        if (pl < 4 || off + pl > n) return NULL;
        if (be16(m + off + 2) == id) {
            *len = pl;
            return m + off;
        }
        off += pl;
    }
    return NULL;
}

static inline void *iap_ptr(void *base, unsigned offset) {
    void *p;
    memcpy(&p, (uint8_t *)base + offset, sizeof p);
    return p;
}

static inline unsigned usb_inflight(const uint8_t *l) {
    return (l[0x3c] & 6) == 6 ? (uint8_t)(l[0x2f] - l[0x2e]) : 0;
}

static inline unsigned usb_events(uint8_t *loop) {
    return __atomic_load_n((uint32_t *)(loop + 0x14), __ATOMIC_RELAXED);
}

static inline int usb_live(uint8_t *loop) {
    uint8_t *proxy = iap_ptr(loop, 8);
    return !loop[0x18] && !(usb_events(loop) & 7) && proxy && proxy[9] && iap_ptr(proxy, 0x14) == loop;
}

CLUSTER_INTERNAL unsigned usb_now_ms(void);
CLUSTER_INTERNAL void rgd_trace_rx(const uint8_t *m, uint32_t n, unsigned id, int off);
CLUSTER_INTERNAL void usb_log(int dump, const char *fmt, ...);
CLUSTER_INTERNAL void *usb_trace_wrap(void *send);
CLUSTER_INTERNAL void usb_trace_guard(enum usb_guard guard);
CLUSTER_INTERNAL void usb_trace_input(void *packet, unsigned before, unsigned events);
CLUSTER_INTERNAL void usb_trace_result(void *loop, uint8_t *link, unsigned before, unsigned after, unsigned events);

#endif
