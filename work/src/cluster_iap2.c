#define _GNU_SOURCE
#include "cluster_iap2.h"
#include <pthread.h>

/* ============ ROUTE GUIDANCE (iAP2 0x5200-0x5204) ============
 * Stock CPAAProxyEx relays iAP2 between the car (USB link, the dongle is the
 * device) and the phone (iAP over CarPlay, the dongle is the accessory) from
 * fixed tables. The phone Identify (CPSendIAP2MsgIds / CPRecvIAP2MsgIds) has no
 * route guidance, and both relays drop 0x52xx. With the head-unit hook the car
 * Identify carries RouteGuidanceDisplayComponent (0x1E) and the car keeps
 * sending StartRouteGuidanceUpdate (0x5200), which never reaches the phone.
 * The bridge copies the car's 0x1E component and the five message IDs into the
 * phone Identify, relays the car's start/stop to the phone and the phone's
 * updates to the car. It wraps libiAP2Link imports only; every message still
 * reaches the stock handler, which drops 0x52xx itself.
 *
 * The same bridge carries the iPhone's battery (iAP2 power 0xAE00-0xAE02),
 * which the stock tables leave out as well: the phone Identify gets
 * StartPowerUpdates/StopPowerUpdates and PowerUpdate. Once the car has asked
 * for power updates, the phone gets a StartPowerUpdates of its own for
 * BatteryChargingState (5) and BatteryChargeLevel (6) only, also replayed to a
 * new phone link. The phone's PowerUpdate goes to the car with those two
 * parameters only; current-draw values would describe the phone's USB power,
 * which the car does not supply here. A phone that rejects the Identify loses
 * the battery first, the route guidance only if it rejects again. */
#define RGD_OFF_FILE "/mnt/UDISK/cluster_rgd.off"
#define PWR_OFF_FILE "/mnt/UDISK/cluster_battery.off"

#define IAP_ID_START       0x1d00
#define IAP_ID_INFO        0x1d01
#define IAP_ID_REJECTED    0x1d03
#define PWR_START          0xae00         /* StartPowerUpdates */
#define PWR_UPDATE         0xae01        /* PowerUpdate */
#define PWR_STOP           0xae02          /* StopPowerUpdates */
#define PWR_CHARGING_STATE 5     /* enum u8: 0 disabled, 1 charging, 2 charged */
#define PWR_CHARGE_LEVEL   6       /* u16 percent */
#define ID_SENT_BY_ACC     6         /* Identify list: messages the accessory sends */
#define ID_RECV_BY_ACC     7         /* Identify list: messages the accessory receives */
#define ID_RGD_COMPONENT   0x1e
#define RGD_COMP_CAP       512
#define RGD_START_CAP      256
#define IAP_MSG_CAP        65535u
#define ID_ADDED_IDS       8           /* at most 2 + 2 sent and 3 + 1 received */
#define ID_OUT_CAP         (4096 + RGD_COMP_CAP + 2 * ID_ADDED_IDS)   /* stock builds the Identify in 4 KiB */
#define RGD_LOG_EVERY      500
#define PWR_MSG_CAP        64

typedef int (*iap_ready_fn)(void *link, uint8_t *data, uint32_t len, uint8_t session);
typedef int (*iap_send_fn)(void *link, const uint8_t *data, uint32_t len, uint8_t session, void *ctx, void *done);
/* libiAP2Link v129: type 1 = device link (car, via iAP2LinkRunLoopCreateDevice),
 * 0 = accessory link (phone). The data callback is the sixth argument for both. */
typedef void *(*iap_rl_create_fn)(int type, void *ctx, void *syn, void *send, void *send2, iap_ready_fn ready,
                                  void *connected, void *detect, int validate, int max_packets, void *buf);

static iap_rl_create_fn r_rl_create;
static iap_send_fn r_queue_send;
static iap_ready_fn r_car_ready, r_phone_ready;  /* iap2_dev_recv_data, CarPlayIAP2Session::iAP2LinkDataReadyCB */
static void (*r_to_car)(const uint8_t *, uint32_t, int);  /* iap2_send_message_to_proxy_usb */
static void *const *r_cp_link;                   /* gOverCarplayLink: set after the phone's 0x4E09, NULL at stop */
static const uint8_t *r_cp_ctrl;                 /* gOverCarPlayCtrlSession */

static pthread_once_t g_rgd_once = PTHREAD_ONCE_INIT;
static pthread_mutex_t g_rgd_lock = PTHREAD_MUTEX_INITIALIZER;
static __thread int t_rgd_phone;                 /* inside the stock phone data callback */
static struct {
    int off;                                     /* build flag, off file, missing symbol or a phone rejection */
    uint8_t comp[RGD_COMP_CAP];                  /* car's 0x1E parameter, verbatim */
    size_t comp_len;
    uint8_t start[RGD_START_CAP];                /* car's last 0x5200, replayed to a new phone link */
    size_t start_len;
    struct {
        unsigned gen, attempts;
        void *link;
        int64_t due;
    } retry;
    int phone_ok;                                /* the current phone Identify carried the component */
    unsigned logged, to_car;
    /* Phone updates can span link packets. Only the phone callback (one stock
     * run loop thread) touches these. */
    uint8_t rx[IAP_MSG_CAP];
    uint32_t rx_have, rx_want;
    uint8_t rx_session;
} g_rgd;
static struct {
    int off;                                     /* build flag, off file, missing symbol or a phone rejection */
    int phone_ok;                                /* the current phone Identify carried the power messages */
    int car_wants;                               /* the car sent StartPowerUpdates in its current session */
    int level, state;                            /* last values relayed, -1 = none yet */
    unsigned to_car, dropped;
} g_pwr = {.level = -1, .state = -1};

static void put_be16(uint8_t *p, unsigned v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static int list_has(const uint8_t *p, size_t pl, unsigned id) {
    size_t i;
    for (i = 4; i + 2 <= pl; i += 2)
        if (be16(p + i) == id) return 1;
    return 0;
}

/* The phone Identify `m` plus, written to `out`: the car's route guidance
 * component and message IDs when `comp_len` is set, the power message IDs when
 * `power` is set. 0 sends the stock Identify unchanged. */
static size_t bridge_patch_identify(const uint8_t *m, size_t n, const uint8_t *comp, size_t comp_len, int power,
                                    uint8_t *out, size_t cap) {
    uint16_t sent[4], recv[4];
    size_t nsent = 0, nrecv = 0, off = 6, o = 6, i;
    int lists = 0, rgd = comp_len >= 4;
    if (n > IAP_MSG_CAP || !out || iap_msg_id(m, (uint32_t)n) != IAP_ID_INFO || (!rgd && !power)) return 0;
    if (!rgd) comp_len = 0;
    if (rgd && !comp) return 0;
    if (rgd) {
        sent[nsent++] = RGD_START;
        sent[nsent++] = RGD_STOP;
        recv[nrecv++] = RGD_UPDATE;
        recv[nrecv++] = RGD_MANEUVER;
        recv[nrecv++] = RGD_LANE;
    }
    if (power) {
        sent[nsent++] = PWR_START;
        sent[nsent++] = PWR_STOP;
        recv[nrecv++] = PWR_UPDATE;
    }
    if (comp_len > IAP_MSG_CAP || cap < 6) return 0;
    if (n + comp_len + 2 * ID_ADDED_IDS > cap || n + comp_len + 2 * ID_ADDED_IDS > IAP_MSG_CAP) return 0;
    memcpy(out, m, 6);
    while (off < n) {
        const uint16_t *add = NULL;
        size_t nadd = 0, pl, grown;
        unsigned id;
        if (off + 4 > n) return 0;
        pl = be16(m + off);
        id = be16(m + off + 2);
        if (pl < 4 || off + pl > n || id == ID_RGD_COMPONENT) return 0;
        if (id == ID_SENT_BY_ACC) {
            if ((lists & 1) || (pl & 1)) return 0;
            add = sent;
            nadd = nsent;
            lists |= 1;
        }
        if (id == ID_RECV_BY_ACC) {
            if ((lists & 2) || (pl & 1)) return 0;
            add = recv;
            nadd = nrecv;
            lists |= 2;
        }
        if (pl > cap - o || pl > IAP_MSG_CAP - o) return 0;
        memcpy(out + o, m + off, pl);
        for (grown = pl, i = 0; i < nadd; ++i)
            if (!list_has(m + off, pl, add[i])) {
                if (grown + 2 > cap - o || grown + 2 > IAP_MSG_CAP - o || grown + 2 > 0xffffu) return 0;
                put_be16(out + o + grown, add[i]);
                grown += 2;
            }
        put_be16(out + o, (unsigned)grown);
        o += grown;
        off += pl;
    }
    if (lists != 3) return 0;
    if (comp_len > cap - o || comp_len > IAP_MSG_CAP - o) return 0;
    if (comp_len) memcpy(out + o, comp, comp_len);
    o += comp_len;
    put_be16(out + 2, (unsigned)o);
    return o;
}

/* Caller holds g_rgd_lock. Invalidate even a send still inside the native queue. */
static void rgd_cancel_locked(void) {
    ++g_rgd.retry.gen;
    g_rgd.retry.link = NULL;
    g_rgd.retry.attempts = 0;
}

CLUSTER_INTERNAL void cluster_iap2_cancel(void) {
    pthread_mutex_lock(&g_rgd_lock);
    rgd_cancel_locked();
    pthread_mutex_unlock(&g_rgd_lock);
}

/* The native queue runs outside g_rgd_lock. Only a refused START can arm a retry. */
static int phone_queue(const uint8_t *m, size_t n, unsigned gen, void *expected_link) {
    void *link = r_cp_link ? *r_cp_link : NULL;
    if (!link || !r_queue_send || (expected_link && expected_link != link)) return 0;
    unsigned id = iap_msg_id(m, (uint32_t)n);
    int rc = r_queue_send(link, m, (uint32_t)n, *r_cp_ctrl, NULL, NULL);
    if (CLUSTER_DIAG && (id == RGD_START || id == RGD_STOP)) dlog("rgd queue id=%04x rc=%d", id, rc);
    if (rc == 1) return 1;
    if (id != RGD_START) return 0;

    int64_t now = monotonic_ms();
    pthread_mutex_lock(&g_rgd_lock);
    if (now >= 0 && gen == g_rgd.retry.gen && g_rgd.start_len && g_rgd.retry.attempts < 3 &&
        g_rgd.phone_ok && !g_rgd.off && *r_cp_link == link) {
        g_rgd.retry.link = link;
        g_rgd.retry.due = now + (1000 << g_rgd.retry.attempts);
    }
    pthread_mutex_unlock(&g_rgd_lock);
    return 0;
}

/* The USB loop serializes retries with incoming START and STOP. */
static void rgd_retry(int64_t now) {
    uint8_t m[RGD_START_CAP];
    pthread_mutex_lock(&g_rgd_lock);
    void *link = g_rgd.retry.link;
    if (link && *r_cp_link != link) rgd_cancel_locked();
    if (g_rgd.retry.link && now < 0) now = monotonic_ms();
    if (!g_rgd.retry.link || now < g_rgd.retry.due) {
        pthread_mutex_unlock(&g_rgd_lock);
        return;
    }
    size_t n = g_rgd.start_len;
    memcpy(m, g_rgd.start, n);
    unsigned gen = g_rgd.retry.gen, attempt = ++g_rgd.retry.attempts;
    g_rgd.retry.link = NULL;
    pthread_mutex_unlock(&g_rgd_lock);
    int ok = phone_queue(m, n, gen, link);
    if (CLUSTER_DIAG) dlog("rgd START retry=%u queued=%d", attempt, ok);
}

static void rgd_car_identify(const uint8_t *m, uint32_t n) {
    size_t pl = 0;
    const uint8_t *p = iap_param(m, n, ID_RGD_COMPONENT, &pl);
    unsigned cid = 0;
    if (p && pl > RGD_COMP_CAP) p = NULL;
    if (p && pl >= 10 && be16(p + 4) == 6 && be16(p + 6) == 0) cid = be16(p + 8);
    pthread_mutex_lock(&g_rgd_lock);
    rgd_cancel_locked();
    g_rgd.comp_len = p ? pl : 0;
    if (p) memcpy(g_rgd.comp, p, pl);
    g_rgd.start_len = 0;
    pthread_mutex_unlock(&g_rgd_lock);
    if (p)
        dlog("rgd car component=0x%04x len=%u", cid, (unsigned)pl);
    else
        dlog("rgd car Identify has no route guidance component");
}

/* Car start/stop: cached for the next phone link, sent to a phone that
 * accepted the component. */
static void rgd_car_route(unsigned id, const uint8_t *m, uint32_t n) {
    int send;
    pthread_mutex_lock(&g_rgd_lock);
    rgd_cancel_locked();
    unsigned gen = g_rgd.retry.gen;
    g_rgd.start_len = 0;
    if (id == RGD_START && n <= RGD_START_CAP) {
        memcpy(g_rgd.start, m, n);
        g_rgd.start_len = n;
    }
    send = g_rgd.phone_ok && !g_rgd.off;
    if (CLUSTER_DIAG)
        dlog("rgd car rx=%04x ready=%d off=%d cached=%u", id, g_rgd.phone_ok, g_rgd.off, (unsigned)g_rgd.start_len);
    pthread_mutex_unlock(&g_rgd_lock);
    send = send && phone_queue(m, n, gen, NULL);
    dlog("rgd car 0x%04x %s", id, send ? "to phone" : "kept for the phone");
}

static void rgd_replay_start(void) {
    uint8_t m[RGD_START_CAP];
    size_t n;
    pthread_mutex_lock(&g_rgd_lock);
    rgd_cancel_locked();
    unsigned gen = g_rgd.retry.gen;
    n = g_rgd.phone_ok && !g_rgd.off ? g_rgd.start_len : 0;
    memcpy(m, g_rgd.start, n);
    pthread_mutex_unlock(&g_rgd_lock);
    if (CLUSTER_DIAG) dlog("rgd phone link up replay_len=%u", (unsigned)n);
    if (n && phone_queue(m, n, gen, NULL))
        dlog("rgd car 0x%04x replayed to the new phone link", RGD_START);
}

static void rgd_to_car(const uint8_t *m, uint32_t n, unsigned id) {
    unsigned bit = 1u << (id - RGD_START);
    int off;
    pthread_mutex_lock(&g_rgd_lock);
    off = g_rgd.off;
    pthread_mutex_unlock(&g_rgd_lock);
    if (CLUSTER_DIAG) rgd_trace_rx(m, n, id, off);
    if (off) return;
    r_to_car(m, n, 0);
    if (CLUSTER_DIAG) dlog("rgd usb return id=%04x count=%u", id, g_rgd.to_car + 1);
    ++g_rgd.to_car;
    if (!(g_rgd.logged & bit) || g_rgd.to_car % RGD_LOG_EVERY == 0) {
        g_rgd.logged |= bit;
        dlog("rgd phone 0x%04x len=%u to car (total %u)", id, (unsigned)n, g_rgd.to_car);
    }
}

/* Our StartPowerUpdates (battery state and level only) or StopPowerUpdates. */
static size_t pwr_request(int start, uint8_t *m) {
    size_t n = 6;
    m[0] = m[1] = 0x40;
    put_be16(m + 4, start ? PWR_START : PWR_STOP);
    if (start) {
        put_be16(m + n, 4);
        put_be16(m + n + 2, PWR_CHARGING_STATE);
        n += 4;
        put_be16(m + n, 4);
        put_be16(m + n + 2, PWR_CHARGE_LEVEL);
        n += 4;
    }
    put_be16(m + 2, (unsigned)n);
    return n;
}

static int pwr_send_phone(int start) {
    uint8_t m[PWR_MSG_CAP];
    return phone_queue(m, pwr_request(start, m), 0, NULL);
}

/* A new car session has not asked for power updates yet. */
static void pwr_car_identify(void) {
    pthread_mutex_lock(&g_rgd_lock);
    g_pwr.car_wants = 0;
    pthread_mutex_unlock(&g_rgd_lock);
}

/* Car StartPowerUpdates/StopPowerUpdates: remembered for the next phone link,
 * passed on as a battery-only request to a phone that accepted the messages. */
static void pwr_car_power(unsigned id) {
    int start = id == PWR_START, send;
    pthread_mutex_lock(&g_rgd_lock);
    g_pwr.car_wants = start;
    send = g_pwr.phone_ok && !g_pwr.off;
    pthread_mutex_unlock(&g_rgd_lock);
    send = send && pwr_send_phone(start);
    dlog("pwr car 0x%04x %s", id, send ? "to phone (battery only)" : "kept for the phone");
}

static void pwr_replay_start(void) {
    int send;
    pthread_mutex_lock(&g_rgd_lock);
    send = g_pwr.car_wants && g_pwr.phone_ok && !g_pwr.off;
    pthread_mutex_unlock(&g_rgd_lock);
    if (send && pwr_send_phone(1)) dlog("pwr StartPowerUpdates (battery only) sent to the new phone link");
}

/* PowerUpdate `m` cut to BatteryChargingState and BatteryChargeLevel, written to
 * `out`; 0 when it carries neither. */
static size_t pwr_battery_only(const uint8_t *m, size_t n, uint8_t *out, size_t cap, int *state, int *level) {
    size_t off = 6, o = 6;
    *state = *level = -1;
    if (iap_msg_id(m, (uint32_t)n) != PWR_UPDATE || cap < 6) return 0;
    while (off + 4 <= n) {
        size_t pl = be16(m + off);
        unsigned id = be16(m + off + 2);
        if (pl < 4 || off + pl > n) return 0;
        if ((id == PWR_CHARGING_STATE && pl == 5) || (id == PWR_CHARGE_LEVEL && pl == 6)) {
            if (o + pl > cap) return 0;
            memcpy(out + o, m + off, pl);
            o += pl;
            if (id == PWR_CHARGING_STATE)
                *state = m[off + 4];
            else
                *level = (int)be16(m + off + 4);
        }
        off += pl;
    }
    if (off != n || o == 6) return 0;
    out[0] = out[1] = 0x40;
    put_be16(out + 2, (unsigned)o);
    put_be16(out + 4, PWR_UPDATE);
    return o;
}

static void pwr_to_car(const uint8_t *m, uint32_t n) {
    uint8_t out[PWR_MSG_CAP];
    int state, level, want, changed;
    size_t o;
    pthread_mutex_lock(&g_rgd_lock);
    want = g_pwr.car_wants && !g_pwr.off;
    pthread_mutex_unlock(&g_rgd_lock);
    o = want ? pwr_battery_only(m, n, out, sizeof out, &state, &level) : 0;
    if (!o) {
        if (g_pwr.dropped++ == 0)
            dlog("pwr phone PowerUpdate len=%u dropped (%s)", (unsigned)n,
                 want ? "no battery parameters" : "the car has not asked");
        return;
    }
    r_to_car(out, (uint32_t)o, 0);
    ++g_pwr.to_car;
    changed = (state >= 0 && state != g_pwr.state) || (level >= 0 && level != g_pwr.level);
    if (state >= 0) g_pwr.state = state;
    if (level >= 0) g_pwr.level = level;
    if (changed || g_pwr.to_car == 1)
        dlog("pwr phone PowerUpdate level=%d state=%d len=%u -> %u to car (total %u)", g_pwr.level, g_pwr.state,
             (unsigned)n, (unsigned)o, g_pwr.to_car);
}

static void bridge_to_car(const uint8_t *m, uint32_t n, unsigned id) {
    if (id == PWR_UPDATE)
        pwr_to_car(m, n);
    else
        rgd_to_car(m, n, id);
}

/* Phone updates, reassembled like the stock handler does: a packet that starts
 * with 0x4040 opens a message, the rest of it follows on the same session. */
static void rgd_phone_update(const uint8_t *d, uint32_t n, uint8_t session) {
    if (!d || !n) return;
    while (n > 0) {
        if (g_rgd.rx_want) {
            uint32_t take;
            if (session != g_rgd.rx_session) {
                if (CLUSTER_DIAG) dlog("rgd partial waiting session=%u got=%u", g_rgd.rx_session, session);
                return;
            }
            take = g_rgd.rx_want - g_rgd.rx_have;
            if (take > n) take = n;
            memcpy(g_rgd.rx + g_rgd.rx_have, d, take);
            g_rgd.rx_have += take;
            d += take;
            n -= take;
            if (g_rgd.rx_have == g_rgd.rx_want) {
                g_rgd.rx_want = 0;
                bridge_to_car(g_rgd.rx, g_rgd.rx_have, be16(g_rgd.rx + 4));
            }
            continue;
        }
        if (n < 6 || d[0] != 0x40 || d[1] != 0x40) return;
        {
            unsigned want = be16(d + 2), id = be16(d + 4);
            int mine = id == RGD_UPDATE || id == RGD_MANEUVER || id == RGD_LANE || id == PWR_UPDATE;
            if (want < 6) return;
            if (n >= want) {
                if (mine) bridge_to_car(d, want, id);
                d += want;
                n -= want;
                continue;
            }
            if (!mine) return;
            if (CLUSTER_DIAG && id != PWR_UPDATE)
                dlog("rgd partial id=%04x have=%u want=%u", id, (unsigned)n, want);
            memcpy(g_rgd.rx, d, n);
            g_rgd.rx_have = n;
            g_rgd.rx_want = want;
            g_rgd.rx_session = session;
            return;
        }
    }
}

static int rgd_car_ready(void *link, uint8_t *data, uint32_t len, uint8_t session) {
    unsigned id = iap_msg_id(data, len);
    if (id == IAP_ID_INFO) {
        rgd_car_identify(data, len);
        pwr_car_identify();
    } else if (id == RGD_START || id == RGD_STOP)
        rgd_car_route(id, data, len);
    else if (id == PWR_START || id == PWR_STOP)
        pwr_car_power(id);
    return r_car_ready(link, data, len, session);
}

static int rgd_phone_ready(void *link, uint8_t *data, uint32_t len, uint8_t session) {
    unsigned id = iap_msg_id(data, len);
    void *before = r_cp_link ? *r_cp_link : NULL;
    int rc;
    if (id == IAP_ID_START) {
        if (CLUSTER_DIAG) dlog("rgd phone Identify start");
        pthread_mutex_lock(&g_rgd_lock);
        g_rgd.phone_ok = g_pwr.phone_ok = 0;
        rgd_cancel_locked();
        g_rgd.logged = 0;
        g_pwr.to_car = g_pwr.dropped = 0;
        g_pwr.level = g_pwr.state = -1;
        pthread_mutex_unlock(&g_rgd_lock);
        g_rgd.rx_want = 0;
    } else if (id == IAP_ID_REJECTED) {
        /* The battery goes first: it is the newer and less proven addition. */
        int pwr, rgd;
        pthread_mutex_lock(&g_rgd_lock);
        rgd_cancel_locked();
        pwr = g_pwr.phone_ok;
        rgd = g_rgd.phone_ok && !pwr;
        if (pwr) g_pwr.off = 1;
        if (rgd) g_rgd.off = 1;
        g_rgd.phone_ok = g_pwr.phone_ok = 0;
        pthread_mutex_unlock(&g_rgd_lock);
        dlog("rgd phone rejected the Identify%s", pwr   ? "; battery off until restart"
                                                  : rgd ? "; route guidance off until restart"
                                                        : "");
    }
    rgd_phone_update(data, len, session);
    t_rgd_phone = 1;
    rc = r_phone_ready(link, data, len, session);
    t_rgd_phone = 0;
    void *after = r_cp_link ? *r_cp_link : NULL;
    if (before && !after) cluster_iap2_cancel();
    if (after && after != before) {
        rgd_replay_start();
        pwr_replay_start();
    }
    return rc;
}

void *iAP2LinkRunLoopCreate(int type, void *ctx, void *syn, void *send, void *send2, iap_ready_fn ready,
                            void *connected, void *detect, int validate, int max_packets, void *buf);
int iAP2LinkQueueSendData(void *link, const uint8_t *data, uint32_t len, uint8_t session, void *ctx, void *done);

/* v129 offsets pinned by check_native_abi.py. Only the USB loop owner
 * drives the FSM. Never keep a packet past the native RunOnce call. */
static void *usb_loop, *usb_link;
static int (*r_run_once)(void *, void *);
static void (*r_detach)(void *), (*r_attach)(void *), (*r_rst)(void *);

static unsigned (*usb_ms)(void);

CLUSTER_INTERNAL unsigned usb_now_ms(void) {
    return usb_ms ? usb_ms() : 0;
}

static __thread uint8_t *t_usb_link;
static void *(*r_packet_at)(void *, unsigned);
static int (*r_window)(void *);
static uintptr_t resend_lookup;

static void rgd_bind(void);

/* v129 ResendData calls PacketForIndex at 0xbc08 and skips NULL entries.
 * Hide young data only from that scan, never from ACK cleanup or EAK. */
void *iAP2LinkPacketForIndex(void *list, unsigned index) {
    pthread_once(&g_rgd_once, rgd_bind);
    uint8_t *packet = r_packet_at ? r_packet_at(list, index) : NULL;
    if (!packet || !t_usb_link || (uintptr_t)__builtin_return_address(0) != resend_lookup ||
        list != iap_ptr(t_usb_link, 0x54) || !usb_ms) return packet;

    uint32_t sent;
    uint16_t timeout, len;
    memcpy(&len, packet + 0x18, sizeof len);
    if (len <= 9) return packet;  /* stock removes ACK-only entries */
    memcpy(&sent, packet + 0x14, sizeof sent);
    memcpy(&timeout, t_usb_link + 0xc2, sizeof timeout);
    uint32_t now = usb_ms();
    if (now - sent < timeout) {
        if (CLUSTER_DIAG) usb_trace_guard(USB_DEFERRED);
        return NULL;
    }
    /* At wrap, v129's second comparison (now + timeout < sent) can
     * reject even an expired packet. SendPacket stamps it again. */
    if (now + timeout < sent) memset(packet + 0x14, 0, sizeof sent);
    return packet;
}

/* Gate data before the stock sender removes it from the output queue.
 * The peer window can exceed the locally allocated pending list. */
int iAP2LinkSendWindowAvailable(void *link) {
    pthread_once(&g_rgd_once, rgd_bind);
    if (!r_window || !r_window(link)) return 0;
    if (!t_usb_link || link != t_usb_link) return 1;
    uint8_t *pending = iap_ptr(link, 0x54);
    if (pending && pending[0] < pending[1] && usb_inflight(link) < USB_DATA_LIMIT) return 1;
    if (CLUSTER_DIAG) usb_trace_guard(USB_BLOCKED);
    return 0;
}

int iAP2LinkRunLoopRunOnce(void *loop, void *packet);

static void rgd_bind(void) {
    *(void **)&r_run_once = next_hook("iAP2LinkRunLoopRunOnce", (uintptr_t)iAP2LinkRunLoopRunOnce);
    *(void **)&r_detach = next_sym("iAP2LinkDetached");
    *(void **)&r_rst = next_sym("iAP2LinkSendRST");
    *(void **)&usb_ms = next_sym("iAP2TimeGetCurTimeMs");
    *(void **)&r_packet_at = next_hook("iAP2LinkPacketForIndex", (uintptr_t)iAP2LinkPacketForIndex);
    *(void **)&r_window = next_hook("iAP2LinkSendWindowAvailable", (uintptr_t)iAP2LinkSendWindowAvailable);
    resend_lookup = (uintptr_t)next_sym("iAP2LinkActionResendData");
    if (resend_lookup) resend_lookup += 0xbc0c - 0xbb44;
    *(void **)&r_attach = next_sym("iAP2LinkAttached");
    *(void **)&r_rl_create = next_hook("iAP2LinkRunLoopCreate", (uintptr_t)iAP2LinkRunLoopCreate);
    *(void **)&r_queue_send = next_hook("iAP2LinkQueueSendData", (uintptr_t)iAP2LinkQueueSendData);
    *(void **)&r_car_ready = cluster_default_sym("iap2_dev_recv_data");
    *(void **)&r_phone_ready =
        cluster_default_sym("_ZN18CarPlayIAP2Session19iAP2LinkDataReadyCBEP11iAP2Link_stPhjh");
    *(void **)&r_to_car = cluster_default_sym("iap2_send_message_to_proxy_usb");
    r_cp_link = cluster_default_sym("gOverCarplayLink");
    r_cp_ctrl = cluster_default_sym("gOverCarPlayCtrlSession");
    {
        int missing = !r_queue_send || !r_car_ready || !r_phone_ready || !r_to_car || !r_cp_link || !r_cp_ctrl;
        g_rgd.off = !CLUSTER_RGD || disabled() || flag(RGD_OFF_FILE) || missing;
        g_pwr.off = !CLUSTER_PWR || disabled() || flag(PWR_OFF_FILE) || missing;
    }
    dlog("rgd bridge %s battery %s create=%d send=%d car=%d phone=%d", g_rgd.off ? "off" : "on",
         g_pwr.off ? "off" : "on", r_rl_create != 0, r_queue_send != 0, r_car_ready != 0, r_phone_ready != 0);
}

/* Only ACK advances accepted by the native USB FSM count as progress. */
struct usb_recovery {
    unsigned attempts;
    int64_t first_ack, last_ack;
};

static void usb_recovery_progress(struct usb_recovery *r, int connected, int advanced, int64_t now) {
    if (!connected) {
        r->first_ack = -1;
        return;
    }
    if (!advanced || now < 0) return;
    if (r->first_ack < 0 || now - r->last_ack > 60000) r->first_ack = now;
    r->last_ack = now;
    if (now - r->first_ack >= 60000) {
        r->attempts = 0;
        r->first_ack = -1;
        if (CLUSTER_DIAG) usb_log(0, "recovery budget restored after stable ACKs");
    }
}

static void usb_recover(struct usb_recovery *recovery, void *loop, void *link, uint32_t *fsm, unsigned events) {
    /* Only a fresh Connected -> Failed transition, never idle or unplug.
     * Bound repeated failures even if the peer briefly reconnects. */
    if ((events & 7) || !usb_live(loop) || recovery->attempts >= 2 || !r_detach || !r_attach) {
        if (CLUSTER_DIAG)
            usb_log(0, "rgd iap2 recovery skipped attempts=%u hooks=%d", recovery->attempts, !!r_detach && !!r_attach);
        return;
    }
    ++recovery->attempts;
    if (r_rst) r_rst(link);
    if (!usb_live(loop) || fsm[3] != USB_FAILED) {
        if (CLUSTER_DIAG) usb_log(0, "recovery interrupted state=%u live=%d", fsm[3], usb_live(loop));
        return;
    }
    r_detach(link);
    if (fsm[3] == USB_DETACHED && usb_live(loop)) r_attach(link);
    if (CLUSTER_DIAG) usb_log(0, "recovery attempt=%u rst_called=%d state=%u live=%d",
                              recovery->attempts, !!r_rst, fsm[3], usb_live(loop));
}

int iAP2LinkRunLoopRunOnce(void *loop, void *packet) {
    static struct usb_recovery recovery = {.first_ack = -1};
    pthread_once(&g_rgd_once, rgd_bind);
    if (!r_run_once) return 0;
    if (!loop || loop != __atomic_load_n(&usb_loop, __ATOMIC_ACQUIRE)) return r_run_once(loop, packet);
    void *link = iap_ptr(loop, 12);
    uint32_t *fsm = link ? iap_ptr(link, 8) : NULL;
    if (!fsm || link != __atomic_load_n(&usb_link, __ATOMIC_RELAXED)) return r_run_once(loop, packet);

    unsigned before = fsm[3], events = usb_events(loop);
    uint8_t prior_ack = ((uint8_t *)link)[0x2e];
    if (CLUSTER_DIAG) usb_trace_input(packet, before, events);
    uint8_t *saved = t_usb_link;
    t_usb_link = before == USB_CONNECTED ? link : NULL;
    int rc = r_run_once(loop, packet);
    t_usb_link = saved;
    unsigned after = fsm[3];
    if (CLUSTER_DIAG) usb_trace_result(loop, link, before, after, events);

    if (!before || after == USB_DETACHED || (events & 2)) {
        recovery = (struct usb_recovery){.first_ack = -1};
    } else if (recovery.attempts) {
        int connected = before == USB_CONNECTED && after == USB_CONNECTED && !(events & 7);
        int advanced = prior_ack != ((uint8_t *)link)[0x2e];
        usb_recovery_progress(&recovery, connected, advanced, advanced ? monotonic_ms() : -1);
    }
    if (after == USB_DETACHED || (events & 2) || (before == USB_CONNECTED && after != USB_CONNECTED))
        cluster_iap2_cancel();
    else if (after == USB_CONNECTED)
        rgd_retry(-1);
    if (before == USB_CONNECTED && after == USB_FAILED)
        usb_recover(&recovery, loop, link, fsm, events);
    return rc;
}

void *iAP2LinkRunLoopCreate(int type, void *ctx, void *syn, void *send, void *send2, iap_ready_fn ready,
                            void *connected, void *detect, int validate, int max_packets, void *buf) {
    int on;
    pthread_once(&g_rgd_once, rgd_bind);
    if (!r_rl_create) return NULL;
    on = !g_rgd.off || !g_pwr.off;
    if (on && ready && ready == r_car_ready)
        ready = rgd_car_ready;
    else if (on && ready && ready == r_phone_ready)
        ready = rgd_phone_ready;
    int usb = type == 1 && ready == rgd_car_ready && !g_rgd.off;
    if (CLUSTER_DIAG && usb && send) send = usb_trace_wrap(send);
    void *loop = r_rl_create(type, ctx, syn, send, send2, ready, connected, detect, validate, max_packets, buf);
    if (loop && usb) {
        __atomic_store_n(&usb_link, iap_ptr(loop, 12), __ATOMIC_RELAXED);
        __atomic_store_n(&usb_loop, loop, __ATOMIC_RELEASE);
        if (CLUSTER_DIAG) dlog("rgd iap2 usb hooks run=%d detach=%d attach=%d", !!r_run_once, !!r_detach, !!r_attach);
    }
    return loop;
}

int iAP2LinkQueueSendData(void *link, const uint8_t *data, uint32_t len, uint8_t session, void *ctx, void *done) {
    static uint8_t out[ID_OUT_CAP];   /* phone run loop thread only (t_rgd_phone) */
    pthread_once(&g_rgd_once, rgd_bind);
    if (!r_queue_send) return 0;
    if (t_rgd_phone && iap_msg_id(data, len) == IAP_ID_INFO) {
        size_t n, comp_len;
        int power;
        pthread_mutex_lock(&g_rgd_lock);
        comp_len = g_rgd.off ? 0 : g_rgd.comp_len;
        power = !g_pwr.off;
        n = bridge_patch_identify(data, len, g_rgd.comp, comp_len, power, out, sizeof out);
        g_rgd.phone_ok = g_pwr.phone_ok = 0;
        pthread_mutex_unlock(&g_rgd_lock);
        if (n) {
            dlog("rgd phone Identify%s%s %u -> %u bytes", comp_len >= 4 ? " +route guidance" : "",
                 power ? " +battery" : "", (unsigned)len, (unsigned)n);
            int rc = r_queue_send(link, out, (uint32_t)n, session, ctx, done);
            pthread_mutex_lock(&g_rgd_lock);
            g_rgd.phone_ok = rc == 1 && comp_len >= 4 && !g_rgd.off;
            g_pwr.phone_ok = rc == 1 && power && !g_pwr.off;
            pthread_mutex_unlock(&g_rgd_lock);
            if (CLUSTER_DIAG && rc != 1) dlog("rgd Identify queue failed rc=%d", rc);
            return rc;
        }
        dlog("rgd phone Identify unchanged (%s)", g_rgd.off && g_pwr.off ? "bridge off"
                                                  : comp_len || power    ? "unexpected layout"
                                                                         : "no car component");
    }
    int usb = CLUSTER_DIAG && link && link == __atomic_load_n(&usb_link, __ATOMIC_RELAXED);
    unsigned id = usb ? iap_msg_id(data, len) : 0;
    int rc = r_queue_send(link, data, len, session, ctx, done);
    if (usb && (!rc || (id >= RGD_START && id <= RGD_LANE)))
        dlog("rgd iap2 usb queue id=%04x len=%u rc=%d", id, len, rc);
    return rc;
}

