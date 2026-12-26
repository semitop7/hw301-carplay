#include "cluster.h"
#include <pthread.h>
#include <stdint.h>
#include <string.h>

/* CPAA v129: BT up (0x531) stops the one-shot reconnect timer. BT down
 * (0x533) only refreshes Bonjour, even if CarPlay never got a session. */
enum { USB_SWITCH = 0x433, USB_SWITCH_ALT = 0x434, VIDEO_START = 0x464, CP_CREATED = 0x4c7, BT_DOWN = 0x533 };
enum { BT_TIMER = 8640, BT_PROXY = 8760, BT_RETRY_MS = 3000 };
static pthread_once_t bt_once = PTHREAD_ONCE_INIT;
static unsigned (*event_type)(void *);
static void (*timer_start)(void *, int), (*bt_start)(void *, int);
static void (*bt_stop)(void *);
static int (*timer_id)(void *), (*timer_active)(void *), (*bt_connected)(void *), (*cp_connected)(void);
static uint8_t *(*bt_app)(void);
static uintptr_t event_site, dispatch_site, retry_site;

unsigned proxy_event_type(void *) __asm__("_ZN6MEvent4typeEv");
int proxy_timer_id(void *) __asm__("_ZN8HTimerEx10getTimerIdEv");
void proxy_timer_start(void *, int) __asm__("_ZN8HTimerEx5startEi");

static void bt_bind(void) {
    *(void **)&event_type = next_hook("_ZN6MEvent4typeEv", (uintptr_t)proxy_event_type);
    *(void **)&timer_start = next_hook("_ZN8HTimerEx5startEi", (uintptr_t)proxy_timer_start);
    *(void **)&bt_stop = next_sym("_ZN15CarPlayProxyApp13stopBTConnectEv");
    *(void **)&timer_id = next_hook("_ZN8HTimerEx10getTimerIdEv", (uintptr_t)proxy_timer_id);
    *(void **)&timer_active = next_sym("_ZN8HTimerEx8isActiveEv");
    *(void **)&bt_app = next_sym("_ZN15CarPlayProxyApp10getAppInstEv");
    *(void **)&bt_start = next_sym("_ZN15CarPlayProxyApp14startBTConnectEi");
    *(void **)&bt_connected = next_sym("_ZN7BTProxy11isConnectedEv");
    *(void **)&cp_connected = next_sym("_Z27isCarplay_session_connectedv");
    uintptr_t event = (uintptr_t)next_sym("_ZN15CarPlayProxyApp13onCustomEventEP6MEvent");
    uintptr_t timer = (uintptr_t)next_sym("_ZN15CarPlayProxyApp12onTimerEventEi");
    if (event && timer && bt_app && bt_start && bt_stop && bt_connected && cp_connected && timer_active && timer_id) {
        event_site = event + (0x48390 - 0x48378);
        dispatch_site = timer + (0x45034 - 0x44dd8);
        retry_site = timer + (0x4526c - 0x44dd8);
    }
}

static int iphone_mode(uint8_t *app) {
    unsigned mode;
    if (!app) return 0;
    memcpy(&mode, app + 0x2424, sizeof mode);
    return mode == 1;
}

static int session_active(uint8_t *app) {
    return app[0x2150] || cp_connected();
}

static int waiting_for_iphone(uint8_t *app) {
    return iphone_mode(app) && app[0x2151] && !session_active(app) &&
           !bt_connected(app + BT_PROXY) && !disabled();
}

static void bt_event(unsigned type) {
    /* Only the app event loop touches this ID. Never cancel a replacement timer. */
    static int armed = -1;
    if (type == BT_DOWN || type == VIDEO_START) {
        uint8_t *app = bt_app();
        if (waiting_for_iphone(app) && !timer_active(app + BT_TIMER)) {
            bt_start(app, BT_RETRY_MS);
            armed = timer_id(app + BT_TIMER);
            if (CLUSTER_DIAG) dlog("bt rearm event=%x timer=%d delay=%d", type, armed, BT_RETRY_MS);
        }
    } else if (armed != -1 && (type == CP_CREATED || type == USB_SWITCH || type == USB_SWITCH_ALT)) {
        uint8_t *app = bt_app();
        if (app && timer_id(app + BT_TIMER) == armed) bt_stop(app);
        armed = -1;
    }
}

unsigned proxy_event_type(void *event) {
    pthread_once(&bt_once, bt_bind);
    unsigned type = event_type ? event_type(event) : 0;
    if (event_site && (uintptr_t)__builtin_return_address(0) == event_site) bt_event(type);
    return type;
}

/* v129 compares the event ID here before connectLastDevice(). The start()
 * hook only sees the next retry. Mask this comparison, never change the timer. */
static int bt_session_blocks(void *timer, uint8_t *app) {
    return iphone_mode(app) && timer == app + BT_TIMER && session_active(app) && !disabled();
}

int proxy_timer_id(void *timer) {
    pthread_once(&bt_once, bt_bind);
    int id = timer_id ? timer_id(timer) : -1;
    if (id != -1 && dispatch_site && (uintptr_t)__builtin_return_address(0) == dispatch_site &&
        bt_session_blocks(timer, bt_app())) return -1;
    return id;
}

/* Only onTimerEvent's retry path, never initial pairing or unrelated timers. */
static int bt_retry_delay(void *timer, uint8_t *app, int ms) {
    if (bt_session_blocks(timer, app)) return -1;
    if (app && timer == app + BT_TIMER && waiting_for_iphone(app)) return BT_RETRY_MS;
    return ms;
}

void proxy_timer_start(void *timer, int ms) {
    pthread_once(&bt_once, bt_bind);
    if (retry_site && (uintptr_t)__builtin_return_address(0) == retry_site) {
        int delay = bt_retry_delay(timer, bt_app(), ms);
        if (CLUSTER_DIAG) dlog("bt retry delay=%d->%d", ms, delay);
        if (delay < 0) return;
        ms = delay;
    }
    if (timer_start) timer_start(timer, ms);
}
