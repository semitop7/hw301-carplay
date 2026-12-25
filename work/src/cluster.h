#ifndef CLUSTER_H
#define CLUSTER_H

/* Compile-time feature levels used by both the primary shim and its modules. */
#ifndef CLUSTER_STEP
#define CLUSTER_STEP 3
#endif
#define STEP_RECEIVE (CLUSTER_STEP >= 2)
#define STEP_RELAY (CLUSTER_STEP >= 3)

/* Phase B enables ChaCha open for phone Stream 111; key-input is diagnostic. */
#ifndef STEP_DECRYPT
#define STEP_DECRYPT 0
#endif
#ifndef CLUSTER_KEY_INPUT
#define CLUSTER_KEY_INPUT 0
#endif

/* Keep diagnostic tracing on by default for ad-hoc builds; release overrides it. */
#ifndef CLUSTER_DIAG
#define CLUSTER_DIAG 1
#endif

/* bit 0 advertises features; bit 1 appends the cluster display descriptor. */
#ifndef CLUSTER_ADVERT
#define CLUSTER_ADVERT 3
#endif
#define ADVERT_FEATURES (CLUSTER_ADVERT & 1)
#define ADVERT_DISPLAY (CLUSTER_ADVERT & 2)

/* Independent iAP2 bridges; can be disabled at compile time. */
#ifndef CLUSTER_RGD
#define CLUSTER_RGD 1
#endif
#ifndef CLUSTER_PWR
#define CLUSTER_PWR 1
#endif

#if defined(__GNUC__)
#define CLUSTER_INTERNAL __attribute__((visibility("hidden")))
#else
#define CLUSTER_INTERNAL
#endif

#include <stddef.h>
#include <stdint.h>

#if CLUSTER_DIAG
CLUSTER_INTERNAL void dlog(const char *fmt, ...);
#else
static inline void dlog(const char *fmt, ...) {
    (void)fmt;
}
#endif
CLUSTER_INTERNAL int flag(const char *path);
CLUSTER_INTERNAL int disabled(void);
CLUSTER_INTERNAL int64_t monotonic_ms(void);
CLUSTER_INTERNAL void *next_sym(const char *name);
CLUSTER_INTERNAL void *next_hook(const char *name, uintptr_t self);
CLUSTER_INTERNAL void *cluster_default_sym(const char *name);

CLUSTER_INTERNAL void cluster_iap2_cancel(void);
CLUSTER_INTERNAL int au_ok(const uint8_t *p, uint32_t n, int nal_len, int *has_idr);
CLUSTER_INTERNAL int avcc_parse(const uint8_t *c, uint32_t n, int *w, int *h);

#endif
