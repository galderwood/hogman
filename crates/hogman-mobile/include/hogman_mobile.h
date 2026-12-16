#ifndef HOGMAN_MOBILE_H
#define HOGMAN_MOBILE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Status & Error Codes
 * ============================================================================ */

#define HOGMAN_OK                    0
#define HOGMAN_ERR_INVALID_ARG      -1
#define HOGMAN_ERR_INVALID_UTF8     -2
#define HOGMAN_ERR_INVALID_JSON     -3
#define HOGMAN_ERR_NOT_FOUND        -4
#define HOGMAN_ERR_ALREADY_EXISTS   -5
#define HOGMAN_ERR_QUARANTINED      -6
#define HOGMAN_ERR_BIND_FAILED      -7
#define HOGMAN_ERR_TRANSPORT        -8
#define HOGMAN_ERR_AUTHORITY        -9
#define HOGMAN_ERR_INTERNAL         -10
#define HOGMAN_ERR_PANIC            -99

/* ============================================================================
 * Foreground Resume Bitmask Flags (`hogman_mobile_on_foreground`)
 * ============================================================================ */

/**
 * Set when at least one active scope could not reclaim its previous loopback
 * port and moved to a fresh ephemeral port. The caller MUST query updated
 * ports (`hogman_mobile_get_scope_port` or `HOGMAN_EVENT_SCOPE_PORT_CHANGED`)
 * and recreate the affected WKWebView / Android WebView instances.
 */
#define HOGMAN_FOREGROUND_ANY_RECREATE_REQUIRED 0x01u

/**
 * Set when one or more scopes are active and every active scope successfully
 * rebound its exact previous loopback port (existing WebViews stay alive).
 */
#define HOGMAN_FOREGROUND_ALL_SAME_PORT         0x02u

/* ============================================================================
 * Lifecycle & Quarantine Event Kinds (`HogmanEventCallback`)
 * ============================================================================ */

typedef enum HogmanEventKind {
    HOGMAN_EVENT_SCOPE_STARTED       = 1,
    HOGMAN_EVENT_SCOPE_STOPPED       = 2,
    HOGMAN_EVENT_FOREGROUND_RESUMED  = 3,
    HOGMAN_EVENT_SCOPE_PORT_CHANGED  = 4,
    HOGMAN_EVENT_SCOPE_QUARANTINED   = 5,
    HOGMAN_EVENT_PEN_SWITCHED        = 6,
} HogmanEventKind;

/**
 * Opaque handle owning the Hogman V2 VPN-free mobile runtime (capped Tokio
 * worker pool, lazy per-active-pen iroh endpoints, and per-(pen_id, subpen_id)
 * loopback blind CONNECT SNI-pinning proxy listeners).
 */
typedef struct HogmanMobileHandle HogmanMobileHandle;

/**
 * Native event callback invoked on lifecycle, foreground re-bind, pen switch,
 * and quarantine/kick transitions.
 *
 * Threading & lifetime contract:
 * - Synchronous lifecycle events are invoked on the calling thread after the
 *   internal async transition completes; background revocation events are
 *   invoked on a dedicated non-Tokio dispatcher thread. Callbacks MAY safely
 *   invoke `hogman_mobile_*` APIs re-entrantly without triggering runtime panics.
 * - `scope_id` and `payload_json` are borrowed null-terminated UTF-8 strings
 *   valid ONLY for the duration of the callback call; copy them if needed.
 * - `hogman_mobile_register_event_cb(handle, NULL, NULL)` and
 *   `hogman_mobile_destroy(handle)` block until all in-flight invocations of
 *   the previous callback have returned, guaranteeing safe `user_data` cleanup.
 * - Callback implementations MUST be thread-safe, MUST NOT unwind across C,
 *   and SHOULD dispatch UI/WebView teardown work onto the main/UI thread.
 */
typedef void (*HogmanEventCallback)(
    int32_t event_kind,
    const char *scope_id,
    const char *payload_json,
    void *user_data
);

/* ============================================================================
 * Version Symbols
 * ============================================================================ */

/** Returns the Hogman V2 wire/authority protocol version (`2`). */
uint16_t hogman_v2_protocol_version(void);

/**
 * Returns a static null-terminated UTF-8 crate semantic version string.
 * Do NOT pass this pointer to `hogman_mobile_free_string`.
 */
const char *hogman_v2_version(void);

/* ============================================================================
 * Runtime Lifecycle
 * ============================================================================ */

/**
 * Creates a new Hogman V2 mobile runtime handle.
 *
 * - `config_json`: Optional null-terminated JSON object, e.g.
 *   `{"worker_threads": 2}` (valid range `2..=4`). Pass `NULL` for the default
 *   low-memory 2-worker profile.
 * - `out_err_buf`: Optional caller-allocated buffer for UTF-8 error details
 *   (may be `NULL`). Always null-terminated when `out_err_len > 0`.
 * - `out_err_len`: Capacity of `out_err_buf` in bytes (0 if unused).
 *
 * Returns a non-null handle on success (owned by the caller; release via
 * `hogman_mobile_destroy`), or `NULL` on failure.
 */
HogmanMobileHandle *hogman_mobile_create(
    const char *config_json,
    char *out_err_buf,
    size_t out_err_len
);

/**
 * Shuts down all active loopback listeners and per-pen endpoints and frees
 * `handle`. Safe no-op when `handle` is `NULL`.
 */
void hogman_mobile_destroy(HogmanMobileHandle *handle);

/* ============================================================================
 * Scope & Proxy Management
 * ============================================================================ */

/**
 * Starts a per-`(pen_id, subpen_id)` loopback blind `CONNECT` proxy listener
 * (`127.0.0.1:<port>`) and lazily activates the pen's `iroh` endpoint.
 *
 * - `handle`: Non-null runtime handle.
 * - `json_config`: Required UTF-8 JSON `ScopeStartConfig`.
 * - `out_port`: Non-null pointer receiving the bound loopback TCP port.
 * - `out_err_buf` / `out_err_len`: Optional error output buffer.
 *
 * Returns `HOGMAN_OK` (0) on success or a negative `HOGMAN_ERR_*` code.
 */
int32_t hogman_mobile_start_scope(
    HogmanMobileHandle *handle,
    const char *json_config,
    uint16_t *out_port,
    char *out_err_buf,
    size_t out_err_len
);

/**
 * Stops an active scope, awaits complete loopback socket closure, and lazily
 * deactivates the pen's `iroh` endpoint if no other scopes remain on that pen.
 */
int32_t hogman_mobile_stop_scope(
    HogmanMobileHandle *handle,
    const char *scope_id
);

/**
 * Gracefully releases active loopback sockets when entering background (e.g.,
 * iOS `sceneDidEnterBackground`) while remembering each scope's port for
 * same-port foreground resume.
 */
int32_t hogman_mobile_on_background(HogmanMobileHandle *handle);

/**
 * Handles foreground resume (e.g., iOS `sceneWillEnterForeground`):
 * - Attempts to re-bind each active scope on its exact previous loopback port
 *   first so `WKWebView`'s `NetworkProcess` pool recovers transparently.
 * - Falls back to a fresh ephemeral port if the previous port is unclaimable
 *   and sets `HOGMAN_FOREGROUND_ANY_RECREATE_REQUIRED` in `*out_recreate_flags`
 *   (and emits `HOGMAN_EVENT_SCOPE_PORT_CHANGED`).
 * - Triggers `iroh` `network_change()` across all active pen endpoints.
 *
 * `out_recreate_flags` may be `NULL` if the caller relies solely on callbacks.
 */
int32_t hogman_mobile_on_foreground(
    HogmanMobileHandle *handle,
    uint32_t *out_recreate_flags
);

/**
 * Android serialized pen-switch helper (`MULTI_PROFILE` +
 * `PROXY_OVERRIDE_REVERSE_BYPASS`):
 * - Stops `from_scope_id` (or all other active scopes if `from_scope_id` is
 *   `NULL`), awaiting full loopback port & endpoint teardown.
 * - Only AFTER Pen A's port is closed, starts the target scope from
 *   `to_json_config` and writes Pen B's loopback port to `*out_port`.
 */
int32_t hogman_mobile_switch_active_pen(
    HogmanMobileHandle *handle,
    const char *from_scope_id,
    const char *to_json_config,
    uint16_t *out_port,
    char *out_err_buf,
    size_t out_err_len
);

/**
 * Transitions `scope_id` into Quarantined state upon remote kick
 * (`RevokeDevice(self)`) or Sub-Pen kick (`SubPenRemoveMember`):
 * - Immediately tears down affected loopback listener(s) and active tunnels.
 * - Explicitly zeroizes in-memory `GMK`.
 * - Fires `HOGMAN_EVENT_SCOPE_QUARANTINED` so Swift/Kotlin destroys live
 *   WebViews and purges `WKWebsiteDataStore` / `Profile` caches.
 * - Preserves the pen identity keypair and `pk_recovery` pin until explicit
 *   user deletion via `hogman_mobile_delete_pen_identity`.
 */
int32_t hogman_mobile_quarantine_scope(
    HogmanMobileHandle *handle,
    const char *scope_id
);

/**
 * Transitions an entire pen (identified by its 64-character hex `GroupID`)
 * into Quarantined state, even when no root-pen scope is active or only
 * Sub-Pen scopes are running:
 * - Immediately tears down all active loopback listeners for the pen and its
 *   Sub-Pen scopes and shuts down the pen's `iroh` endpoint.
 * - Explicitly zeroizes in-memory pen and scope `GMK`s.
 * - Fires `HOGMAN_EVENT_SCOPE_QUARANTINED` so Swift/Kotlin destroys live
 *   WebViews and purges `WKWebsiteDataStore` / `Profile` caches.
 * - Preserves the pen identity keypair and `pk_recovery` pin until explicit
 *   user deletion via `hogman_mobile_delete_pen_identity`.
 *
 * - `handle`: Non-null runtime handle.
 * - `pen_id_hex`: Required 64-character hex encoding of the 32-byte pen `GroupID`.
 * - `out_err_buf` / `out_err_len`: Optional error output buffer.
 *
 * Returns `HOGMAN_OK` (0) on success or a negative `HOGMAN_ERR_*` code.
 */
int32_t hogman_mobile_quarantine_pen(
    HogmanMobileHandle *handle,
    const char *pen_id_hex,
    char *out_err_buf,
    size_t out_err_len
);

/**
 * Registers (or unregisters when `cb == NULL`) the event callback for `handle`.
 * Blocks until all in-flight invocations of any previously registered callback
 * have completely returned before returning to the caller.
 */
int32_t hogman_mobile_register_event_cb(
    HogmanMobileHandle *handle,
    HogmanEventCallback cb,
    void *user_data
);

/**
 * Reads the currently bound loopback TCP port for an active non-quarantined
 * `scope_id` into `*out_port`.
 */
int32_t hogman_mobile_get_scope_port(
    HogmanMobileHandle *handle,
    const char *scope_id,
    uint16_t *out_port
);

/**
 * Returns a heap-allocated null-terminated JSON snapshot of active/quarantined
 * scopes and preserved pen identity public metadata (zero secret material).
 *
 * Caller MUST free the returned pointer with `hogman_mobile_free_string`.
 * Returns `NULL` if `handle` is `NULL` or serialization fails.
 */
char *hogman_mobile_snapshot_json(HogmanMobileHandle *handle);

/**
 * Explicitly deletes a pen's preserved identity keypair and `pk_recovery` pin.
 * Call ONLY when the user explicitly removes the pen (never on automatic
 * remote-kick quarantine).
 *
 * `pen_id_hex`: 64-character hex encoding of the 32-byte pen `GroupID`.
 */
int32_t hogman_mobile_delete_pen_identity(
    HogmanMobileHandle *handle,
    const char *pen_id_hex
);

/**
 * Frees a heap-allocated string returned by a `hogman_mobile_*` API (such as
 * `hogman_mobile_snapshot_json`). Safe no-op when `ptr` is `NULL`.
 */
void hogman_mobile_free_string(char *ptr);

#ifdef __cplusplus
}
#endif

#endif /* HOGMAN_MOBILE_H */
