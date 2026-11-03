#ifndef PIDGEIOT_PIGEON_INTERNAL_H_
#define PIDGEIOT_PIGEON_INTERNAL_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <zephyr/kernel.h>
#include <zephyr/sys/util.h>

#include <pigeon.h>

#include "pigeon_http_status.h"

/*
 * Implemented in pigeon_core.c. Serializes TLS handshakes across every
 * transport module -- see the mutex's own comment there for why the modem
 * requires that and why it cannot be per-module.
 *
 * Take it around a connect that performs a handshake, and around any
 * module-global state a transport shares between its own callers. Do NOT
 * hold it across a whole multi-request transfer: several concurrent sessions
 * are permitted, and holding it there would serialize a FOTA download
 * against shadow polling.
 *
 * Foreground callers pass K_FOREVER. Background ones -- anything on the
 * system workqueue, or a worker with its own retry schedule -- should pass
 * a bounded timeout and treat a non-zero return as "try again later";
 * stalling a shared workqueue on a sick link is worse than skipping the
 * attempt. Returns 0 when acquired, negative otherwise.
 */
int pigeon_transport_lock(k_timeout_t timeout);
void pigeon_transport_unlock(void);

/*
 * Per-slot caps (buffer sizes, including the NUL) on one pending telemetry
 * key/value in pigeon_core.c's batched store, kept here so the body-size
 * math below (shared with the transports) can see them.
 */
#define PIGEON_TELEMETRY_KEY_MAX 32
#define PIGEON_TELEMETRY_VAL_MAX 128

/*
 * Byte budget for one flat JSON telemetry body ({"k1":"v1","k2":"v2",...}),
 * built by pigeon_core.c's flush and consumed whole by the transports
 * (pigeon_coap.c sizes its frame buffers off it; pigeon_ws.c sizes its
 * telemetry-frame wrapper off it; HTTPS streams from the caller's pointer
 * and needs no matching buffer). Sized so a full batch of
 * CONFIG_PIGEON_TELEMETRY_MAX_KEYS max-length key/values that need no JSON
 * escaping always fits in ONE body -- the overwhelmingly normal case,
 * telemetry being numbers/short strings -- with a floor guaranteeing even a
 * single pathological worst-case slot (every byte escaping to \u00XX, 6x
 * growth -- see pigeon_json_escape()) still fits an empty body, so no
 * individual key/value can ever become permanently unflushable. A batch
 * that IS escape-heavy simply splits across consecutive reports (see
 * pigeon_telemetry_flush() in pigeon.h) rather than ever truncating.
 *
 * Per-slot arithmetic: "key":"value", = key + val + 7 syntax bytes (worst
 * case, counting a separating comma); +3 covers the two braces and the NUL.
 */
#define PIGEON_TELEMETRY_SLOT_MAX \
  ((PIGEON_TELEMETRY_KEY_MAX - 1) + (PIGEON_TELEMETRY_VAL_MAX - 1) + 7)
#define PIGEON_TELEMETRY_ESC_SLOT_MAX \
  (6 * (PIGEON_TELEMETRY_KEY_MAX - 1) + 6 * (PIGEON_TELEMETRY_VAL_MAX - 1) + 7)
#define PIGEON_TELEMETRY_BODY_MAX                                       \
  MAX(CONFIG_PIGEON_TELEMETRY_MAX_KEYS * PIGEON_TELEMETRY_SLOT_MAX + 3, \
      PIGEON_TELEMETRY_ESC_SLOT_MAX + 3)

/*
 * Populated by pigeon_init() from config->connector.coap. Both fields stay
 * NULL if the active connector isn't PIGEON_CONNECTOR_COAP, or if the app
 * didn't supply PSK credentials for it. Lets pigeon_coap.c reach pigeon_init()'s
 * runtime config without pigeon_core.c's static state becoming public API.
 */
const struct pigeon_coap_config *pigeon_active_coap_config(void);

/*
 * pigeon_init()'s device_id, i.e. the pigeon's own id. Only the MQTT
 * connector reads it (as its CONNECT client id and username); everywhere
 * else the identity rides the endpoint URL or the PSK identity and this is
 * a log line. NULL before pigeon_init().
 */
const char *pigeon_active_device_id(void);

/*
 * The MQTT connector's equivalent of the accessor above, populated by
 * pigeon_init() from config->connector.mqtt. Both fields stay NULL if the
 * active connector isn't PIGEON_CONNECTOR_MQTT, or on a certificate build,
 * where the CONNECT password authenticates instead of a PSK.
 */
const struct pigeon_mqtt_config *pigeon_active_mqtt_config(void);

#if defined(CONFIG_PIGEON_CONNECTOR_MQTT)
/*
 * Implemented by pigeon_mqtt.c. Registers the PSK credentials from
 * pigeon_init()'s config under CONFIG_PIGEON_MQTT_SEC_TAG, if the app
 * supplied any (no-op otherwise, or when already registered). Called by the
 * connector before its first connect; on CONFIG_MODEM_KEY_MGMT builds also
 * called eagerly from pigeon_init(), because the modem's credential store
 * only accepts writes while the modem is offline.
 */
int pigeon_mqtt_register_psk(void);
#endif

#if defined(CONFIG_PIGEON_FOTA)
/* Implemented by pigeon_fota.c: true while pigeon_fota_apply() runs. */
bool pigeon_fota_download_running(void);
#endif

/* Implemented by pigeon_https.c; called by pigeon_init() on an HTTPS connector build. Returns 0
 * when endpoint's scheme is exactly https://, else logs the scheme it found and returns -EINVAL. */
int pigeon_https_check_scheme(const char *endpoint);

#if defined(CONFIG_PIGEON_CONNECTOR_NIDD)
/* Implemented by pigeon_nidd.c; called by pigeon_init() because the PDP context can only be
 * configured before the attach. */
int pigeon_nidd_configure(void);
#endif

/*
 * Escapes '"' and '\', plus every RFC 8259 sec 7 control character
 * (0x00-0x1F), so an arbitrary caller string (a shadow telemetry key/val,
 * see pigeon_set_shadow_param()) can't break out of the JSON string it's
 * embedded in, or otherwise produce invalid JSON. Truncates rather than
 * overflows if out is too small. Implemented once in pigeon_core.c and
 * shared by pigeon_https.c and pigeon_coap.c rather than each keeping its
 * own identical copy -- pigeon_ws.c would otherwise have needed a third.
 */
size_t pigeon_json_escape(const char *in, char *out, size_t out_len);

/*
 * Implemented by the connector compiled in (pigeon_https.c, pigeon_coap.c,
 * pigeon_mqtt.c or pigeon_nidd.c). Sends one already-built flat JSON
 * telemetry object (every pending key/value, escaped and framed by pigeon_core.c's
 * pigeon_telemetry_flush() -- at most PIGEON_TELEMETRY_BODY_MAX bytes
 * including the NUL) to the platform: POST <endpoint>/telemetry, matching
 * dovecote's report_telemetry_device (latest-value-per-key upsert of every
 * key in the body).
 *
 * Under CONFIG_PIGEON_TELEMETRY_BATCH the body is the batched form
 * ({"reports":[...]}, built by pigeon_telemetry_batch_build()) instead, and
 * is bounded by PIGEON_TELEMETRY_BATCH_BODY_MAX; the route accepts both
 * shapes and tells them apart by shape alone, so this hook needs no mode of
 * its own.
 *
 * res is optional (NULL is fine) and reports what the server actually said,
 * same convention as pigeon_transport_download_firmware() below: it is what
 * lets a caller tell a paced request (429, returned as -EAGAIN with any
 * Retry-After in res->retry_after_sec) from a batch the platform refuses on
 * its own merits (400/413, which no amount of retrying will fix) from a
 * link that is merely down. The CoAP implementation zeroes it -- CoAP
 * response codes are not HTTP statuses, and nothing on that transport
 * consumes it.
 */
int pigeon_transport_report_telemetry(
    const char *body, size_t body_len, struct pigeon_http_result *res
);

/*
 * Implemented by the HTTPS, CoAP and MQTT connectors; a NIDD build drains
 * its records through pigeon_log_take() below instead. POSTs a raw binary
 * chunk of accumulated Zephyr dictionary-mode log records to <endpoint>/logs,
 * device-authenticated the same way. Called only from
 * pigeon_log_backend.c's flush work handler, never from application code.
 *
 * The chunk is bounded by CONFIG_PIGEON_LOG_UPLOAD_BUF_SIZE, which may
 * exceed what a single message can carry: pigeon_https.c streams it as one
 * request body, pigeon_coap.c splits it into an RFC 7959 Block1 sequence.
 *
 * Uniquely among these hooks it runs on the system workqueue rather than
 * the app's own thread, so every implementation waits for the shared
 * transport lock with a bound instead of K_FOREVER and return -EBUSY rather
 * than stalling every other system work item behind a sick link. The caller
 * reports -EBUSY distinctly from a failed send, and drops the batch either
 * way.
 */
int pigeon_transport_upload_logs(const uint8_t *data, size_t len);

#if defined(CONFIG_PIGEON_CONNECTOR_NIDD) && defined(CONFIG_PIGEON_LOG_UPLOAD)
/*
 * The most record bytes one NIDD LOG frame carries: the type byte, an 11-byte send sequence, the
 * encoding byte and COBS's worst case of these (1255 + 4 + 1) make the modem's 1273. A record
 * larger than this is dropped and counted.
 */
#define PIGEON_NIDD_LOG_RECORDS_MAX 1255

/*
 * Implemented by pigeon_log_backend.c on a NIDD build, which uploads nothing itself: moves whole
 * dictionary records, oldest first, into out until the next would not fit in room, and logs what
 * the full ring dropped since the last call. Returns the bytes written. Called only from
 * pigeon_nidd.c, under its lock, so there is one consumer.
 */
size_t pigeon_log_take(uint8_t *out, size_t room);
#endif

#if defined(CONFIG_PIGEON_FOTA)
/*
 * Implemented by pigeon_https.c, or by pigeon_nidd.c under
 * CONFIG_PIGEON_FOTA_TRANSPORT_NIDD (see the note after this one). On HTTPS,
 * whichever connector carries the shadow (HTTPS, MQTT, CoAP, or NIDD over its
 * IP PDN), it issues a device-authed HTTP Range GET against <endpoint>/firmware for
 * [offset, offset+buf_len) and copies whatever body bytes come back into
 * buf. *out_len is set to the number of bytes actually written to buf
 * (may be less than buf_len, e.g. on the final chunk). *out_total is set
 * from the response's Content-Range total field when present, 0
 * otherwise -- callers should treat 0 as "server didn't confirm a total
 * this response", not "total is zero".
 *
 * res is optional (NULL is fine) and reports what the server actually
 * said: the HTTP status and any Retry-After delay, whether the call
 * succeeded or not. It is what lets the caller tell a rate-limited chunk
 * apart from a broken one.
 *
 * Returns 0 on success, or a negative errno. -EAGAIN specifically means
 * the server rate-limited this chunk (HTTP 429) and the transfer should be
 * paced, not abandoned.
 * Called only from pigeon_fota_apply() (pigeon_fota.c).
 *
 * On HTTPS the connection stays open after a chunk for the next one, and is
 * opened again, resuming at the requested offset, when the server has closed it.
 */
int pigeon_transport_download_firmware(
    size_t offset, uint8_t *buf, size_t buf_len, size_t *out_len, size_t *out_total,
    struct pigeon_http_result *res
);

#if defined(CONFIG_PIGEON_FOTA_TRANSPORT_NIDD)
/*
 * Names the image the NIDD fetch asks for, by its sha256 as 64 lowercase hex characters, which a
 * FOTA_REQ carries and the HTTPS route does not need; -EINVAL for anything else.
 * pigeon_fota_apply() calls it before its first download. The NIDD fetch fills buf exactly or
 * fails: -ETIMEDOUT when no reply came after CONFIG_PIGEON_NIDD_FOTA_SENDS requests, -ENOENT
 * when the platform answered FOTA_NONE naming this image (no such image), never -EAGAIN; res is
 * zeroed.
 */
int pigeon_transport_firmware_target(const char *sha256);
#endif

/*
 * Ends a download however it ended. On HTTPS (pigeon_https.c) it closes the connection
 * pigeon_transport_download_firmware() keeps open across chunks and logs how many connects the
 * chunks took; pigeon_fota_apply() calls it once after every download, so no connection outlives
 * one. On NIDD frames (pigeon_nidd.c) it asks for the radio release that a pull bringing a chunk
 * mid-image leaves to the next request; pigeon_fota_apply() calls it once after its download loop.
 */
void pigeon_transport_download_firmware_done(void);
#endif /* CONFIG_PIGEON_FOTA */

/*
 * Cap on a decoded shadow target_config/current_config's raw JSON byte length,
 * including the NUL, shared by every connector: the buffers that receive a
 * config escaped on the wire are sized off it in pigeon_shadow_wire.h, and
 * pigeon_shadow_wire_doc() holds the decoded text to it.
 */
#define PIGEON_HTTPS_CONFIG_MAX CONFIG_PIGEON_SHADOW_CONFIG_MAX

#if defined(CONFIG_PIGEON_WS)
/*
 * Implemented only by pigeon_ws.c. Wraps an already-built flat JSON metrics
 * object (same body pigeon_transport_report_telemetry() above takes, built
 * by pigeon_core.c's flush) as {"type":"telemetry","metrics":<metrics>} and
 * sends it as ONE frame over the open WS socket. Returns 0 on send success,
 * -ENOTCONN when the socket is down (caller falls back to the HTTPS
 * transport hook, pigeon_transport_report_telemetry() above). This is
 * fire-and-forget: the server sends no ack and swallows internal failures
 * silently -- acceptable for latest-value-per-key telemetry, NOT
 * acceptable for shadow_report, which therefore stays on HTTPS where an
 * HTTP status confirms persistence (see pigeon_telemetry_flush() in
 * pigeon_core.c for the fallback wiring).
 */
int pigeon_ws_report_telemetry(const char *metrics, size_t metrics_len);

#if defined(CONFIG_PIGEON_TELEMETRY_BATCH)
/*
 * Batched sibling of pigeon_ws_report_telemetry() above: wraps an
 * already-built reports array as {"type":"telemetry","reports":<reports>}
 * and sends it as ONE frame. Same -ENOTCONN-on-a-down-socket convention,
 * same fire-and-forget caveat -- with one consequence worth stating, since
 * batching adds a failure the flat form does not have: a frame carrying a
 * batch the platform would refuse for a cap violation is dropped
 * server-side with no reply, so over WS that refusal is invisible and the
 * readings are simply gone. The HTTPS path answers 400/413 and the caller
 * can say so. This is the existing telemetry-over-WS trade (no ack), not a
 * new one, but it is why the batch caps are enforced at build time on this
 * side rather than relied on to come back as an error.
 */
int pigeon_ws_report_telemetry_batch(const char *reports, size_t reports_len);
#endif /* CONFIG_PIGEON_TELEMETRY_BATCH */
#endif /* CONFIG_PIGEON_WS */

#if defined(CONFIG_PIGEON_SHELL)
/*
 * Implemented only by pigeon_ws.c. Builds and sends
 * {"type":"shell_output","request_id":"<id-esc>","output":"<output-esc>",
 * "exit_code":<n>,"truncated":<bool>} over the open WS socket -- same
 * "-ENOTCONN on a down socket" convention as pigeon_ws_report_telemetry()
 * above, though pigeon_shell.c's caller (the dedicated shell thread) has
 * nothing to fall back to if this fails, unlike pigeon_shadow_flush()'s
 * HTTPS fallback -- a shell reply that can't be delivered is simply lost,
 * same as any other WS send failure while reconnecting. `output` may be
 * NULL (encoded as an empty string) for a reply that never got as far as
 * capturing shell_dummy's buffer (e.g. a "device busy" or "not permitted"
 * reply). `truncated` is OR'd with this function's own internal detection
 * of the *escaped* output overflowing its own buffer -- see pigeon_ws.c
 * for why that's a second, independent truncation source from
 * pigeon_shell.c's shell_dummy-buffer-overflow check.
 */
int pigeon_ws_send_shell_output(
    const char *request_id, const char *output, int exit_code, bool truncated
);

/*
 * Implemented only by pigeon_shell.c. Called from pigeon_ws.c's inbound
 * frame dispatch (pigeon_ws_dispatch_frame()) on a "shell_cmd" frame.
 * Copies request_id/cmd into a fixed-size struct and hands it to the
 * dedicated shell execution thread via a depth-1 k_msgq -- returns
 * immediately either way, never runs shell_execute_cmd() on the caller's
 * own thread (the WS worker thread, which must stay free to keep sending
 * pings/handling reconnects -- see zephyr/Kconfig's CONFIG_PIGEON_SHELL
 * help text). If the msgq is already full (a command is still executing),
 * sends an immediate "busy" shell_output reply itself rather than queuing
 * or silently dropping the new request.
 */
void pigeon_shell_handle_cmd(const char *request_id, const char *cmd);
#endif /* CONFIG_PIGEON_SHELL */

#if defined(CONFIG_PIGEON_WATCHDOG)
/*
 * Implemented by pigeon_watchdog.c. Arms Zephyr's Task Watchdog subsystem
 * (one channel, CONFIG_PIGEON_WATCHDOG_TIMEOUT_SEC) with this board's
 * `watchdog0` hardware device as its fallback, if one exists -- see
 * zephyr/Kconfig's CONFIG_PIGEON_WATCHDOG help for the full rationale.
 * Called once from pigeon_init(). Safe to call even on a board with no
 * `watchdog0` alias (falls back to a software-only channel, logged as a
 * reduced-guarantee warning).
 */
void pigeon_watchdog_start(void);

/*
 * Implemented by pigeon_watchdog.c. Feeds the channel armed by
 * pigeon_watchdog_start(), i.e. confirms to the watchdog that this call
 * site's activity is evidence of a live, unwedged device -- see
 * zephyr/Kconfig's CONFIG_PIGEON_WATCHDOG help for exactly which call
 * sites do this (pigeon_core.c's pigeon_shadow_flush() success, and --
 * CONFIG_PIGEON_WS only -- pigeon_ws.c's pong receipt). A no-op if
 * pigeon_watchdog_start() was never called or failed to arm a channel.
 */
void pigeon_watchdog_feed(void);
#endif /* CONFIG_PIGEON_WATCHDOG */

#endif /* PIDGEIOT_PIGEON_INTERNAL_H_ */
