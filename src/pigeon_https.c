#include <errno.h>
#include <pigeon.h>
#include <string.h>
#include <strings.h>
#include <zephyr/data/json.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/net/http/client.h>
#include <zephyr/net/socket.h>
#include <zephyr/net/tls_credentials.h>

#include "pigeon_internal.h"
#include "pigeon_shadow_wire.h"
#include "pigeon_token.h"

#if defined(CONFIG_PIGEON_COAP_HTTPS_SHADOW)
#include "pigeon_coap_internal.h"
#endif

LOG_MODULE_DECLARE(pigeon, CONFIG_PIGEON_LOG_LEVEL);

#define PIGEON_HTTPS_HOST_MAX 128
#define PIGEON_HTTPS_PATH_MAX 128
/* Sizes both the HTTP parser scratch buffer and the accumulated-body buffer
 * below: a shadow GET body is by far the largest thing either ever holds
 * (PIGEON_SHADOW_DOC_MAX, pigeon_shadow_wire.h). */
#define PIGEON_HTTPS_RECV_BUF_LEN PIGEON_SHADOW_DOC_MAX
#define PIGEON_HTTPS_AUTH_HEADER_MAX 384

/*
 * Which endpoint this module's requests are aimed at.
 *
 * Normally the connector's own: CONFIG_PIGEON_ENDPOINT is an
 * https://host/device/pigeons/<id> base and every operation hangs a leaf off
 * it. On a CONFIG_PIGEON_CONNECTOR_MQTT, _NIDD or _COAP build this file is
 * compiled for the FOTA image fetch, and on CoAP for
 * CONFIG_PIGEON_COAP_HTTPS_SHADOW -- the fetch stays on HTTPS because a
 * megabyte-scale image has no business on an MQTT session, a NIDD frame or a
 * run of DTLS blocks and the platform already serves it Range-chunked -- and
 * there CONFIG_PIGEON_ENDPOINT names the broker, the Non-IP APN or the CoAP
 * terminator, none of which serves firmware. So those
 * builds point this at its own symbol instead, and the mismatch cannot happen
 * silently: the two are different strings with different Kconfig help.
 */
#define PIGEON_HTTPS_SCHEME "https"

#if defined(CONFIG_PIGEON_CONNECTOR_HTTPS)
#define PIGEON_HTTPS_ENDPOINT        CONFIG_PIGEON_ENDPOINT
#define PIGEON_HTTPS_ENDPOINT_SYMBOL "CONFIG_PIGEON_ENDPOINT"
#define PIGEON_HTTPS_ENDPOINT_USER   "the HTTPS connector"

/* Another connector's endpoint would dial 443 and fail as an unreachable host, so a literal one is
 * a build error where the compiler folds the comparison (GCC and Clang), and
 * pigeon_https_check_scheme() refuses it at pigeon_init() elsewhere. An empty endpoint is an
 * unprovisioned build and stays legal. */
#if defined(__GNUC__)
BUILD_ASSERT(
    sizeof(CONFIG_PIGEON_ENDPOINT) == 1 ||
        __builtin_strncmp(
            CONFIG_PIGEON_ENDPOINT, PIGEON_HTTPS_SCHEME "://", sizeof(PIGEON_HTTPS_SCHEME "://") - 1
        ) == 0,
    "CONFIG_PIGEON_ENDPOINT must start with https:// on an HTTPS connector build"
);
#endif
#else
#define PIGEON_HTTPS_ENDPOINT        CONFIG_PIGEON_FOTA_HTTPS_ENDPOINT
#define PIGEON_HTTPS_ENDPOINT_SYMBOL "CONFIG_PIGEON_FOTA_HTTPS_ENDPOINT"
#define PIGEON_HTTPS_ENDPOINT_USER   "the HTTPS image fetch"

/* Both halves of a firmware fetch have to be there for one to work at all,
 * and neither can be checked at run time without having already committed a
 * device to a download it cannot finish. A Kconfig string is a literal, so
 * "was it set" is a compile-time question. */
BUILD_ASSERT(
    sizeof(CONFIG_PIGEON_FOTA_HTTPS_ENDPOINT) > 1,
    "CONFIG_PIGEON_FOTA_HTTPS_ENDPOINT must name this pigeon's https:// device base on an "
    "MQTT, NIDD or CoAP build: CONFIG_PIGEON_ENDPOINT names the broker, the APN or the CoAP "
    "terminator, not a firmware host"
);
/* The fetch dials TLS on 443 whatever the scheme says, so a coaps:// base copied from the
 * connector's own endpoint would fail only at download time. Checked where the compiler folds
 * the comparison (GCC and Clang). */
#if defined(__GNUC__)
BUILD_ASSERT(
    __builtin_strncmp(CONFIG_PIGEON_FOTA_HTTPS_ENDPOINT, "https://", sizeof("https://") - 1) == 0,
    "CONFIG_PIGEON_FOTA_HTTPS_ENDPOINT must start with https://"
);
#endif
BUILD_ASSERT(
    sizeof(CONFIG_PIGEON_TOKEN) > 1,
    "CONFIG_PIGEON_TOKEN must be set for FOTA on an MQTT, NIDD or CoAP build: the image fetch "
    "is an ordinary device-authenticated HTTPS request, even when the connector itself carries "
    "no token"
);

#if defined(CONFIG_PIGEON_CONNECTOR_COAP)
/* The CoAP connector writes its PSK at its own tag, and a PSK beside a CA makes the nRF91 modem
 * offer PSK suites on that tag's TLS sockets: every image fetch then fails to connect. */
BUILD_ASSERT(
    CONFIG_PIGEON_HTTPS_SEC_TAG != CONFIG_PIGEON_COAP_SEC_TAG,
    "CONFIG_PIGEON_HTTPS_SEC_TAG must differ from CONFIG_PIGEON_COAP_SEC_TAG on a CoAP build "
    "with FOTA: the firmware host's CA cannot share a tag with the connector's PSK"
);
#endif
#endif

/* This module's requests run under the shared transport lock
 * (pigeon_transport_lock(), pigeon_core.c) rather than a lock of their own,
 * because it has two jobs here and they need the same mutex.
 *
 * The first is this module's own state -- the lazily-parsed host/path, the
 * HTTP parser's scratch buffer, the accumulated body and its length, the
 * decoded shadow. All of it is module-global and was shared with no lock at
 * all across two genuinely concurrent callers: the log backend uploads from
 * the system workqueue (cooperative, higher priority than any pigeon
 * thread) while the poller thread fetches and reports the shadow. The
 * workqueue preempting the poller mid-request left the poller parsing a
 * body some other request had overwritten, or a body length belonging to
 * neither.
 *
 * The second is the modem's one-handshake-at-a-time limit, which is not
 * this module's alone to enforce: pigeon_ws.c opens its own TLS socket to
 * the same host with the same sec_tag, so a lock private to this file
 * would leave a WS reconnect free to handshake underneath an HTTPS
 * request.
 *
 * Held for one request at a time, never across a multi-chunk download, so a
 * FOTA transfer still interleaves with shadow polling. The image fetch keeps
 * its connection open between chunks, outside the lock: an established
 * socket is not a handshake, and only the lock's holder touches its fd. */

/* How long the log-upload path waits for the lock before giving up on a
 * batch. Bounded rather than K_FOREVER because it runs on the system
 * workqueue: a request that stalls out its full 10s timeout must not hold
 * every other system work item behind it for that long. Comfortably longer
 * than a healthy request, so contention normally just delays a flush
 * instead of dropping one -- and a wait this long only happens when the
 * link is already sick, which is exactly when a lost log batch matters
 * least. The handler already occupies the workqueue for the upload itself,
 * so this bound keeps total occupancy in the same range as before. */
#define PIGEON_HTTPS_LOG_LOCK_TIMEOUT_MS 3000

/* Parsed once (lazily, on first use) from CONFIG_PIGEON_ENDPOINT, e.g.
 * "https://api.pidgeiot.com/device/pigeons/<id>" -> host + path, since
 * http_client_req() wants them separately. */
static char pigeon_https_host[PIGEON_HTTPS_HOST_MAX];
static char pigeon_https_path[PIGEON_HTTPS_PATH_MAX];
static bool pigeon_https_endpoint_parsed;

#if defined(CONFIG_PIGEON_CONNECTOR_HTTPS)
/* The connector proper: the three device-facing operations and the shadow
 * decode behind them. Compiled out when this file is built for another
 * connector's FOTA download (see the endpoint note at the top), where that
 * connector defines these same hooks. */
static uint8_t pigeon_https_recv_buf[PIGEON_HTTPS_RECV_BUF_LEN];

/* A shadow GET's response body, or a shadow report's request body. */
static char pigeon_https_body[PIGEON_HTTPS_RECV_BUF_LEN];

/* Decoded into here, so the pointers pigeon_shadow_get() hands out stay valid until the next
 * call, as pigeon.h documents. */
static struct pigeon_shadow_wire pigeon_https_shadow;
#endif /* CONFIG_PIGEON_CONNECTOR_HTTPS */

int pigeon_https_check_scheme(const char *endpoint) {
  const char *scheme_end = strstr(endpoint, "://");

  if (!scheme_end) {
    LOG_ERR(PIGEON_HTTPS_ENDPOINT_SYMBOL " missing scheme: %s", endpoint);
    return -EINVAL;
  }

  size_t scheme_len = (size_t)(scheme_end - endpoint);

  if (scheme_len != strlen(PIGEON_HTTPS_SCHEME) ||
      strncmp(endpoint, PIGEON_HTTPS_SCHEME, scheme_len) != 0) {
    /* The whole endpoint, not "%.*s" of the scheme: the dictionary log decoder does not consume a
     * "*" precision's argument, so it would read the precision as the string. */
    LOG_ERR(
        PIGEON_HTTPS_ENDPOINT_SYMBOL " scheme mismatch: " PIGEON_HTTPS_ENDPOINT_USER
        " speaks " PIGEON_HTTPS_SCHEME ":// only, got %s",
        endpoint
    );
    return -EINVAL;
  }

  return 0;
}

/* Splits the endpoint above ("https://host[:port]/path...") into
 * pigeon_https_host / pigeon_https_path once. */
static int pigeon_https_parse_endpoint(void) {
  if (pigeon_https_endpoint_parsed) {
    return 0;
  }

  const char *endpoint = PIGEON_HTTPS_ENDPOINT;
  int err = pigeon_https_check_scheme(endpoint);

  if (err) {
    return err;
  }

  const char *host_start = endpoint + sizeof(PIGEON_HTTPS_SCHEME "://") - 1;
  const char *path_start = strchr(host_start, '/');
  size_t host_len = path_start ? (size_t)(path_start - host_start) : strlen(host_start);

  if (host_len == 0 || host_len >= sizeof(pigeon_https_host)) {
    LOG_ERR(PIGEON_HTTPS_ENDPOINT_SYMBOL " host empty or too long");
    return -EINVAL;
  }

  memcpy(pigeon_https_host, host_start, host_len);
  pigeon_https_host[host_len] = '\0';

  if (path_start) {
    if (strlen(path_start) >= sizeof(pigeon_https_path)) {
      LOG_ERR(PIGEON_HTTPS_ENDPOINT_SYMBOL " path too long");
      return -EINVAL;
    }
    strcpy(pigeon_https_path, path_start);
  } else {
    pigeon_https_path[0] = '\0';
  }

  pigeon_https_endpoint_parsed = true;

  return 0;
}

/* session_cache asks the TLS stack to keep the session for a later connect to resume, which
 * shortens the reconnects a kept image connection still needs. */
static int pigeon_https_connect(bool session_cache) {
  /* AF_UNSPEC, not AF_INET: a hard-coded v4 hint fails the resolve outright
   * on an IPv6-only cellular PDN, which hands back only AAAA records for
   * this host -- every request -EHOSTUNREACH, no fallback. Below,
   * each candidate the resolver returns (in its own ranked order, RFC
   * 6724) gets a real connect attempt; the loop moves on to the next one
   * on any failure instead of giving up on the first. */
  struct zsock_addrinfo hints = {
      .ai_family = AF_UNSPEC,
      .ai_socktype = SOCK_STREAM,
  };
  struct zsock_addrinfo *addr_list;

  int err = zsock_getaddrinfo(pigeon_https_host, "443", &hints, &addr_list);

  if (err) {
    /* DNS_EAI_SYSTEM carries its cause in errno, which the code alone does not name. */
    if (err == DNS_EAI_SYSTEM) {
      LOG_ERR("Failed to resolve %s: %d, errno %d", pigeon_https_host, err, errno);
    } else {
      LOG_ERR("Failed to resolve %s: %d", pigeon_https_host, err);
    }
    return -EHOSTUNREACH;
  }

  /* SOCK_NATIVE_TLS (NCS-only, see CONFIG_PIGEON_HTTPS_NATIVE_TLS's help):
   * TLS in Zephyr's own mbedTLS over an offloaded TCP socket, for boards
   * whose CA cert lives in the native credential store, not the modem's.
   * Family-independent, so computed once rather than per candidate. */
  int sock_type = SOCK_STREAM;

#if defined(CONFIG_PIGEON_HTTPS_NATIVE_TLS)
  sock_type |= SOCK_NATIVE_TLS;
#endif

  int sock = -1;
  int last_errno = EHOSTUNREACH;

  for (struct zsock_addrinfo *res = addr_list; res; res = res->ai_next) {
    sock = zsock_socket(res->ai_family, sock_type, IPPROTO_TLS_1_2);

    if (sock < 0) {
      LOG_WRN("Failed to create TLS socket (family %d): %d", res->ai_family, -errno);
      last_errno = errno;
      continue;
    }

    sec_tag_t sec_tag_list[] = {CONFIG_PIGEON_HTTPS_SEC_TAG};

    err = zsock_setsockopt(sock, SOL_TLS, TLS_SEC_TAG_LIST, sec_tag_list, sizeof(sec_tag_list));
    if (err) {
      LOG_ERR("Failed to set TLS sec_tag %d: %d", CONFIG_PIGEON_HTTPS_SEC_TAG, -errno);
      last_errno = errno;
      zsock_close(sock);
      sock = -1;
      continue;
    }

    err = zsock_setsockopt(
        sock, SOL_TLS, TLS_HOSTNAME, pigeon_https_host, strlen(pigeon_https_host)
    );
    if (err) {
      LOG_ERR("Failed to set TLS hostname: %d", -errno);
      last_errno = errno;
      zsock_close(sock);
      sock = -1;
      continue;
    }

    if (session_cache) {
      int cache = TLS_SESSION_CACHE_ENABLED;

      /* Resumption only saves time, and a peer may refuse it anyway, so a stack without it
       * still connects. */
      if (zsock_setsockopt(sock, SOL_TLS, TLS_SESSION_CACHE, &cache, sizeof(cache))) {
        LOG_WRN("TLS session cache refused: %d", -errno);
      }
    }

    err = zsock_connect(sock, res->ai_addr, res->ai_addrlen);
    if (err) {
      LOG_WRN(
          "Failed to connect to %s (family %d): %d, trying next address", pigeon_https_host,
          res->ai_family, -errno
      );
      last_errno = errno;
      zsock_close(sock);
      sock = -1;
      continue;
    }

    break;
  }

  zsock_freeaddrinfo(addr_list);

  if (sock < 0) {
    LOG_ERR(
        "Failed to connect to %s on every resolved address: %d", pigeon_https_host, last_errno
    );
    return -last_errno;
  }

  return sock;
}

#if defined(CONFIG_PIGEON_CONNECTOR_HTTPS) || defined(CONFIG_PIGEON_COAP_HTTPS_SHADOW)
/* The shadow GET and report, shared by the HTTPS connector and a CoAP build's HTTPS shadow
 * fallback, each with its own buffers. Every user of them holds the transport lock. */
struct pigeon_https_shadow_bufs {
  /* The HTTP parser's scratch. */
  uint8_t *recv;
  size_t recv_len;
  /* A GET's response body, or a report's request body. */
  char *body;
  size_t body_len;
  /* What a GET decodes into, and so what the configs it hands out point into. */
  struct pigeon_shadow_wire *wire;
};

/* A response body accumulated across http_response_cb_t calls. */
struct pigeon_https_body_ctx {
  char *buf;
  size_t cap;
  size_t len;
  /* The body outgrew buf, which then holds a prefix of it. */
  bool cut;
};

/* Accumulates into the pigeon_https_body_ctx in user_data, or drops the body when that is NULL:
 * no caller reads a POST's answer beyond its status. Keeps no NUL, as the decode takes a length,
 * so a body fills buf exactly as the CoAP GET's reassembly does. */
static int pigeon_https_body_cb(
    struct http_response *rsp, enum http_final_call final_data, void *user_data
) {
  ARG_UNUSED(final_data);
  struct pigeon_https_body_ctx *body = user_data;

  if (!body || !rsp->body_frag_start || !rsp->body_frag_len) {
    return 0;
  }

  size_t n = rsp->body_frag_len;

  if (n > body->cap - body->len) {
    n = body->cap - body->len;
    body->cut = true;
  }

  memcpy(body->buf + body->len, rsp->body_frag_start, n);
  body->len += n;

  return 0;
}

/* GET <endpoint>/shadow into bufs. *status is the HTTP status, 0 when none was read; any but
 * 200 is -EIO. */
static int pigeon_https_shadow_get_with(
    const struct pigeon_https_shadow_bufs *bufs, struct pigeon_shadow_doc *out, uint16_t *status
) {
  *status = 0;

  int err = pigeon_https_parse_endpoint();

  if (err) {
    return err;
  }

  int sock = pigeon_https_connect(false);

  if (sock < 0) {
    return sock;
  }

  char url[PIGEON_HTTPS_PATH_MAX + sizeof("/shadow")];

  snprintk(url, sizeof(url), "%s/shadow", pigeon_https_path);

  char auth_header[PIGEON_HTTPS_AUTH_HEADER_MAX];

  /* dovecote's get_shadow_device() does auth_header.strip_prefix("Bearer
   * ") -- the token is the raw opaque bearer credential (not a JWT), so the
   * prefix is added here, not stored in the token itself (a bare token with
   * no prefix produces a 401 here). */
  snprintk(
      auth_header, sizeof(auth_header), "Authorization: Bearer %s\r\n", pigeon_token_current()
  );
  const char *headers[] = {auth_header, NULL};

  struct pigeon_https_body_ctx body = {.buf = bufs->body, .cap = bufs->body_len};

  struct http_request req = {
      .method = HTTP_GET,
      .url = url,
      .host = pigeon_https_host,
      .protocol = "HTTP/1.1",
      .header_fields = headers,
      .response = pigeon_https_body_cb,
      .recv_buf = bufs->recv,
      .recv_buf_len = bufs->recv_len,
  };

  err = http_client_req(sock, &req, 10000, &body);
  zsock_close(sock);

  if (err < 0) {
    LOG_ERR("Shadow GET request failed: %d", err);
    return err;
  }

  *status = req.internal.response.http_status_code;

  if (*status != 200) {
    LOG_ERR("Shadow GET returned HTTP %u %s", *status, req.internal.response.http_status);
    return -EIO;
  }

  /* A prefix is not the document the platform sent, and one cut in trailing whitespace would
   * still decode. */
  if (body.cut) {
    LOG_ERR("Shadow GET body over %u bytes", (unsigned)bufs->body_len);
    return -EMSGSIZE;
  }

  if (body.len == 0) {
    LOG_ERR("Shadow GET returned an empty body");
    return -ENODATA;
  }

  return pigeon_shadow_wire_decode(bufs->body, body.len, bufs->wire, out);
}

/* POST <endpoint>/shadow, the body built in bufs. *status as for the GET; any but 2xx is
 * -EIO. */
static int pigeon_https_shadow_report_with(
    const struct pigeon_https_shadow_bufs *bufs, int32_t current_version,
    const char *current_config, uint16_t *status
) {
  *status = 0;

  /* Before the body below, which would otherwise cut an oversized config mid-JSON. */
  int err = pigeon_shadow_report_fits(current_config);

  if (err) {
    return err;
  }

  /* current_config is embedded verbatim as a raw JSON object -- not a
   * string value, so it must not be quote-escaped, only trusted to already be valid JSON
   * (the caller's responsibility, see pigeon_shadow_doc's docs). */
  int len = snprintk(
      bufs->body, bufs->body_len, "{\"current_config\":%s,\"current_version\":%d}",
      current_config, current_version
  );

  if (len < 0 || (size_t)len >= bufs->body_len) {
    return -EMSGSIZE;
  }

  err = pigeon_https_parse_endpoint();

  if (err) {
    return err;
  }

  int sock = pigeon_https_connect(false);

  if (sock < 0) {
    return sock;
  }

  char url[PIGEON_HTTPS_PATH_MAX + sizeof("/shadow")];

  snprintk(url, sizeof(url), "%s/shadow", pigeon_https_path);

  char auth_header[PIGEON_HTTPS_AUTH_HEADER_MAX];

  snprintk(
      auth_header, sizeof(auth_header), "Authorization: Bearer %s\r\n", pigeon_token_current()
  );
  const char *headers[] = {auth_header, NULL};

  struct http_request req = {
      .method = HTTP_POST,
      .url = url,
      .host = pigeon_https_host,
      .protocol = "HTTP/1.1",
      .header_fields = headers,
      .content_type_value = "application/json",
      .payload = bufs->body,
      .payload_len = (size_t)len,
      .response = pigeon_https_body_cb,
      .recv_buf = bufs->recv,
      .recv_buf_len = bufs->recv_len,
  };

  err = http_client_req(sock, &req, 10000, NULL);
  zsock_close(sock);

  if (err < 0) {
    LOG_ERR("Shadow report POST request failed: %d", err);
    return err;
  }

  *status = req.internal.response.http_status_code;

  if (*status < 200 || *status >= 300) {
    LOG_ERR(
        "Shadow report POST returned HTTP %u %s", *status, req.internal.response.http_status
    );
    return -EIO;
  }

  return 0;
}
#endif /* CONFIG_PIGEON_CONNECTOR_HTTPS || CONFIG_PIGEON_COAP_HTTPS_SHADOW */

#if defined(CONFIG_PIGEON_CONNECTOR_HTTPS)
static const struct pigeon_https_shadow_bufs pigeon_https_connector_bufs = {
    .recv = pigeon_https_recv_buf,
    .recv_len = sizeof(pigeon_https_recv_buf),
    .body = pigeon_https_body,
    .body_len = sizeof(pigeon_https_body),
    .wire = &pigeon_https_shadow,
};

static int pigeon_shadow_get_locked(struct pigeon_shadow_doc *out) {
  uint16_t status;

  return pigeon_https_shadow_get_with(&pigeon_https_connector_bufs, out, &status);
}

#if defined(CONFIG_PIGEON_TOKEN_ROTATION)
struct pigeon_https_token_ctx {
  char *dst;
  size_t cap;
  size_t len;
};

static int pigeon_https_token_response_cb(
    struct http_response *rsp, enum http_final_call final_data, void *user_data
) {
  ARG_UNUSED(final_data);
  struct pigeon_https_token_ctx *ctx = user_data;

  if (rsp->body_frag_start && rsp->body_frag_len && ctx->len + 1 < ctx->cap) {
    size_t n = MIN(rsp->body_frag_len, ctx->cap - 1 - ctx->len);

    memcpy(ctx->dst + ctx->len, rsp->body_frag_start, n);
    ctx->len += n;
    ctx->dst[ctx->len] = '\0';
  }

  return 0;
}

/* POST <endpoint>/token with an empty body. The reply has its own buffer, so the shadow just
 * handed to the caller stays intact. */
static int pigeon_https_token_request(
    const char *token, char *body, size_t body_cap, uint16_t *status
) {
  int err = pigeon_https_parse_endpoint();

  if (err) {
    return err;
  }

  int sock = pigeon_https_connect(false);

  if (sock < 0) {
    return sock;
  }

  char url[PIGEON_HTTPS_PATH_MAX + sizeof("/token")];

  snprintk(url, sizeof(url), "%s/token", pigeon_https_path);

  char auth_header[PIGEON_HTTPS_AUTH_HEADER_MAX];

  snprintk(auth_header, sizeof(auth_header), "Authorization: Bearer %s\r\n", token);
  const char *headers[] = {auth_header, "Content-Length: 0\r\n", NULL};

  struct pigeon_https_token_ctx ctx = {.dst = body, .cap = body_cap, .len = 0};

  body[0] = '\0';

  struct http_request req = {
      .method = HTTP_POST,
      .url = url,
      .host = pigeon_https_host,
      .protocol = "HTTP/1.1",
      .header_fields = headers,
      .response = pigeon_https_token_response_cb,
      .recv_buf = pigeon_https_recv_buf,
      .recv_buf_len = sizeof(pigeon_https_recv_buf),
  };

  err = http_client_req(sock, &req, 10000, &ctx);
  zsock_close(sock);

  if (err < 0) {
    return err;
  }

  *status = req.internal.response.http_status_code;

  return *status == 0 ? -EIO : 0;
}

/* D18, plus a firmware target this image is not running: until the update's outcome is known,
 * the image that comes next may hold only its baked token, which a rotation would retire. A
 * resumed download needs the same target in the shadow, so this covers it too. */
static enum pigeon_token_gate pigeon_https_token_gate(void) {
  enum pigeon_token_gate gate = pigeon_token_gate_now();

#if defined(CONFIG_PIGEON_FOTA)
  if (gate == PIGEON_TOKEN_GATE_OPEN) {
    /* The parse consumes its buffer and the caller still reads the wire copy, so this parses a
     * copy; a config with no NUL inside the cap cannot be read and holds the gate as an assigned
     * one would. */
    char config[PIGEON_HTTPS_CONFIG_MAX];
    const char *nul = memchr(pigeon_https_shadow.target_config, '\0', sizeof(config));

    if (!nul) {
      return PIGEON_TOKEN_GATE_FIRMWARE_ASSIGNED;
    }

    size_t len = (size_t)(nul - pigeon_https_shadow.target_config);

    memcpy(config, pigeon_https_shadow.target_config, len + 1);
    if (pigeon_token_firmware_assigned(config, len, CONFIG_PIGEON_FOTA_CURRENT_VERSION)) {
      gate = PIGEON_TOKEN_GATE_FIRMWARE_ASSIGNED;
    }
  }
#endif

  return gate;
}
#endif /* CONFIG_PIGEON_TOKEN_ROTATION */

int pigeon_shadow_get(struct pigeon_shadow_doc *out) {
  if (!out) {
    return -EINVAL;
  }

  (void)pigeon_transport_lock(K_FOREVER);

#if defined(CONFIG_PIGEON_TOKEN_ROTATION)
  /* Before the GET: a token proven here is the one the GET must present. */
  pigeon_token_prove(pigeon_https_token_request);
#endif

  int err = pigeon_shadow_get_locked(out);

#if defined(CONFIG_PIGEON_TOKEN_ROTATION)
  /* Never changes err: a failed check must not read as a failed poll. */
  if (err == 0) {
    pigeon_token_check(pigeon_https_token_request, pigeon_https_token_gate, k_uptime_get());
  }
#endif

  pigeon_transport_unlock();

  /* The lock covers the request and the decode, but out's config pointers
   * alias pigeon_https_shadow and escape it -- they stay valid only until
   * the next call into this module, exactly as pigeon.h documents. A caller
   * that shares them with another thread must copy them out first. */
  return err;
}
#endif /* CONFIG_PIGEON_CONNECTOR_HTTPS */

/* Retry-After capture.
 *
 * Zephyr's http_client exposes no way to read an arbitrary response header,
 * but it does forward every header field/value fragment to an
 * application-supplied http_parser_settings (struct http_request::http_cb)
 * before consuming it, which is how this reads the one header it cares
 * about without patching the vendored client.
 *
 * One module-static capture slot is enough for every caller: each of them
 * runs entirely inside the shared transport lock, so no two requests can be
 * parsing headers at the same time. Each resets the slot before issuing its
 * own request rather than trusting the previous caller to have left it
 * clean.
 */
#define PIGEON_HTTPS_RETRY_AFTER_MAX 32

static struct {
  char value[PIGEON_HTTPS_RETRY_AFTER_MAX];
  uint8_t len;
  bool capturing;
} pigeon_https_retry_after;

static int pigeon_https_on_header_field(
    struct http_parser *parser, const char *at, size_t length
) {
  ARG_UNUSED(parser);
  static const char retry_after[] = "Retry-After";

  /* Exact length, not a prefix match, so a longer header that merely starts
   * the same way (Retry-After-Policy and friends) can't be mistaken for
   * this one. A field name split across two socket reads is missed rather
   * than mismatched -- the same limitation the vendored client's own
   * Content-Length detection carries, and the safe direction: a missed
   * header means the caller uses its own backoff. */
  pigeon_https_retry_after.capturing =
      (length == sizeof(retry_after) - 1) &&
      (strncasecmp(at, retry_after, sizeof(retry_after) - 1) == 0);

  return 0;
}

static int pigeon_https_on_header_value(
    struct http_parser *parser, const char *at, size_t length
) {
  ARG_UNUSED(parser);

  if (!pigeon_https_retry_after.capturing) {
    return 0;
  }

  /* Accumulate instead of overwrite: the parser hands over however many
   * fragments the value happened to be split into. Anything past the
   * buffer is dropped, which can only ever shrink an implausibly long
   * value that the cap would have clamped anyway. */
  size_t room = sizeof(pigeon_https_retry_after.value) - pigeon_https_retry_after.len;
  size_t n = MIN(length, room);

  memcpy(pigeon_https_retry_after.value + pigeon_https_retry_after.len, at, n);
  pigeon_https_retry_after.len += (uint8_t)n;

  return 0;
}

static const struct http_parser_settings pigeon_https_header_cb = {
    .on_header_field = pigeon_https_on_header_field,
    .on_header_value = pigeon_https_on_header_value,
};

/* Outer bound on a Retry-After this path will believe, before the flush
 * policy clamps it again to its own CONFIG_PIGEON_TELEMETRY_BATCH_BACKOFF_MAX_SEC.
 * An hour is generous rather than tuned: the number that governs how long a
 * device actually waits belongs to the caller, and the only job of a cap
 * here is to keep a hostile or broken field from being accumulated into
 * something absurd on its way out of the parser. */
#if defined(CONFIG_PIGEON_CONNECTOR_HTTPS)
/* The connector proper: the three device-facing operations and the shadow
 * decode behind them. Compiled out when this file is built for another
 * connector's FOTA download (see the endpoint note at the top), where that
 * connector defines these same hooks. */
#define PIGEON_HTTPS_TELEMETRY_RETRY_AFTER_MAX_SEC 3600

static int pigeon_transport_report_telemetry_locked(
    const char *body, size_t body_len, struct pigeon_http_result *res
) {
  int err = pigeon_https_parse_endpoint();

  if (err) {
    return err;
  }

  int sock = pigeon_https_connect(false);

  if (sock < 0) {
    return sock;
  }

  char url[PIGEON_HTTPS_PATH_MAX + sizeof("/telemetry")];

  snprintk(url, sizeof(url), "%s/telemetry", pigeon_https_path);

  char auth_header[PIGEON_HTTPS_AUTH_HEADER_MAX];

  snprintk(
      auth_header, sizeof(auth_header), "Authorization: Bearer %s\r\n", pigeon_token_current()
  );
  const char *headers[] = {auth_header, NULL};

  pigeon_https_retry_after.len = 0;
  pigeon_https_retry_after.capturing = false;

  /* body arrives pre-escaped and pre-framed (one flat JSON object of every
   * pending key, or -- under CONFIG_PIGEON_TELEMETRY_BATCH -- the batched
   * {"reports":[...]} form) from pigeon_core.c's pigeon_telemetry_flush().
   * This transport just moves the bytes, same as
   * pigeon_transport_upload_logs() below. pigeon_json_escape() and the body
   * building live in pigeon_core.c, not here. */
  struct http_request req = {
      .method = HTTP_POST,
      .url = url,
      .host = pigeon_https_host,
      .protocol = "HTTP/1.1",
      .header_fields = headers,
      .content_type_value = "application/json",
      .payload = body,
      .payload_len = body_len,
      .response = pigeon_https_body_cb,
      .recv_buf = pigeon_https_recv_buf,
      .recv_buf_len = sizeof(pigeon_https_recv_buf),
      .http_cb = &pigeon_https_header_cb,
  };

  err = http_client_req(sock, &req, 10000, NULL);
  zsock_close(sock);

  /* Recorded before the error check: a request that fails late may still
   * have parsed a status line, and that status is the most useful thing the
   * caller can be told about the failure. */
  res->status = req.internal.response.http_status_code;
  res->retry_after_sec = pigeon_http_parse_retry_after(
      pigeon_https_retry_after.value, pigeon_https_retry_after.len,
      PIGEON_HTTPS_TELEMETRY_RETRY_AFTER_MAX_SEC
  );

  if (err < 0) {
    LOG_ERR("Telemetry report POST request failed: %d", err);
    return err;
  }

  uint16_t status = res->status;

  /* A 429 here is the platform pacing this device, not refusing its data:
   * it is what a free-tier account gets for the rest of a billing period
   * once its pooled message allowance is spent, and what any per-pigeon
   * limiter answers. -EIO would make it indistinguishable from a broken
   * link, and a caller that cannot tell those apart either abandons data
   * that was never rejected or comes straight back into the limit. The
   * delay itself rides in res->retry_after_sec; the caller decides how long
   * to wait. */
  if (status == 429) {
    LOG_WRN("Telemetry report POST rate-limited (Retry-After: %us)", res->retry_after_sec);
    return -EAGAIN;
  }

  if (status < 200 || status >= 300) {
    LOG_ERR(
        "Telemetry report POST returned HTTP %u %s", status, req.internal.response.http_status
    );
    return -EIO;
  }

  return 0;
}

int pigeon_transport_report_telemetry(
    const char *body, size_t body_len, struct pigeon_http_result *res
) {
  if (!body || !body_len) {
    return -EINVAL;
  }

  /* res is optional, and the helper below always has somewhere to write, so
   * it needs no NULL check of its own on any exit path. */
  struct pigeon_http_result scratch = {0};

  if (res) {
    res->status = 0;
    res->retry_after_sec = 0;
  } else {
    res = &scratch;
  }

  (void)pigeon_transport_lock(K_FOREVER);

  int err = pigeon_transport_report_telemetry_locked(body, body_len, res);

  pigeon_transport_unlock();

  return err;
}

static int pigeon_transport_upload_logs_locked(const uint8_t *data, size_t len) {
  int err = pigeon_https_parse_endpoint();

  if (err) {
    return err;
  }

  int sock = pigeon_https_connect(false);

  if (sock < 0) {
    return sock;
  }

  char url[PIGEON_HTTPS_PATH_MAX + sizeof("/logs")];

  snprintk(url, sizeof(url), "%s/logs", pigeon_https_path);

  char auth_header[PIGEON_HTTPS_AUTH_HEADER_MAX];

  snprintk(
      auth_header, sizeof(auth_header), "Authorization: Bearer %s\r\n", pigeon_token_current()
  );
  const char *headers[] = {auth_header, NULL};

  /* Raw dictionary-mode binary chunk, not JSON -- unlike the telemetry/shadow
   * POSTs above, the payload here is whatever pigeon_log_backend.c drained
   * from its ring buffer verbatim (source strings already stripped from the
   * firmware image at build time; nothing left to encode as JSON). */
  struct http_request req = {
      .method = HTTP_POST,
      .url = url,
      .host = pigeon_https_host,
      .protocol = "HTTP/1.1",
      .header_fields = headers,
      .content_type_value = "application/octet-stream",
      .payload = (const char *)data,
      .payload_len = len,
      .response = pigeon_https_body_cb,
      .recv_buf = pigeon_https_recv_buf,
      .recv_buf_len = sizeof(pigeon_https_recv_buf),
  };

  err = http_client_req(sock, &req, 10000, NULL);
  zsock_close(sock);

  if (err < 0) {
    LOG_ERR("Log upload POST request failed: %d", err);
    return err;
  }

  uint16_t status = req.internal.response.http_status_code;

  if (status < 200 || status >= 300) {
    LOG_ERR("Log upload POST returned HTTP %u %s", status, req.internal.response.http_status);
    return -EIO;
  }

  return 0;
}

int pigeon_transport_upload_logs(const uint8_t *data, size_t len) {
  if (!data || !len) {
    return -EINVAL;
  }

  /* The one caller that waits with a bound instead of K_FOREVER -- see
   * PIGEON_HTTPS_LOG_LOCK_TIMEOUT_MS. -EBUSY lands in the same
   * best-effort "this batch is lost" path the log backend already applies
   * to any other upload failure. */
  if (pigeon_transport_lock(K_MSEC(PIGEON_HTTPS_LOG_LOCK_TIMEOUT_MS)) != 0) {
    return -EBUSY;
  }

  int err = pigeon_transport_upload_logs_locked(data, len);

  pigeon_transport_unlock();

  return err;
}

static int pigeon_shadow_report_locked(int32_t current_version, const char *current_config) {
  uint16_t status;

  return pigeon_https_shadow_report_with(
      &pigeon_https_connector_bufs, current_version, current_config, &status
  );
}

int pigeon_shadow_report(int32_t current_version, const char *current_config) {
  (void)pigeon_transport_lock(K_FOREVER);

  int err = pigeon_shadow_report_locked(current_version, current_config);

  pigeon_transport_unlock();

  return err;
}
#endif /* CONFIG_PIGEON_CONNECTOR_HTTPS */

#if defined(CONFIG_PIGEON_FOTA)

/* Streaming window for the socket/HTTP-parser's own internal read buffer --
 * independent of CONFIG_PIGEON_FOTA_CHUNK_SIZE, since Zephyr's http_client
 * re-invokes the response callback (below) as many times as needed per
 * request rather than requiring recv_buf to hold a full chunk at once (see
 * struct http_response's doc comment in zephyr/net/http/client.h). */
#define PIGEON_HTTPS_FOTA_RECV_BUF_LEN 1024

static uint8_t pigeon_https_fota_recv_buf[PIGEON_HTTPS_FOTA_RECV_BUF_LEN];

/* Copies response body fragments straight into the caller's chunk buffer
 * (user_data), which a binary chunk fills exactly. */
struct pigeon_https_fota_ctx {
  uint8_t *dst;
  size_t dst_len;
  size_t written;
};

static int pigeon_https_fota_response_cb(
    struct http_response *rsp, enum http_final_call final_data, void *user_data
) {
  ARG_UNUSED(final_data);
  struct pigeon_https_fota_ctx *ctx = user_data;

  if (rsp->body_frag_start && rsp->body_frag_len && ctx->written < ctx->dst_len) {
    size_t copy_len = rsp->body_frag_len;
    size_t remaining = ctx->dst_len - ctx->written;

    if (copy_len > remaining) {
      copy_len = remaining;
    }

    memcpy(ctx->dst + ctx->written, rsp->body_frag_start, copy_len);
    ctx->written += copy_len;
  }

  return 0;
}

/* The image fetch's connection, kept across chunks so that a download costs one lookup and one
 * handshake rather than one of each per chunk, and the counts the done line reports. Touched only
 * under the transport lock. */
static int pigeon_https_fota_sock = -1;
static uint32_t pigeon_https_fota_connects;
static uint32_t pigeon_https_fota_chunks;

static void pigeon_https_fota_close(void) {
  if (pigeon_https_fota_sock >= 0) {
    zsock_close(pigeon_https_fota_sock);
    pigeon_https_fota_sock = -1;
  }
}

/* A kept connection the server has since closed fails before any status line arrives: an
 * empty answer, or a reset or broken pipe on the first send or read. A timeout is not one: it
 * may be a stuck link, and redoing it would let one call wait out two timeouts. */
static bool pigeon_https_fota_stale(int err, uint16_t status) {
  if (status != 0) {
    return false;
  }

  return err >= 0 || err == -ECONNRESET || err == -ECONNABORTED || err == -EPIPE ||
         err == -ENOTCONN || err == -EBADF;
}

static int pigeon_transport_download_firmware_locked(
    size_t offset, uint8_t *buf, size_t buf_len, size_t *out_len, size_t *out_total,
    struct pigeon_http_result *res
) {
  int err = pigeon_https_parse_endpoint();

  if (err) {
    return err;
  }

  char url[PIGEON_HTTPS_PATH_MAX + sizeof("/firmware")];

  snprintk(url, sizeof(url), "%s/firmware", pigeon_https_path);

  char auth_header[PIGEON_HTTPS_AUTH_HEADER_MAX];

  snprintk(
      auth_header, sizeof(auth_header), "Authorization: Bearer %s\r\n", pigeon_token_current()
  );

  /* Inclusive end byte, per RFC 7233 -- buf_len is always > 0 here (the
   * public wrapper rejects zero), so offset + buf_len - 1 never underflows. */
  char range_header[64];

  snprintk(
      range_header, sizeof(range_header), "Range: bytes=%u-%u\r\n", (unsigned)offset,
      (unsigned)(offset + buf_len - 1)
  );

  const char *headers[] = {auth_header, range_header, NULL};

  struct pigeon_https_fota_ctx ctx;
  struct http_request req;
  uint16_t status;

  /* At most twice: the second pass runs on a fresh connection, which is never stale. The redo
   * spends none of the caller's chunk retries, since an idle close is normal on a kept
   * connection and says nothing about the transfer. */
  for (;;) {
    bool reused = pigeon_https_fota_sock >= 0;

    if (!reused) {
      int sock = pigeon_https_connect(true);

      if (sock < 0) {
        return sock;
      }
      pigeon_https_fota_sock = sock;
      pigeon_https_fota_connects++;
    }

    ctx = (struct pigeon_https_fota_ctx){.dst = buf, .dst_len = buf_len, .written = 0};
    pigeon_https_retry_after.len = 0;
    pigeon_https_retry_after.capturing = false;

    req = (struct http_request){
        .method = HTTP_GET,
        .url = url,
        .host = pigeon_https_host,
        .protocol = "HTTP/1.1",
        .header_fields = headers,
        .response = pigeon_https_fota_response_cb,
        .recv_buf = pigeon_https_fota_recv_buf,
        .recv_buf_len = sizeof(pigeon_https_fota_recv_buf),
        .http_cb = &pigeon_https_header_cb,
    };

    /* Longer timeout than the control-plane requests above: this is a
     * multi-KB binary body over a cellular link, not a small JSON reply. */
    err = http_client_req(pigeon_https_fota_sock, &req, 30000, &ctx);
    status = req.internal.response.http_status_code;

    if (!reused || !pigeon_https_fota_stale(err, status)) {
      break;
    }

    LOG_DBG("Firmware connection closed by the server (%d); reconnecting", err);
    pigeon_https_fota_close();
  }

  /* Kept only after a whole 2xx answer the server means to follow with another and nothing
   * read past it; any other ending can leave the stream mid-response or closing. */
  if (err < 0 || (status != 206 && status != 200) ||
      !http_should_keep_alive(&req.internal.parser) || req.data_len != 0) {
    pigeon_https_fota_close();
  }

  /* Recorded before the error check, not after: a request that fails late
   * may still have parsed a status line, and that status is the most
   * useful thing the caller can be told about the failure. */
  res->status = status;
  res->retry_after_sec = pigeon_http_parse_retry_after(
      pigeon_https_retry_after.value, pigeon_https_retry_after.len,
      CONFIG_PIGEON_FOTA_RETRY_AFTER_MAX_SEC
  );

  if (err < 0) {
    LOG_ERR("Firmware chunk GET failed at offset %u: %d", (unsigned)offset, err);
    return err;
  }

  /* Rate limiting is not a failure of this download, it is the server
   * pacing it, so it gets an errno the caller can tell apart from one --
   * -EIO here would make an operator-visible "attempt failed" out of an
   * expected part of a healthy transfer. The delay itself rides in
   * res->retry_after_sec; the caller decides how to wait. */
  if (status == 429) {
    LOG_WRN(
        "Firmware chunk GET rate-limited at offset %u (Retry-After: %us)", (unsigned)offset,
        res->retry_after_sec
    );
    return -EAGAIN;
  }

  /* Accept 200 too: a server that ignores Range and returns the whole
   * image on the very first (offset=0) request is still usable, just
   * inefficient -- pigeon_fota_apply()'s loop only advances by what
   * *out_len actually reports either way. */
  if (status != 206 && status != 200) {
    LOG_ERR(
        "Firmware chunk GET returned HTTP %u %s", status, req.internal.response.http_status
    );
    return -EIO;
  }

  if (ctx.written == 0) {
    LOG_ERR("Firmware chunk GET returned an empty body");
    return -ENODATA;
  }

  pigeon_https_fota_chunks++;
  *out_len = ctx.written;
  /* content_range.total, not cr_present, is what says whether a total came
   * back: cr_present is a transient parser flag, set when the Content-Range
   * field name is seen and cleared again in the same header's value callback
   * once the range is copied out (zephyr/subsys/net/lib/http/http_client.c),
   * so it always reads false by the time the request returns. Reading it
   * here made *out_total unconditionally 0, which silently disarmed
   * pigeon_fota_apply()'s server-vs-shadow size cross-check. A total of 0 is
   * indistinguishable from absent either way, which is exactly the "server
   * didn't confirm a total" case callers are told to expect. */
  *out_total = (size_t)req.internal.response.content_range.total;

  return 0;
}

int pigeon_transport_download_firmware(
    size_t offset, uint8_t *buf, size_t buf_len, size_t *out_len, size_t *out_total,
    struct pigeon_http_result *res
) {
  if (!buf || !buf_len || !out_len || !out_total) {
    return -EINVAL;
  }

  /* res is optional for callers that only care whether the chunk arrived;
   * the helper below always has somewhere to write, so it needs no NULL
   * check of its own on any exit path. */
  struct pigeon_http_result scratch = {0};

  if (res) {
    res->status = 0;
    res->retry_after_sec = 0;
  } else {
    res = &scratch;
  }

  /* Per chunk, not per download, though the connection outlives the hold: the lock serializes
   * handshakes and this module's state, and an established socket is neither. A hold is one
   * request on the kept connection, or one connect and one request after a close, so shadow
   * polling and the app's own traffic still get the lock between chunks of a long transfer. */
  (void)pigeon_transport_lock(K_FOREVER);

  int err =
      pigeon_transport_download_firmware_locked(offset, buf, buf_len, out_len, out_total, res);

  pigeon_transport_unlock();

  return err;
}

void pigeon_transport_download_firmware_done(void) {
  (void)pigeon_transport_lock(K_FOREVER);

  pigeon_https_fota_close();

  /* The one line that shows whether the connection held. WRN even when it did, since release
   * builds keep only WRN and a missing line would read the same as a done call that never ran. */
  if (pigeon_https_fota_connects > 0) {
    LOG_WRN(
        "FOTA: %u TLS connects for %u chunks", (unsigned)pigeon_https_fota_connects,
        (unsigned)pigeon_https_fota_chunks
    );
  }
  pigeon_https_fota_connects = 0;
  pigeon_https_fota_chunks = 0;

  pigeon_transport_unlock();
}

#if defined(CONFIG_PIGEON_COAP_HTTPS_SHADOW)
/* Buffers whose every user holds the transport lock: the image fetch's parser buffer, and the
 * CoAP GET's reassembly buffer and decode target. */
static const struct pigeon_https_shadow_bufs pigeon_https_fallback_bufs = {
    .recv = pigeon_https_fota_recv_buf,
    .recv_len = sizeof(pigeon_https_fota_recv_buf),
    .body = (char *)pigeon_coap_shadow_blocks,
    .body_len = sizeof(pigeon_coap_shadow_blocks),
    .wire = &pigeon_coap_shadow_wire,
};

/* A refusal, of the token by the platform (401) or of the request by the edge (403), reads as the
 * CoAP connector's refusal of the PSK. */
static int pigeon_https_fallback_err(int err, uint16_t status) {
  return (err == -EIO && (status == 401 || status == 403)) ? -EACCES : err;
}

int pigeon_https_shadow_get(struct pigeon_shadow_doc *out) {
  if (!out) {
    return -EINVAL;
  }

  uint16_t status;

  (void)pigeon_transport_lock(K_FOREVER);

  /* Beside the DTLS socket and a kept image connection, the fallback's socket would reach the
   * modem's ceiling of three secure sockets. The download reconnects at its next chunk. */
  pigeon_https_fota_close();

  int err = pigeon_https_shadow_get_with(&pigeon_https_fallback_bufs, out, &status);

  pigeon_transport_unlock();

  return pigeon_https_fallback_err(err, status);
}

int pigeon_https_shadow_report(int32_t current_version, const char *current_config) {
  if (!current_config) {
    return -EINVAL;
  }

  uint16_t status;

  (void)pigeon_transport_lock(K_FOREVER);

  /* As for the GET. */
  pigeon_https_fota_close();

  int err = pigeon_https_shadow_report_with(
      &pigeon_https_fallback_bufs, current_version, current_config, &status
  );

  pigeon_transport_unlock();

  return pigeon_https_fallback_err(err, status);
}
#endif /* CONFIG_PIGEON_COAP_HTTPS_SHADOW */

#endif /* CONFIG_PIGEON_FOTA */
