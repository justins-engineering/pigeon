/*
 * Unit tests for the pure halves of a NIDD firmware pull: the COBS decoder (src/pigeon_cobs.c),
 * the frames and the request bookkeeping (src/pigeon_nidd_fota.c), and that bookkeeping driven
 * against a simulated platform and network with the real resume record (src/pigeon_fota_resume.c)
 * and attempt budget (src/pigeon_fota_attempts.c) on native_sim's settings. The golden vectors
 * are the table dovecote's COBS tests use, so the two repositories agree byte for byte.
 *
 * Build (from the pigeon-examples west workspace; under the NCS one, sysbuild puts the executable
 * in build_nidd_fota/nidd_fota/zephyr):
 *   west build -d build_nidd_fota -b native_sim/native/64 /home/justin/pigeon/tests/nidd_fota
 *   ./build_nidd_fota/zephyr/zephyr.exe
 */
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <zephyr/sys/printk.h>
#include <zephyr/ztest.h>

#include "pigeon_cobs.h"
#include "pigeon_nidd_fota.h"

/* One FOTA_CHUNK frame's image bytes. */
#define CHUNK 1280

static uint8_t plain[2 * CHUNK];
static uint8_t enc[PIGEON_COBS_MAX(2 * CHUNK)];
static uint8_t back[2 * CHUNK];

static uint32_t rng_state = 0x5eed4321;

static uint32_t rng(void) {
  rng_state ^= rng_state << 13;
  rng_state ^= rng_state >> 17;
  rng_state ^= rng_state << 5;
  return rng_state;
}

/* Fills from..to inclusive, ascending. */
static size_t run(uint8_t *dst, uint8_t from, uint8_t to) {
  size_t n = 0;

  for (unsigned int v = from; v <= to; v++) {
    dst[n++] = (uint8_t)v;
  }
  return n;
}

static void check_decode(const uint8_t *want, size_t want_len, const uint8_t *in, size_t in_len) {
  zassert_equal(pigeon_cobs_decode(in, in_len, back, sizeof(back)), (int)want_len);
  zassert_mem_equal(back, want, want_len);
}

ZTEST_SUITE(nidd_fota, NULL, NULL, NULL, NULL, NULL);

ZTEST(nidd_fota, test_cobs_decodes_the_golden_vectors) {
  static uint8_t p[260];
  static uint8_t e[262];
  size_t pn;
  size_t en;

  check_decode((uint8_t[]){0x00}, 1, (uint8_t[]){0x01, 0x01}, 2);
  check_decode((uint8_t[]){0x00, 0x00}, 2, (uint8_t[]){0x01, 0x01, 0x01}, 3);
  check_decode((uint8_t[]){0x00, 0x11, 0x00}, 3, (uint8_t[]){0x01, 0x02, 0x11, 0x01}, 4);
  check_decode(
      (uint8_t[]){0x11, 0x22, 0x00, 0x33}, 4, (uint8_t[]){0x03, 0x11, 0x22, 0x02, 0x33}, 5
  );
  check_decode(
      (uint8_t[]){0x11, 0x22, 0x33, 0x44}, 4, (uint8_t[]){0x05, 0x11, 0x22, 0x33, 0x44}, 5
  );
  check_decode(
      (uint8_t[]){0x11, 0x00, 0x00, 0x00}, 4, (uint8_t[]){0x02, 0x11, 0x01, 0x01, 0x01}, 5
  );

  /* 01..fe: one full block. */
  pn = run(p, 0x01, 0xfe);
  e[0] = 0xff;
  en = 1 + run(&e[1], 0x01, 0xfe);
  check_decode(p, pn, e, en);

  /* 00..fe: a zero, then one full block. */
  pn = run(p, 0x00, 0xfe);
  e[0] = 0x01;
  e[1] = 0xff;
  en = 2 + run(&e[2], 0x01, 0xfe);
  check_decode(p, pn, e, en);

  /* 01..ff: a full block, then one byte past it. */
  pn = run(p, 0x01, 0xff);
  e[0] = 0xff;
  en = 1 + run(&e[1], 0x01, 0xfe);
  e[en++] = 0x02;
  e[en++] = 0xff;
  check_decode(p, pn, e, en);

  /* 02..ff 00: a full block, then a trailing zero. */
  pn = run(p, 0x02, 0xff);
  p[pn++] = 0x00;
  e[0] = 0xff;
  en = 1 + run(&e[1], 0x02, 0xff);
  e[en++] = 0x01;
  e[en++] = 0x01;
  check_decode(p, pn, e, en);

  /* 03..ff 00 01: a block of 253 ended by a zero. */
  pn = run(p, 0x03, 0xff);
  p[pn++] = 0x00;
  p[pn++] = 0x01;
  e[0] = 0xfe;
  en = 1 + run(&e[1], 0x03, 0xff);
  e[en++] = 0x02;
  e[en++] = 0x01;
  check_decode(p, pn, e, en);
}

ZTEST(nidd_fota, test_cobs_round_trips) {
  for (int round = 0; round < 500; round++) {
    /* Every fifth round is a whole chunk, the size every frame but an image's last carries. */
    size_t n = round % 5 ? 1 + rng() % sizeof(plain) : CHUNK;
    uint32_t kind = round % 4;

    /* Random bytes, mostly zeros, mostly 0xff (erased flash), and zeros mixed with 0xff. */
    for (size_t i = 0; i < n; i++) {
      uint8_t r = (uint8_t)rng();

      if (kind == 1) {
        r = r % 8 ? 0x00 : r;
      } else if (kind == 2) {
        r = r % 8 ? 0xff : r;
      } else if (kind == 3) {
        r = r % 2 ? 0x00 : 0xff;
      }
      plain[i] = r;
    }

    size_t len = pigeon_cobs_encode(plain, n, enc);

    zassert_true(len <= PIGEON_COBS_MAX(n));
    zassert_equal(pigeon_cobs_decode(enc, len, back, n), (int)n, "round %d", round);
    zassert_mem_equal(back, plain, n);
  }
}

ZTEST(nidd_fota, test_cobs_chunk_fits_a_fota_frame) {
  /* 1280 nonzero bytes are five full blocks and a sixth: 1286, so a FOTA_CHUNK frame of the type
   * byte, a 33-byte header, the bytes and the 16-character tag is 1336, under the carrier's
   * 1358. */
  memset(plain, 0xff, CHUNK);
  zassert_equal(pigeon_cobs_encode(plain, CHUNK, enc), 1286);
  zassert_equal(PIGEON_COBS_MAX(CHUNK), 1286);
  zassert_true(1 + 33 + 1286 + 16 <= 1358);
}

ZTEST(nidd_fota, test_cobs_refuses_a_zero_an_overrun_and_overflow) {
  const struct {
    uint8_t b[4];
    size_t n;
  } bad[] = {
      {{0x00}, 1},
      {{0x03, 0x11, 0x00}, 3},
      {{0x02, 0x11, 0x00, 0x01}, 4},
      {{0x03, 0x11}, 2},
      {{0x05, 0x11, 0x22, 0x33}, 4},
      {{0xff, 0x01}, 2},
  };

  for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
    zassert_equal(
        pigeon_cobs_decode(bad[i].b, bad[i].n, back, sizeof(back)), -EINVAL, "row %u",
        (unsigned int)i
    );
  }
  zassert_equal(pigeon_cobs_decode(NULL, 0, back, sizeof(back)), 0);

  /* Four bytes into room for three, whether the last is data or an implied zero. */
  zassert_equal(
      pigeon_cobs_decode((uint8_t[]){0x05, 0x11, 0x22, 0x33, 0x44}, 5, back, 3), -EINVAL
  );
  zassert_equal(
      pigeon_cobs_decode((uint8_t[]){0x04, 0x11, 0x22, 0x33, 0x02, 0x44}, 6, back, 3), -EINVAL
  );
  zassert_equal(pigeon_cobs_decode((uint8_t[]){0x05, 0x11, 0x22, 0x33, 0x44}, 5, back, 4), 4);
}

/* The frames and one pull's bookkeeping. */

#define SHA256 "0123456789abcdef00112233445566778899aabbccddeeff0011223344556677"

static uint8_t slot_buf[PIGEON_NIDD_FOTA_SLOTS_MAX * CHUNK];
static uint8_t frame[1 + 33 + PIGEON_COBS_MAX(CHUNK)];

/* A FOTA_CHUNK body as the platform builds it: the header, then COBS of len bytes of src. */
static size_t chunk_body(
    const char *sha16, uint32_t offset, uint32_t total, const uint8_t *src, size_t len
) {
  int n = snprintk((char *)frame, sizeof(frame), "%.16s %u %u\n", sha16, offset, total);

  return (size_t)n + pigeon_cobs_encode(src, len, &frame[n]);
}

static enum pigeon_nidd_fota_verdict offer(
    struct pigeon_nidd_fota_pull *p, uint32_t offset, uint32_t total, const uint8_t *src,
    size_t len
) {
  struct pigeon_nidd_fota_chunk c;
  size_t n = chunk_body(SHA256, offset, total, src, len);

  zassert_ok(pigeon_nidd_fota_parse(frame, n, &c));
  return pigeon_nidd_fota_accept(p, &c, 0);
}

ZTEST(nidd_fota, test_request_matches_the_api_vector) {
  struct pigeon_nidd_fota_pull p;
  uint8_t req[PIGEON_NIDD_FOTA_REQ_MAX];
  static const char want[] = "\x05"
                             "0123456789abcdef 1280 1280\n";

  pigeon_nidd_fota_begin(&p, SHA256, 1280, slot_buf, 1280, 2500, 4);
  zassert_equal(pigeon_nidd_fota_request(&p, req), sizeof(want) - 1);
  zassert_mem_equal(req, want, sizeof(want) - 1);

  /* The longest a 2 MiB image can make one: 7 offset digits and 4 length digits. */
  pigeon_nidd_fota_begin(&p, SHA256, 2091008, slot_buf, 4 * CHUNK, 2500, 4);
  zassert_equal(pigeon_nidd_fota_request(&p, req), PIGEON_NIDD_FOTA_REQ_MAX);
  zassert_mem_equal(&req[17], " 2091008 5120\n", 14);

  pigeon_nidd_fota_begin(&p, SHA256, 0, slot_buf, 517, 2500, 4);
  zassert_equal(pigeon_nidd_fota_request(&p, req), 1 + 16 + 7);
  zassert_mem_equal(&req[17], " 0 517\n", 7);
}

ZTEST(nidd_fota, test_request_asks_from_the_first_missing_chunk) {
  struct pigeon_nidd_fota_pull p;
  uint8_t req[PIGEON_NIDD_FOTA_REQ_MAX];

  memset(plain, 0xa5, sizeof(plain));
  pigeon_nidd_fota_begin(&p, SHA256, 2560, slot_buf, 3 * CHUNK + 4, 2500, 4);
  zassert_equal(p.slots, 4);

  /* The first and third arrive: it asks again from the second to the end. */
  zassert_equal(offer(&p, 2560, 8000, plain, CHUNK), PIGEON_NIDD_FOTA_ACCEPTED);
  zassert_equal(offer(&p, 2560 + 2 * CHUNK, 8000, plain, CHUNK), PIGEON_NIDD_FOTA_ACCEPTED);
  zassert_equal(pigeon_nidd_fota_request(&p, req), 1 + 16 + 11);
  zassert_mem_equal(&req[17], " 3840 2564\n", 11);
}

ZTEST(nidd_fota, test_api_chunk_vector_decodes_to_its_bytes) {
  /* docs/api.md's FOTA_CHUNK vector less its type byte and tag: the last five bytes of a
   * 1285-byte image, answering the FOTA_REQ vector above. */
  static const uint8_t body[] = "0123456789abcdef 1280 1285\n\x01\x01\x03\x11\xff\x01";
  struct pigeon_nidd_fota_pull p;
  struct pigeon_nidd_fota_chunk c;

  zassert_ok(pigeon_nidd_fota_parse(body, sizeof(body) - 1, &c));
  pigeon_nidd_fota_begin(&p, SHA256, 1280, slot_buf, 5, 2500, 4);
  zassert_equal(pigeon_nidd_fota_accept(&p, &c, 0), PIGEON_NIDD_FOTA_ACCEPTED);
  zassert_mem_equal(slot_buf, ((uint8_t[]){0x00, 0x00, 0x11, 0xff, 0x00}), 5);
  zassert_equal(p.total, 1285);
  zassert_true(pigeon_nidd_fota_release_due(&p));
}

ZTEST(nidd_fota, test_parse_takes_the_header_and_refuses_anything_else) {
  struct pigeon_nidd_fota_chunk c;
  static const char good[] = "0123456789abcdef 1280 13317\n\x02\x11";

  zassert_ok(pigeon_nidd_fota_parse((const uint8_t *)good, sizeof(good) - 1, &c));
  zassert_mem_equal(c.sha16, "0123456789abcdef", 16);
  zassert_equal(c.offset, 1280);
  zassert_equal(c.total, 13317);
  zassert_equal(c.data_len, 2);
  zassert_equal(c.data[0], 0x02);

  static const char *const bad[] = {
      "0123456789abcde 1280 13317\n\x02\x11",   /* 15 hex */
      "0123456789abcdef0 1280 13317\n\x02\x11", /* 17 hex */
      "0123456789ABCDEF 1280 13317\n\x02\x11",  /* upper case */
      "0123456789abcdef 1280 13317\x02\x11",    /* no newline */
      "0123456789abcdef 12800000 13317\n\x02",  /* 8 digits */
      "0123456789abcdef 1280 13317\n",          /* no image bytes */
      "0123456789abcdef  1280 13317\n\x02",     /* an empty number */
      "0123456789abcdef 1280\n\x02",            /* one number */
      "0123456789abcdef",                       /* no header */
  };

  for (size_t i = 0; i < ARRAY_SIZE(bad); i++) {
    zassert_equal(
        pigeon_nidd_fota_parse((const uint8_t *)bad[i], strlen(bad[i]), &c), -EINVAL, "row %u",
        (unsigned int)i
    );
  }
}

ZTEST(nidd_fota, test_accept_takes_each_missing_chunk_once) {
  struct pigeon_nidd_fota_pull p;
  struct pigeon_nidd_fota_chunk c;
  size_t n;

  for (size_t i = 0; i < sizeof(plain); i++) {
    plain[i] = (uint8_t)(i * 7);
  }
  memset(slot_buf, 0, sizeof(slot_buf));
  pigeon_nidd_fota_begin(&p, SHA256, 1280, slot_buf, CHUNK + 517, 2500, 4);

  /* Another image, an offset off the 1280 grid, before or past the pull. */
  n = chunk_body("0123456789abcdee", 1280, 3077, plain, CHUNK);
  zassert_ok(pigeon_nidd_fota_parse(frame, n, &c));
  zassert_equal(pigeon_nidd_fota_accept(&p, &c, 0), PIGEON_NIDD_FOTA_OTHER_IMAGE);
  zassert_equal(offer(&p, 1281, 3077, plain, CHUNK), PIGEON_NIDD_FOTA_NOT_OUTSTANDING);
  zassert_equal(offer(&p, 0, 3077, plain, CHUNK), PIGEON_NIDD_FOTA_NOT_OUTSTANDING);
  zassert_equal(offer(&p, 3840, 3077, plain, CHUNK), PIGEON_NIDD_FOTA_NOT_OUTSTANDING);

  /* A slot takes exactly its length: 1280 for the first, the 517 left for the last. */
  zassert_equal(offer(&p, 1280, 3077, plain, CHUNK - 1), PIGEON_NIDD_FOTA_BAD_BODY);
  zassert_equal(offer(&p, 2560, 3077, plain, 518), PIGEON_NIDD_FOTA_BAD_BODY);
  zassert_equal(p.filled, 0);

  zassert_equal(offer(&p, 2560, 3077, &plain[1280], 517), PIGEON_NIDD_FOTA_ACCEPTED);
  /* A second copy, or a copy naming another total, is dropped. */
  zassert_equal(offer(&p, 2560, 3077, &plain[1280], 517), PIGEON_NIDD_FOTA_REPEAT);
  zassert_equal(offer(&p, 1280, 3078, plain, CHUNK), PIGEON_NIDD_FOTA_BAD_BODY);
  zassert_equal(offer(&p, 1280, 3077, plain, CHUNK), PIGEON_NIDD_FOTA_ACCEPTED);

  zassert_mem_equal(slot_buf, plain, CHUNK + 517);
  zassert_equal(p.total, 3077);
  zassert_true(pigeon_nidd_fota_release_due(&p), "the image's last byte arrived");
}

ZTEST(nidd_fota, test_next_resends_on_quiet_and_gives_up) {
  struct pigeon_nidd_fota_pull p;
  int64_t until = 0;

  pigeon_nidd_fota_begin(&p, SHA256, 0, slot_buf, 2 * CHUNK, 2500, 4);
  zassert_equal(pigeon_nidd_fota_next(&p, 0, &until), PIGEON_NIDD_FOTA_SEND);
  /* A send that had to open the connection first: the quiet time starts once it returns. */
  pigeon_nidd_fota_sent(&p, 1000);
  zassert_equal(pigeon_nidd_fota_next(&p, 1000, &until), PIGEON_NIDD_FOTA_WAIT);
  zassert_equal(until, 3500);

  /* A chunk restarts the quiet time and the count of sends without one. */
  memset(plain, 0x3c, CHUNK);
  zassert_equal(offer(&p, 0, 9000, plain, CHUNK), PIGEON_NIDD_FOTA_ACCEPTED);
  p.last_ms = 3000;
  zassert_equal(pigeon_nidd_fota_next(&p, 3500, &until), PIGEON_NIDD_FOTA_WAIT);
  zassert_equal(until, 5500);

  for (int64_t t = 5500; t <= 13000; t += 2500) {
    zassert_equal(pigeon_nidd_fota_next(&p, t, &until), PIGEON_NIDD_FOTA_SEND, "at %lld", t);
    pigeon_nidd_fota_sent(&p, t);
  }
  zassert_equal(pigeon_nidd_fota_next(&p, 15499, &until), PIGEON_NIDD_FOTA_WAIT);
  zassert_equal(pigeon_nidd_fota_next(&p, 15500, &until), PIGEON_NIDD_FOTA_TIMEOUT);
  zassert_true(pigeon_nidd_fota_release_due(&p));

  /* FOTA_NONE ends it at once. */
  pigeon_nidd_fota_begin(&p, SHA256, 0, slot_buf, CHUNK, 2500, 4);
  zassert_equal(pigeon_nidd_fota_next(&p, 0, &until), PIGEON_NIDD_FOTA_SEND);
  pigeon_nidd_fota_sent(&p, 0);
  p.none = true;
  zassert_equal(pigeon_nidd_fota_next(&p, 10, &until), PIGEON_NIDD_FOTA_NONE);
}

ZTEST(nidd_fota, test_fota_none_counts_only_for_its_own_image) {
  struct pigeon_nidd_fota_pull p;

  /* docs/api.md's STATUS FOTA_NONE vector, `3 19088743`, names 0123456789abcdef. */
  pigeon_nidd_fota_begin(&p, SHA256, 0, slot_buf, CHUNK, 2500, 4);
  zassert_true(pigeon_nidd_fota_none_names(&p, 19088743));
  zassert_false(pigeon_nidd_fota_none_names(&p, 19088744));
  zassert_false(pigeon_nidd_fota_none_names(&p, 0));

  pigeon_nidd_fota_begin(&p, "fedcba9876543210" SHA256, 0, slot_buf, CHUNK, 2500, 4);
  zassert_true(pigeon_nidd_fota_none_names(&p, 0xfedcba98));
}

ZTEST(nidd_fota, test_done_mid_image_keeps_the_radio) {
  struct pigeon_nidd_fota_pull p;
  int64_t until;

  memset(plain, 0x42, CHUNK);
  pigeon_nidd_fota_begin(&p, SHA256, 0, slot_buf, CHUNK, 2500, 4);
  (void)pigeon_nidd_fota_next(&p, 0, &until);
  pigeon_nidd_fota_sent(&p, 0);
  zassert_equal(offer(&p, 0, 2 * CHUNK, plain, CHUNK), PIGEON_NIDD_FOTA_ACCEPTED);
  zassert_equal(pigeon_nidd_fota_next(&p, 10, &until), PIGEON_NIDD_FOTA_DONE);
  zassert_false(pigeon_nidd_fota_release_due(&p), "the next request follows at once");
}

/*
 * A whole transfer: the bookkeeping above driven the way pigeon_nidd.c drives it, against a
 * platform that answers each FOTA_REQ as dovecote does, over a network whose losses, copies and
 * order each test sets. fetch() is pigeon_fota_apply()'s download loop cut to what the NIDD
 * transport sees: the same retry rule, window rule, resume record and attempt charges.
 */

#include <zephyr/settings/settings.h>

#include "pigeon_fota_attempts.h"
#include "pigeon_fota_resume.h"

/* 41 chunks: about 87 s of requests, so a 60 s window ends before the image does. */
#define IMG_SIZE (40 * CHUNK + 517)
#define IMG_SHA "a1b2c3d4e5f60718a1b2c3d4e5f60718a1b2c3d4e5f60718a1b2c3d4e5f60718"
#define VERSION "1.1.0"
/* The Kconfig defaults: resend after 2.5 s quiet, four sends, three loop retries. */
#define RESEND_MS 2500
#define SENDS 4
#define LOOP_RETRIES 3
/* Measured: uplink to chunk 2.12 s median; chunks of one reply 0.8 s apart. */
#define RTT_MS 2123
#define GAP_MS 800
/* Measured: the network releases the connection 2.9 s after its last downlink. */
#define RELEASE_MS 2900

static uint8_t img[IMG_SIZE];
static uint8_t flashed[IMG_SIZE];
static uint8_t chunk_buf[PIGEON_NIDD_FOTA_SLOTS_MAX * CHUNK];
static int64_t now_ms;

struct delivery {
  int64_t at;
  bool none;
  uint32_t offset; /* a FOTA_NONE's argument */
};

static struct {
  struct delivery q[64];
  int n;
  /* Set per test. */
  bool (*lose)(int request, int k); /* the k-th chunk of the reply to a request */
  bool duplicate;
  bool reverse;
  uint32_t extra_ms; /* added to every reply */
  /* Observed. */
  int requests;
  int64_t last_up;
  int64_t last_down;
  int64_t max_quiet; /* the longest the link went with neither an uplink nor a downlink */
  int counted[PIGEON_NIDD_FOTA_BAD_BODY + 1];
  uint8_t req[8][PIGEON_NIDD_FOTA_REQ_MAX];
  size_t req_len[8];
} net;

static void net_reset(void) {
  memset(&net, 0, sizeof(net));
  now_ms = 0;
}

static void enqueue(int64_t at, bool none, uint32_t offset) {
  zassert_true(net.n < (int)ARRAY_SIZE(net.q));
  net.q[net.n++] = (struct delivery){.at = at, .none = none, .offset = offset};
}

static void quiet_until(int64_t t) {
  int64_t last = MAX(net.last_up, net.last_down);

  net.max_quiet = MAX(net.max_quiet, t - last);
}

/* dovecote's fota_none_arg(): the first 8 hex characters of the image's sha16, as a number. */
static uint32_t none_arg(const uint8_t *sha16) {
  char hex[9];

  memcpy(hex, sha16, 8);
  hex[8] = '\0';
  return (uint32_t)strtoul(hex, NULL, 16);
}

/* The platform's half: dovecote's FOTA_REQ arm and its chunk tail. */
static void platform_serve(const uint8_t *req, size_t len) {
  struct pigeon_nidd_fota_chunk c;
  int r = net.requests++;

  zassert_true(len <= PIGEON_NIDD_FOTA_REQ_MAX);
  zassert_equal(req[0], PIGEON_NIDD_FOTA_REQ);
  if (r < (int)ARRAY_SIZE(net.req)) {
    memcpy(net.req[r], req, len);
    net.req_len[r] = len;
  }
  quiet_until(now_ms);
  net.last_up = now_ms;

  /* The request's tail, `<offset> <len>\n`, reads like a chunk header's. */
  uint8_t as_chunk[PIGEON_NIDD_FOTA_REQ_MAX + 1];

  memcpy(as_chunk, &req[1], len - 1);
  as_chunk[len - 1] = 0x01;
  zassert_ok(pigeon_nidd_fota_parse(as_chunk, len, &c));
  if (memcmp(c.sha16, IMG_SHA, 16) != 0) {
    enqueue(now_ms + RTT_MS + net.extra_ms, true, none_arg(c.sha16));
    return;
  }

  uint32_t serve = MIN(MIN(c.total, 4 * CHUNK), IMG_SIZE - c.offset);
  int count = DIV_ROUND_UP(serve, CHUNK);

  for (int k = 0; k < count; k++) {
    int64_t at = now_ms + RTT_MS + net.extra_ms + (net.reverse ? count - 1 - k : k) * GAP_MS;

    if (net.lose && net.lose(r, k)) {
      continue;
    }
    enqueue(at, false, c.offset + k * CHUNK);
    if (net.duplicate) {
      enqueue(at + GAP_MS / 2, false, c.offset + k * CHUNK);
    }
  }
}

/* Delivers the earliest arrival due by until, as the receive thread would; else lets time pass. */
static void deliver_until(struct pigeon_nidd_fota_pull *p, int64_t until) {
  int first = -1;

  for (int i = 0; i < net.n; i++) {
    if (net.q[i].at <= until && (first < 0 || net.q[i].at < net.q[first].at)) {
      first = i;
    }
  }
  if (first < 0) {
    now_ms = until;
    return;
  }

  struct delivery d = net.q[first];

  net.q[first] = net.q[--net.n];
  now_ms = d.at;
  quiet_until(now_ms);
  net.last_down = now_ms;
  if (d.none) {
    if (pigeon_nidd_fota_none_names(p, d.offset)) {
      p->none = true;
    }
    return;
  }

  struct pigeon_nidd_fota_chunk c;
  uint32_t len = MIN(CHUNK, IMG_SIZE - d.offset);
  size_t n = chunk_body(IMG_SHA, d.offset, IMG_SIZE, &img[d.offset], len);

  zassert_ok(pigeon_nidd_fota_parse(frame, n, &c));
  net.counted[pigeon_nidd_fota_accept(p, &c, now_ms)]++;
}

static bool release_due_after_last_pull;
static int64_t last_pull_start;

/* pigeon_transport_download_firmware() on NIDD. */
static int pull(uint32_t offset, uint32_t want) {
  struct pigeon_nidd_fota_pull p;
  uint8_t req[PIGEON_NIDD_FOTA_REQ_MAX];
  int64_t until = 0;

  last_pull_start = now_ms;
  pigeon_nidd_fota_begin(&p, IMG_SHA, offset, chunk_buf, want, RESEND_MS, SENDS);
  for (;;) {
    switch (pigeon_nidd_fota_next(&p, now_ms, &until)) {
      case PIGEON_NIDD_FOTA_SEND:
        platform_serve(req, pigeon_nidd_fota_request(&p, req));
        pigeon_nidd_fota_sent(&p, now_ms);
        break;
      case PIGEON_NIDD_FOTA_WAIT:
        deliver_until(&p, until);
        break;
      case PIGEON_NIDD_FOTA_DONE:
        release_due_after_last_pull = pigeon_nidd_fota_release_due(&p);
        return 0;
      case PIGEON_NIDD_FOTA_NONE:
        release_due_after_last_pull = pigeon_nidd_fota_release_due(&p);
        return -ENOENT;
      case PIGEON_NIDD_FOTA_TIMEOUT:
        release_due_after_last_pull = pigeon_nidd_fota_release_due(&p);
        return -ETIMEDOUT;
    }
  }
}

/* pigeon_fota_apply()'s loop from *offset: window_sec 0 runs to the end. */
static int fetch(uint32_t *offset, uint32_t chunk_size, uint32_t window_sec) {
  int64_t window_end = now_ms + (int64_t)window_sec * 1000;
  uint32_t retries = 0;

  while (*offset < IMG_SIZE) {
    if (window_sec && now_ms >= window_end) {
      return -ETIME;
    }

    uint32_t want = MIN(chunk_size, IMG_SIZE - *offset);
    int err = pull(*offset, want);

    if (err == -ENOENT) {
      return err;
    }
    if (err) {
      if (++retries > LOOP_RETRIES) {
        return err;
      }

      int64_t backoff = (int64_t)(2 << (retries - 1)) * 1000;

      if (window_sec && now_ms + backoff >= window_end) {
        return -ETIME;
      }
      now_ms += backoff;
      continue;
    }
    memcpy(&flashed[*offset], chunk_buf, want);
    *offset += want;
    retries = 0;
    zassert_ok(pigeon_fota_resume_save(VERSION, *offset));
  }
  return 0;
}

static void transfer_before(void *fixture) {
  ARG_UNUSED(fixture);
  (void)settings_subsys_init();
  (void)settings_delete(PIGEON_FOTA_RESUME_RECORD_KEY);
  (void)settings_delete(PIGEON_FOTA_ATTEMPTS_RECORD_KEY);
  net_reset();
  memset(flashed, 0, sizeof(flashed));
  for (size_t i = 0; i < sizeof(img); i++) {
    uint8_t r = (uint8_t)rng();

    /* Zeros and erased-flash runs, as a real image holds. */
    img[i] = i % 3000 < 400 ? 0xff : (r % 5 ? r : 0);
  }
}

ZTEST_SUITE(nidd_fota_transfer, NULL, NULL, transfer_before, NULL, NULL);

ZTEST(nidd_fota_transfer, test_clean_link_one_request_per_chunk) {
  uint32_t offset = 0;

  zassert_ok(fetch(&offset, CHUNK, 0));
  zassert_mem_equal(flashed, img, IMG_SIZE);
  zassert_equal(net.requests, 41);
  zassert_equal(net.counted[PIGEON_NIDD_FOTA_ACCEPTED], 41);
  zassert_true(net.max_quiet <= RTT_MS, "a reply follows each request");
  zassert_true(release_due_after_last_pull, "the last chunk lets the radio go");
}

static bool lose_replies_2_and_3(int request, int k) {
  ARG_UNUSED(k);
  return request == 2 || request == 3;
}

ZTEST(nidd_fota_transfer, test_lost_reply_is_asked_again_on_the_same_connection) {
  uint32_t offset = 0;

  net.lose = lose_replies_2_and_3;
  zassert_ok(fetch(&offset, CHUNK, 0));
  zassert_mem_equal(flashed, img, IMG_SIZE);
  zassert_equal(net.requests, 43);
  /* The same question each time, so the platform's answer needs no state. */
  zassert_equal(net.req_len[2], net.req_len[4]);
  zassert_mem_equal(net.req[2], net.req[3], net.req_len[2]);
  zassert_mem_equal(net.req[2], net.req[4], net.req_len[2]);
  /* Asking again inside the release keeps the connection up. */
  zassert_true(net.max_quiet <= RESEND_MS);
  zassert_true(net.max_quiet < RELEASE_MS);
}

static bool lose_reply_1_four_times(int request, int k) {
  ARG_UNUSED(k);
  return request >= 1 && request <= 4;
}

ZTEST(nidd_fota_transfer, test_four_lost_replies_fall_back_to_the_loop_retry) {
  uint32_t offset = 0;

  net.lose = lose_reply_1_four_times;
  zassert_equal(pull(0, CHUNK), 0);
  memcpy(flashed, chunk_buf, CHUNK);
  offset = CHUNK;
  int64_t t0 = now_ms;

  /* Four sends 2.5 s apart, then the loop backs off 2 s and asks once more. */
  zassert_equal(pull(offset, CHUNK), -ETIMEDOUT);
  zassert_equal(now_ms - t0, SENDS * RESEND_MS);
  zassert_true(release_due_after_last_pull, "a failed pull lets the radio go");
  zassert_ok(fetch(&offset, CHUNK, 0));
  zassert_mem_equal(flashed, img, IMG_SIZE);
}

ZTEST(nidd_fota_transfer, test_copies_and_late_chunks_are_dropped) {
  uint32_t offset = 0;

  /* Every chunk twice, and every reply a second late, so each request is also sent again. */
  net.duplicate = true;
  net.extra_ms = 1000;
  zassert_ok(fetch(&offset, CHUNK, 0));
  zassert_mem_equal(flashed, img, IMG_SIZE);
  zassert_equal(net.counted[PIGEON_NIDD_FOTA_ACCEPTED], 41);
  zassert_true(
      net.counted[PIGEON_NIDD_FOTA_REPEAT] + net.counted[PIGEON_NIDD_FOTA_NOT_OUTSTANDING] >= 41
  );
  zassert_true(net.requests > 41, "a reply past 2.5 s draws a resend");
}

static bool lose_slot_1_of_reply_0(int request, int k) {
  return request == 0 && k == 1;
}

ZTEST(nidd_fota_transfer, test_four_chunks_a_request_in_any_order_with_a_gap) {
  uint32_t offset = 0;

  net.reverse = true;
  net.lose = lose_slot_1_of_reply_0;
  zassert_ok(fetch(&offset, 4 * CHUNK, 0));
  zassert_mem_equal(flashed, img, IMG_SIZE);
  /* The gap is asked for from its own slot to the end of the request. */
  zassert_mem_equal(&net.req[0][17], " 0 5120\n", 8);
  zassert_mem_equal(&net.req[1][17], " 1280 3840\n", 11);
  /* Slots 2 and 3 of that second reply were already filled. */
  zassert_equal(net.counted[PIGEON_NIDD_FOTA_REPEAT], 2);
  zassert_equal(net.counted[PIGEON_NIDD_FOTA_ACCEPTED], 41);
}

ZTEST(nidd_fota_transfer, test_platform_without_the_image_stops_at_once) {
  struct pigeon_nidd_fota_pull p;
  int64_t until;
  uint8_t req[PIGEON_NIDD_FOTA_REQ_MAX];

  pigeon_nidd_fota_begin(&p, SHA256, 0, chunk_buf, CHUNK, RESEND_MS, SENDS);
  zassert_equal(pigeon_nidd_fota_next(&p, now_ms, &until), PIGEON_NIDD_FOTA_SEND);
  platform_serve(req, pigeon_nidd_fota_request(&p, req));
  pigeon_nidd_fota_sent(&p, now_ms);
  zassert_equal(pigeon_nidd_fota_next(&p, now_ms, &until), PIGEON_NIDD_FOTA_WAIT);
  deliver_until(&p, until);
  zassert_equal(pigeon_nidd_fota_next(&p, now_ms, &until), PIGEON_NIDD_FOTA_NONE);
  zassert_equal(now_ms, RTT_MS);
  zassert_equal(net.requests, 1);
}

ZTEST(nidd_fota_transfer, test_fota_none_for_another_image_is_ignored) {
  uint32_t offset = 0;

  /* A late answer to a request for the image assigned before, landing inside the first pull. */
  enqueue(1000, true, none_arg((const uint8_t *)SHA256));
  zassert_ok(fetch(&offset, CHUNK, 0));
  zassert_mem_equal(flashed, img, IMG_SIZE);
  zassert_equal(net.requests, 41);
}

static bool dead_after_request_4(int request, int k) {
  ARG_UNUSED(k);
  return request > 4;
}

ZTEST(nidd_fota_transfer, test_reboot_resumes_from_the_flushed_offset) {
  struct pigeon_fota_resume_record rec;
  size_t resume_from = 0;
  uint32_t offset = 0;

  net.lose = dead_after_request_4;
  zassert_equal(fetch(&offset, CHUNK, 0), -ETIMEDOUT);
  zassert_equal(offset, 5 * CHUNK);

  /* A reboot keeps the slot and the record and nothing else. */
  net_reset();
  memset(chunk_buf, 0, sizeof(chunk_buf));
  zassert_ok(pigeon_fota_resume_load(&rec));
  zassert_equal(
      pigeon_fota_resume_reconcile(&rec, VERSION, IMG_SIZE, 5 * CHUNK, &resume_from),
      PIGEON_FOTA_RESUME_CONTINUE
  );
  zassert_equal(resume_from, 5 * CHUNK);

  offset = (uint32_t)resume_from;
  zassert_ok(fetch(&offset, CHUNK, 0));
  zassert_mem_equal(&net.req[0][17], " 6400 1280\n", 11);
  zassert_equal(net.requests, 36);
  zassert_mem_equal(flashed, img, IMG_SIZE);
}

static bool dead(int request, int k) {
  ARG_UNUSED(request);
  ARG_UNUSED(k);
  return true;
}

/* pigeon_fota_apply()'s two charges around one call of fetch(). */
static int attempt(uint32_t *offset, int32_t target_version, uint32_t window_sec) {
  struct pigeon_fota_info info = {.version = VERSION, .size = IMG_SIZE, .sha256 = IMG_SHA};
  uint32_t resume_from = *offset;

  if (!pigeon_fota_attempt_allowed(&info, target_version)) {
    return -EDQUOT;
  }
  if (resume_from == 0) {
    zassert_ok(pigeon_fota_attempts_charge(VERSION));
  }

  int err = fetch(offset, CHUNK, window_sec);

  if (err && resume_from > 0 && *offset == resume_from) {
    zassert_ok(pigeon_fota_attempts_charge(VERSION));
  }
  return err;
}

ZTEST(nidd_fota_transfer, test_budget_is_spent_by_windows_that_move_nothing) {
  uint32_t offset = 0;

  /* A first window moves the transfer forward, then the link goes. */
  zassert_equal(attempt(&offset, 7, 10), -ETIME);
  zassert_true(offset > 0);

  /* Each window that moves nothing is charged: with the first attempt's, two spend the budget. */
  net.lose = dead;
  zassert_equal(attempt(&offset, 7, 60), -ETIMEDOUT);
  zassert_equal(attempt(&offset, 7, 60), -ETIMEDOUT);
  zassert_equal(attempt(&offset, 7, 60), -EDQUOT);

  /* A re-push writes a new target_version, which reopens it. */
  net.lose = NULL;
  zassert_ok(attempt(&offset, 8, 0));
  zassert_mem_equal(flashed, img, IMG_SIZE);
}

static bool dead_from_request_22(int request, int k) {
  ARG_UNUSED(k);
  return request >= 22;
}

ZTEST(nidd_fota_transfer, test_window_skips_a_backoff_that_would_outlast_it) {
  uint32_t offset = 0;

  /* The link goes near the end of the window: a failed pull, a 2 s backoff, a failed pull that
   * ends past the window, and then no 4 s backoff before the stop. */
  net.lose = dead_from_request_22;
  zassert_equal(fetch(&offset, CHUNK, 60), -ETIME);
  zassert_equal(offset, 22 * CHUNK);
  zassert_true(last_pull_start < 60000);
  zassert_equal(now_ms - last_pull_start, SENDS * RESEND_MS, "stopped as the pull ended");
}

static bool lose_every_fifth(int request, int k) {
  ARG_UNUSED(k);
  return request % 5 == 4;
}

ZTEST(nidd_fota_transfer, test_window_stops_asking_in_time_for_the_release) {
  struct pigeon_fota_resume_record rec;
  uint32_t offset = 0;
  int windows = 1;

  /* 60 s of requests a wake, the last request's wait on top, progress kept. */
  net.lose = lose_every_fifth;
  zassert_equal(fetch(&offset, CHUNK, 60), -ETIME);
  zassert_true(last_pull_start < 60000, "no request starts past the window");
  zassert_true(now_ms <= 60000 + SENDS * RESEND_MS);
  zassert_true(net.max_quiet < RELEASE_MS, "the connection holds through the window");
  zassert_true(offset > 0 && offset < IMG_SIZE && offset % CHUNK == 0);
  zassert_ok(pigeon_fota_resume_load(&rec));
  zassert_equal(rec.offset, offset);

  /* The next wakes, 20 minutes apart, each a window of their own, finish it. */
  while (offset < IMG_SIZE) {
    now_ms += 20 * 60 * 1000;
    int64_t start = now_ms;
    int err = fetch(&offset, CHUNK, 60);

    zassert_true(err == 0 || err == -ETIME, "%d", err);
    zassert_true(now_ms - start <= 60000 + SENDS * RESEND_MS);
    windows++;
  }
  zassert_equal(windows, 2);
  zassert_mem_equal(flashed, img, IMG_SIZE);
  zassert_true(release_due_after_last_pull);
}
