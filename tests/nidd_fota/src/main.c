/*
 * Unit tests for the pure halves of a NIDD firmware pull: the COBS decoder (src/pigeon_cobs.c).
 * The golden vectors are the table dovecote's COBS tests use, so the two repositories agree byte
 * for byte.
 *
 * Build (from the pigeon-examples west workspace; under the NCS one, sysbuild puts the executable
 * in build_nidd_fota/nidd_fota/zephyr):
 *   west build -d build_nidd_fota -b native_sim/native/64 /home/justin/pigeon/tests/nidd_fota
 *   ./build_nidd_fota/zephyr/zephyr.exe
 */
#include <errno.h>
#include <string.h>
#include <zephyr/ztest.h>

#include "pigeon_cobs.h"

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
