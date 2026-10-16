/*
 * Unit tests for the two pure halves of a NIDD LOG frame: the COBS encoder (src/pigeon_cobs.c)
 * and the whole-record ring (src/pigeon_log_records.c). The golden vectors are the table
 * dovecote's cobs_decode test uses, so the two repositories agree byte for byte.
 *
 * Build (from the pigeon-examples west workspace; under the NCS one, sysbuild puts the executable
 * in build_nidd_log/nidd_log/zephyr):
 *   west build -d build_nidd_log -b native_sim/native/64 /home/justin/pigeon/tests/nidd_log
 *   ./build_nidd_log/zephyr/zephyr.exe
 */
#include <errno.h>
#include <string.h>
#include <zephyr/sys/ring_buffer.h>
#include <zephyr/ztest.h>

#include "pigeon_cobs.h"
#include "pigeon_log_records.h"

/* The most record bytes one LOG frame carries, restated from pigeon_internal.h. */
#define LOG_RECORDS_MAX 1255

static uint8_t in[2 * LOG_RECORDS_MAX];
static uint8_t out[PIGEON_COBS_MAX(2 * LOG_RECORDS_MAX)];
static uint8_t back[2 * LOG_RECORDS_MAX];

/* The decode rule dovecote applies, so an encoding is checked by what the platform reads. */
static int cobs_decode(const uint8_t *src, size_t n, uint8_t *dst) {
  size_t i = 0;
  size_t len = 0;

  while (i < n) {
    uint8_t code = src[i++];

    if (code == 0 || i + code - 1 > n) {
      return -EINVAL;
    }
    for (uint8_t k = 1; k < code; k++) {
      if (src[i] == 0) {
        return -EINVAL;
      }
      dst[len++] = src[i++];
    }
    if (code != 0xff && i < n) {
      dst[len++] = 0;
    }
  }

  return (int)len;
}

static uint32_t rng_state = 0x5eed1234;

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

static void check_vector(
    const uint8_t *plain, size_t plain_len, const uint8_t *want, size_t want_len
) {
  size_t len = pigeon_cobs_encode(plain, plain_len, out);

  zassert_equal(len, want_len, "length for a %u-byte input", (unsigned int)plain_len);
  zassert_mem_equal(out, want, want_len);
}

ZTEST_SUITE(nidd_log, NULL, NULL, NULL, NULL, NULL);

ZTEST(nidd_log, test_cobs_golden_vectors) {
  static uint8_t plain[260];
  static uint8_t want[262];
  size_t p;
  size_t w;

  check_vector((uint8_t[]){0x00}, 1, (uint8_t[]){0x01, 0x01}, 2);
  check_vector((uint8_t[]){0x00, 0x00}, 2, (uint8_t[]){0x01, 0x01, 0x01}, 3);
  check_vector((uint8_t[]){0x00, 0x11, 0x00}, 3, (uint8_t[]){0x01, 0x02, 0x11, 0x01}, 4);
  check_vector(
      (uint8_t[]){0x11, 0x22, 0x00, 0x33}, 4, (uint8_t[]){0x03, 0x11, 0x22, 0x02, 0x33}, 5
  );
  check_vector(
      (uint8_t[]){0x11, 0x22, 0x33, 0x44}, 4, (uint8_t[]){0x05, 0x11, 0x22, 0x33, 0x44}, 5
  );
  check_vector(
      (uint8_t[]){0x11, 0x00, 0x00, 0x00}, 4, (uint8_t[]){0x02, 0x11, 0x01, 0x01, 0x01}, 5
  );

  /* 01..fe: one full block. */
  p = run(plain, 0x01, 0xfe);
  want[0] = 0xff;
  w = 1 + run(&want[1], 0x01, 0xfe);
  check_vector(plain, p, want, w);

  /* 00..fe: a zero, then one full block. */
  p = run(plain, 0x00, 0xfe);
  want[0] = 0x01;
  want[1] = 0xff;
  w = 2 + run(&want[2], 0x01, 0xfe);
  check_vector(plain, p, want, w);

  /* 01..ff: a full block, then one byte past it. */
  p = run(plain, 0x01, 0xff);
  want[0] = 0xff;
  w = 1 + run(&want[1], 0x01, 0xfe);
  want[w++] = 0x02;
  want[w++] = 0xff;
  check_vector(plain, p, want, w);

  /* 02..ff 00: a full block, then a trailing zero. */
  p = run(plain, 0x02, 0xff);
  plain[p++] = 0x00;
  want[0] = 0xff;
  w = 1 + run(&want[1], 0x02, 0xff);
  want[w++] = 0x01;
  want[w++] = 0x01;
  check_vector(plain, p, want, w);

  /* 03..ff 00 01: a block of 253 ended by a zero. */
  p = run(plain, 0x03, 0xff);
  plain[p++] = 0x00;
  plain[p++] = 0x01;
  want[0] = 0xfe;
  w = 1 + run(&want[1], 0x03, 0xff);
  want[w++] = 0x02;
  want[w++] = 0x01;
  check_vector(plain, p, want, w);
}

ZTEST(nidd_log, test_cobs_never_emits_zero) {
  for (int round = 0; round < 500; round++) {
    size_t n = 1 + rng() % (LOG_RECORDS_MAX + 1);
    /* Every other round is mostly zeros, the case COBS spends the most code bytes on. */
    uint32_t zero_odds = round % 2 ? 2 : 64;

    for (size_t i = 0; i < n; i++) {
      in[i] = rng() % zero_odds ? (uint8_t)rng() : 0;
    }

    size_t len = pigeon_cobs_encode(in, n, out);

    zassert_true(
        len <= PIGEON_COBS_MAX(n), "%u bytes encoded to %u", (unsigned int)n, (unsigned int)len
    );
    zassert_is_null(memchr(out, 0, len), "a NUL in the encoding of %u bytes", (unsigned int)n);
    zassert_equal(cobs_decode(out, len, back), (int)n);
    zassert_mem_equal(back, in, n);
  }
}

ZTEST(nidd_log, test_cobs_worst_case_fills_a_log_frame) {
  memset(in, 0x5a, sizeof(in));

  /* 1255 nonzero bytes are four full blocks and a fifth: 1260, so a frame of the type byte, an
   * 11-byte sequence, the encoding byte and the records is 1273, the modem's largest. */
  zassert_equal(pigeon_cobs_encode(in, LOG_RECORDS_MAX, out), 1260);
  zassert_equal(1 + 11 + 1 + 1260, 1273);
  zassert_equal(pigeon_cobs_encode(in, 1256, out), 1261);
  zassert_equal(pigeon_cobs_encode(in, 0, out), 1);
  zassert_equal(out[0], 0x01);
}

RING_BUF_DECLARE(rb, 64);

static void put_record(uint8_t tag, size_t len) {
  uint8_t rec[64];

  memset(rec, tag, len);
  zassert_ok(pigeon_log_records_put(&rb, rec, len));
}

ZTEST(nidd_log, test_take_returns_whole_records_only) {
  uint8_t got[64];

  ring_buf_reset(&rb);
  put_record(0xa1, 10);
  put_record(0xb2, 20);

  /* Room for the first and part of the second: only the first comes out. */
  zassert_equal(pigeon_log_records_take(&rb, got, 25), 10);
  for (size_t i = 0; i < 10; i++) {
    zassert_equal(got[i], 0xa1);
  }
  /* Room smaller than the next record takes nothing and leaves it. */
  zassert_equal(pigeon_log_records_take(&rb, got, 19), 0);
  zassert_equal(pigeon_log_records_take(&rb, got, 20), 20);
  zassert_equal(got[19], 0xb2);
  zassert_true(ring_buf_is_empty(&rb));
}

ZTEST(nidd_log, test_take_keeps_order) {
  uint8_t got[64];

  ring_buf_reset(&rb);
  put_record(0x01, 3);
  put_record(0x02, 4);
  put_record(0x03, 5);

  zassert_equal(pigeon_log_records_take(&rb, got, sizeof(got)), 12);
  zassert_mem_equal(got, ((uint8_t[]){1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 3}), 12);

  /* Wrapped past the ring's end, records still come out whole and in order. */
  for (int round = 0; round < 20; round++) {
    put_record((uint8_t)(0x40 + round), 13);
    put_record((uint8_t)(0x80 + round), 7);
    zassert_equal(pigeon_log_records_take(&rb, got, sizeof(got)), 20);
    zassert_equal(got[0], 0x40 + round);
    zassert_equal(got[12], 0x40 + round);
    zassert_equal(got[13], 0x80 + round);
    zassert_equal(got[19], 0x80 + round);
  }
}

ZTEST(nidd_log, test_full_ring_drops_the_new_record_whole) {
  uint8_t rec[64];
  uint8_t got[64];

  ring_buf_reset(&rb);
  put_record(0x11, 40);
  memset(rec, 0x22, sizeof(rec));

  uint32_t space = ring_buf_space_get(&rb);

  /* One byte more than the space left, counting its header, changes nothing. */
  zassert_equal(pigeon_log_records_put(&rb, rec, space - PIGEON_LOG_RECORD_HEADER + 1), -ENOSPC);
  zassert_equal(ring_buf_space_get(&rb), space);
  zassert_ok(pigeon_log_records_put(&rb, rec, space - PIGEON_LOG_RECORD_HEADER));
  zassert_equal(ring_buf_space_get(&rb), 0);
  zassert_equal(pigeon_log_records_put(&rb, rec, 0), -EINVAL);

  zassert_equal(
      pigeon_log_records_take(&rb, got, sizeof(got)), 40 + space - PIGEON_LOG_RECORD_HEADER
  );
  zassert_equal(got[39], 0x11);
  zassert_equal(got[40], 0x22);
}

ZTEST(nidd_log, test_take_from_empty_is_zero) {
  uint8_t got[8];

  ring_buf_reset(&rb);
  zassert_equal(pigeon_log_records_take(&rb, got, sizeof(got)), 0);
  zassert_equal(pigeon_log_records_take(&rb, got, 0), 0);
}
