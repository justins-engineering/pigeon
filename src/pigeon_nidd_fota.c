/*
 * The pure half of a NIDD firmware pull; see pigeon_nidd_fota.h.
 */
#include "pigeon_nidd_fota.h"

#include <errno.h>
#include <string.h>
#include <zephyr/sys/util.h>

#include "pigeon_cobs.h"

/* Images cap at 2 MiB, so an offset or a total has at most 7 digits. */
#define PIGEON_NIDD_FOTA_DIGITS 7

static bool pigeon_nidd_fota_complete(const struct pigeon_nidd_fota_pull *p) {
  return p->filled == BIT_MASK(p->slots);
}

static uint8_t pigeon_nidd_fota_first_missing(const struct pigeon_nidd_fota_pull *p) {
  uint8_t k = 0;

  while (k < p->slots && (p->filled & BIT(k))) {
    k++;
  }
  return k;
}

void pigeon_nidd_fota_begin(
    struct pigeon_nidd_fota_pull *p, const char *sha256, uint32_t offset, uint8_t *buf,
    uint32_t want, uint32_t resend_ms, uint8_t max_sends
) {
  *p = (struct pigeon_nidd_fota_pull){
      .start = offset,
      .want = want,
      .buf = buf,
      .slots = (uint8_t)DIV_ROUND_UP(want, PIGEON_NIDD_FOTA_CHUNK_BYTES),
      .max_sends = max_sends,
      .resend_ms = resend_ms,
  };
  memcpy(p->sha16, sha256, PIGEON_NIDD_FOTA_SHA16);
}

enum pigeon_nidd_fota_step pigeon_nidd_fota_next(
    struct pigeon_nidd_fota_pull *p, int64_t now_ms, int64_t *until_ms
) {
  if (pigeon_nidd_fota_complete(p)) {
    return PIGEON_NIDD_FOTA_DONE;
  }
  if (p->none) {
    return PIGEON_NIDD_FOTA_NONE;
  }
  /* Only the first request goes at once: the rest of a reply may still be on its way. */
  if ((p->idle_sends > 0 || p->filled) && now_ms < p->last_ms + p->resend_ms) {
    *until_ms = p->last_ms + p->resend_ms;
    return PIGEON_NIDD_FOTA_WAIT;
  }
  if (p->idle_sends >= p->max_sends) {
    return PIGEON_NIDD_FOTA_TIMEOUT;
  }
  p->idle_sends++;
  return PIGEON_NIDD_FOTA_SEND;
}

void pigeon_nidd_fota_sent(struct pigeon_nidd_fota_pull *p, int64_t now_ms) {
  p->last_ms = now_ms;
}

/* Writes n in decimal at out. Returns the digits written. */
static size_t pigeon_nidd_fota_put_number(uint8_t *out, uint32_t n) {
  uint8_t digits[10];
  size_t len = 0;

  do {
    digits[len++] = (uint8_t)('0' + n % 10);
    n /= 10;
  } while (n);

  for (size_t i = 0; i < len; i++) {
    out[i] = digits[len - 1 - i];
  }
  return len;
}

size_t pigeon_nidd_fota_request(const struct pigeon_nidd_fota_pull *p, uint8_t *out) {
  uint32_t from = p->start + pigeon_nidd_fota_first_missing(p) * PIGEON_NIDD_FOTA_CHUNK_BYTES;
  size_t len = 1 + PIGEON_NIDD_FOTA_SHA16;

  out[0] = PIGEON_NIDD_FOTA_REQ;
  memcpy(&out[1], p->sha16, PIGEON_NIDD_FOTA_SHA16);
  out[len++] = ' ';
  len += pigeon_nidd_fota_put_number(&out[len], from);
  out[len++] = ' ';
  len += pigeon_nidd_fota_put_number(&out[len], p->start + p->want - from);
  out[len++] = '\n';

  return len;
}

/* 1 to 7 digits, then exactly end. Returns the bytes read with end, or 0. */
static size_t pigeon_nidd_fota_number(const uint8_t *s, size_t len, uint8_t end, uint32_t *out) {
  uint32_t n = 0;
  size_t i = 0;

  while (i < len && i < PIGEON_NIDD_FOTA_DIGITS && s[i] >= '0' && s[i] <= '9') {
    n = n * 10 + (s[i] - '0');
    i++;
  }
  if (i == 0 || i == len || s[i] != end) {
    return 0;
  }
  *out = n;
  return i + 1;
}

int pigeon_nidd_fota_parse(const uint8_t *body, size_t len, struct pigeon_nidd_fota_chunk *c) {
  size_t at = PIGEON_NIDD_FOTA_SHA16 + 1;
  size_t used;

  if (len <= at || body[PIGEON_NIDD_FOTA_SHA16] != ' ') {
    return -EINVAL;
  }
  for (size_t i = 0; i < PIGEON_NIDD_FOTA_SHA16; i++) {
    if (!((body[i] >= '0' && body[i] <= '9') || (body[i] >= 'a' && body[i] <= 'f'))) {
      return -EINVAL;
    }
  }

  used = pigeon_nidd_fota_number(&body[at], len - at, ' ', &c->offset);
  if (!used) {
    return -EINVAL;
  }
  at += used;
  used = pigeon_nidd_fota_number(&body[at], len - at, '\n', &c->total);
  if (!used || at + used == len) {
    return -EINVAL;
  }
  at += used;

  c->sha16 = body;
  c->data = &body[at];
  c->data_len = len - at;

  return 0;
}

enum pigeon_nidd_fota_verdict pigeon_nidd_fota_accept(
    struct pigeon_nidd_fota_pull *p, const struct pigeon_nidd_fota_chunk *c, int64_t now_ms
) {
  uint32_t end = p->start + p->want;

  if (memcmp(c->sha16, p->sha16, PIGEON_NIDD_FOTA_SHA16) != 0) {
    return PIGEON_NIDD_FOTA_OTHER_IMAGE;
  }
  if (c->offset < p->start || c->offset >= end ||
      (c->offset - p->start) % PIGEON_NIDD_FOTA_CHUNK_BYTES != 0) {
    return PIGEON_NIDD_FOTA_NOT_OUTSTANDING;
  }

  uint8_t k = (uint8_t)((c->offset - p->start) / PIGEON_NIDD_FOTA_CHUNK_BYTES);
  size_t room = MIN(PIGEON_NIDD_FOTA_CHUNK_BYTES, end - c->offset);

  if (p->filled & BIT(k)) {
    return PIGEON_NIDD_FOTA_REPEAT;
  }
  /* A partial decode leaves the slot unfilled, so the next copy overwrites it. */
  if ((p->total && c->total != p->total) ||
      pigeon_cobs_decode(c->data, c->data_len, &p->buf[c->offset - p->start], room) !=
          (int)room) {
    return PIGEON_NIDD_FOTA_BAD_BODY;
  }

  p->filled |= BIT(k);
  p->total = c->total;
  p->idle_sends = 0;
  p->last_ms = now_ms;

  return PIGEON_NIDD_FOTA_ACCEPTED;
}

bool pigeon_nidd_fota_none_names(const struct pigeon_nidd_fota_pull *p, uint32_t arg) {
  uint32_t mine = 0;

  /* pigeon_transport_firmware_target() admits only lowercase hex. */
  for (size_t i = 0; i < 8; i++) {
    char ch = p->sha16[i];

    mine = mine << 4 | (uint32_t)(ch <= '9' ? ch - '0' : ch - 'a' + 10);
  }
  return mine == arg;
}

bool pigeon_nidd_fota_release_due(const struct pigeon_nidd_fota_pull *p) {
  return !pigeon_nidd_fota_complete(p) || p->start + p->want >= p->total;
}
