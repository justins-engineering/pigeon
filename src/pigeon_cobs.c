/*
 * COBS for NIDD LOG and FOTA_CHUNK frames; see pigeon_cobs.h. Each block is a code byte, its
 * length plus one, then up to 254 nonzero bytes; a code under 0xff stands for a 0x00 after its
 * block unless the input ends there.
 */
#include "pigeon_cobs.h"

#include <errno.h>

size_t pigeon_cobs_encode(const uint8_t *in, size_t n, uint8_t *out) {
  size_t code_at = 0;
  size_t len = 1;
  uint8_t code = 1;

  for (size_t i = 0; i < n; i++) {
    if (in[i] == 0) {
      out[code_at] = code;
      code_at = len++;
      code = 1;
      continue;
    }
    out[len++] = in[i];
    code++;
    /* A full block carries no implied zero, so a zero or more data after it opens a new one. */
    if (code == 0xff && i + 1 < n) {
      out[code_at] = code;
      code_at = len++;
      code = 1;
    }
  }
  out[code_at] = code;

  return len;
}

int pigeon_cobs_decode(const uint8_t *in, size_t n, uint8_t *out, size_t cap) {
  size_t i = 0;
  size_t len = 0;

  while (i < n) {
    uint8_t code = in[i++];

    if (code == 0 || code - 1 > n - i) {
      return -EINVAL;
    }
    for (uint8_t k = 1; k < code; k++) {
      if (in[i] == 0 || len == cap) {
        return -EINVAL;
      }
      out[len++] = in[i++];
    }
    if (code != 0xff && i < n) {
      if (len == cap) {
        return -EINVAL;
      }
      out[len++] = 0;
    }
  }

  return (int)len;
}
