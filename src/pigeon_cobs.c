/*
 * COBS encode for NIDD LOG frames; see pigeon_cobs.h. Each block is a code byte, its length plus
 * one, then up to 254 nonzero bytes; a code under 0xff stands for a 0x00 after its block unless
 * the input ends there.
 */
#include "pigeon_cobs.h"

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
