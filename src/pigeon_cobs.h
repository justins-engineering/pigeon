#ifndef PIDGEIOT_PIGEON_COBS_H_
#define PIDGEIOT_PIGEON_COBS_H_

#include <stddef.h>
#include <stdint.h>

/*
 * Consistent Overhead Byte Stuffing without the trailing 0x00 delimiter, the encoding of a NIDD
 * LOG frame's records (docs/api.md in the pidgeiot repository, "NIDD frames"): the carrier
 * delimits frames, and the platform's frames must hold no NUL. dovecote's cobs_decode is the
 * other half, and both repositories test the same golden vectors.
 */

/* The most bytes encoding n bytes can produce. */
#define PIGEON_COBS_MAX(n) ((n) + (n) / 254 + 1)

/*
 * Encodes n bytes of in into out, which holds PIGEON_COBS_MAX(n). Returns the encoded length;
 * the output holds no 0x00.
 */
size_t pigeon_cobs_encode(const uint8_t *in, size_t n, uint8_t *out);

#endif /* PIDGEIOT_PIGEON_COBS_H_ */
