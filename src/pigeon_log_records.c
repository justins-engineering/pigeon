/* Whole log records in a ring buffer; see pigeon_log_records.h. */
#include "pigeon_log_records.h"

#include <errno.h>
#include <string.h>

int pigeon_log_records_put(struct ring_buf *rb, const uint8_t *rec, size_t len) {
  if (len == 0 || len > UINT16_MAX) {
    return -EINVAL;
  }
  if (ring_buf_space_get(rb) < PIGEON_LOG_RECORD_HEADER + len) {
    return -ENOSPC;
  }

  uint8_t header[PIGEON_LOG_RECORD_HEADER] = {(uint8_t)len, (uint8_t)(len >> 8)};
  uint8_t *dst;
  uint32_t claimed = 0;
  const uint8_t *parts[] = {header, rec};
  size_t sizes[] = {sizeof(header), len};

  /* Claimed in pieces and finished once, so the consumer never sees a header without its
   * record. */
  for (size_t p = 0; p < 2; p++) {
    size_t done = 0;

    while (done < sizes[p]) {
      uint32_t got = ring_buf_put_claim(rb, &dst, (uint32_t)(sizes[p] - done));

      memcpy(dst, parts[p] + done, got);
      done += got;
      claimed += got;
    }
  }
  (void)ring_buf_put_finish(rb, claimed);

  return 0;
}

size_t pigeon_log_records_take(struct ring_buf *rb, uint8_t *out, size_t room) {
  size_t used = 0;
  uint8_t header[PIGEON_LOG_RECORD_HEADER];

  while (ring_buf_peek(rb, header, sizeof(header)) == sizeof(header)) {
    size_t len = header[0] | (size_t)header[1] << 8;

    if (len > room - used) {
      break;
    }
    (void)ring_buf_get(rb, header, sizeof(header));
    (void)ring_buf_get(rb, out + used, (uint32_t)len);
    used += len;
  }

  return used;
}
