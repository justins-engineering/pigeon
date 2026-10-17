#ifndef PIDGEIOT_PIGEON_LOG_RECORDS_H_
#define PIDGEIOT_PIGEON_LOG_RECORDS_H_

#include <stddef.h>
#include <stdint.h>
#include <zephyr/sys/ring_buffer.h>

/*
 * Whole log records in a ring buffer, each behind a 2-byte little-endian length, so a NIDD LOG
 * frame never starts or ends mid-record: a lost or repeated frame then loses or repeats whole
 * records, and the host decoder never meets a fragment. One producer and one consumer, as
 * ring_buf allows without a lock: each put commits once, at its end, so the consumer never sees
 * part of a record.
 */

/* Bytes in front of every record. */
#define PIGEON_LOG_RECORD_HEADER 2

/*
 * Puts one record whole, or nothing. Returns 0, -EINVAL for an empty record or one over 65535
 * bytes, or -ENOSPC when the ring cannot hold it.
 */
int pigeon_log_records_put(struct ring_buf *rb, const uint8_t *rec, size_t len);

/*
 * Moves whole records, oldest first and without their headers, into out until the next would
 * not fit in room. Returns the bytes written, 0 when the ring is empty or its oldest record is
 * larger than room.
 */
size_t pigeon_log_records_take(struct ring_buf *rb, uint8_t *out, size_t room);

#endif /* PIDGEIOT_PIGEON_LOG_RECORDS_H_ */
