#ifndef PIDGEIOT_PIGEON_NIDD_FOTA_H_
#define PIDGEIOT_PIGEON_NIDD_FOTA_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * The pure half of a NIDD firmware pull (docs/api.md in the pidgeiot repository, "NIDD frames":
 * FOTA_REQ and FOTA_CHUNK): one request's bookkeeping, both frames, and when to ask again. It
 * touches no modem, so native_sim tests it; pigeon_nidd.c sends, waits and holds the lock.
 *
 * The platform keeps no transfer state and answers each FOTA_REQ in the tail of that uplink, so
 * every lost or late reply is the device's to repair: it asks again from the first chunk still
 * missing, and a chunk is accepted once, by image and offset, however many copies arrive.
 */

#define PIGEON_NIDD_FOTA_REQ 0x05
#define PIGEON_NIDD_FOTA_CHUNK 0x84
/* Image bytes in every FOTA_CHUNK but an image's last, a multiple of the 4-byte write block. */
#define PIGEON_NIDD_FOTA_CHUNK_BYTES 1280
/* The most chunks one FOTA_REQ asks for. */
#define PIGEON_NIDD_FOTA_SLOTS_MAX 4
/* An image is named by the first 16 hex characters of its sha256. */
#define PIGEON_NIDD_FOTA_SHA16 16
/* The type byte, the name, a space, 7 offset digits, a space, 4 length digits and a newline. */
#define PIGEON_NIDD_FOTA_REQ_MAX 31

/* A FOTA_CHUNK body, pointing into the frame it was parsed from. */
struct pigeon_nidd_fota_chunk {
  const uint8_t *sha16;
  uint32_t offset;
  uint32_t total;
  /* The image bytes, COBS-encoded. */
  const uint8_t *data;
  size_t data_len;
};

/* One FOTA_REQ's worth of image: want bytes from start into buf, in 1280-byte slots. */
struct pigeon_nidd_fota_pull {
  char sha16[PIGEON_NIDD_FOTA_SHA16];
  uint32_t start;
  uint32_t want;
  uint8_t *buf;
  uint8_t slots;
  uint8_t filled; /* a bit per slot */
  uint32_t total; /* the <total> of the first chunk accepted */
  bool none;      /* the platform answered FOTA_NONE */
  uint8_t idle_sends; /* requests since the last accepted chunk */
  uint8_t max_sends;
  uint32_t resend_ms;
  int64_t last_ms; /* the last request sent or chunk accepted */
};

enum pigeon_nidd_fota_step {
  PIGEON_NIDD_FOTA_SEND, /* send pigeon_nidd_fota_request(), then ask again */
  PIGEON_NIDD_FOTA_WAIT, /* nothing to do before *until */
  PIGEON_NIDD_FOTA_DONE,
  PIGEON_NIDD_FOTA_NONE,
  PIGEON_NIDD_FOTA_TIMEOUT,
};

enum pigeon_nidd_fota_verdict {
  PIGEON_NIDD_FOTA_ACCEPTED,
  PIGEON_NIDD_FOTA_OTHER_IMAGE,
  PIGEON_NIDD_FOTA_NOT_OUTSTANDING,
  PIGEON_NIDD_FOTA_REPEAT,
  PIGEON_NIDD_FOTA_BAD_BODY,
};

/*
 * Starts a pull of want bytes (1 to 4 x 1280) at offset of the image whose sha256 is the hex
 * string sha256. Asks again resend_ms after the last request or accepted chunk, and gives up
 * after max_sends requests in a row with no chunk.
 */
void pigeon_nidd_fota_begin(
    struct pigeon_nidd_fota_pull *p, const char *sha256, uint32_t offset, uint8_t *buf,
    uint32_t want, uint32_t resend_ms, uint8_t max_sends
);

/*
 * What to do at now_ms. SEND counts a request, so call it once per request sent, and
 * pigeon_nidd_fota_sent() once that request has left; WAIT sets *until_ms.
 */
enum pigeon_nidd_fota_step pigeon_nidd_fota_next(
    struct pigeon_nidd_fota_pull *p, int64_t now_ms, int64_t *until_ms
);

/* Starts the quiet time from a request's send returning, since opening the connection for it can
 * take seconds that no reply could have used. */
void pigeon_nidd_fota_sent(struct pigeon_nidd_fota_pull *p, int64_t now_ms);

/* Writes the FOTA_REQ for the first missing chunk to the end of the pull into out, which holds
 * PIGEON_NIDD_FOTA_REQ_MAX. Returns its length. */
size_t pigeon_nidd_fota_request(const struct pigeon_nidd_fota_pull *p, uint8_t *out);

/* Parses a FOTA_CHUNK body: the frame past its type byte, the tag already verified and cut off.
 * Returns 0, or -EINVAL when it is not `<sha16> <offset> <total>\n` and at least one byte. */
int pigeon_nidd_fota_parse(const uint8_t *body, size_t len, struct pigeon_nidd_fota_chunk *c);

/* Decodes c into its slot of buf if it is a chunk this pull is still missing, of exactly the
 * length that slot holds. */
enum pigeon_nidd_fota_verdict pigeon_nidd_fota_accept(
    struct pigeon_nidd_fota_pull *p, const struct pigeon_nidd_fota_chunk *c, int64_t now_ms
);

/* Whether a STATUS FOTA_NONE answers this pull: its argument is the first 8 hex characters of
 * the image's sha16, as a number, and one naming another image answers a late copy of an older
 * request. */
bool pigeon_nidd_fota_none_names(const struct pigeon_nidd_fota_pull *p, uint32_t arg);

/* Whether the radio may go once this pull ends: it failed, or it brought the image's last byte.
 * After any other pull the next request follows at once, on the same connection, or the loop
 * stops and pigeon_transport_download_firmware_done() lets the radio go. */
bool pigeon_nidd_fota_release_due(const struct pigeon_nidd_fota_pull *p);

#endif /* PIDGEIOT_PIGEON_NIDD_FOTA_H_ */
