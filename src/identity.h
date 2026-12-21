#ifndef IDENTITY_H
#define IDENTITY_H
#include "buf.h"
#include <stddef.h>
#include <stdint.h>

/* Relay identity: the relay's own keypair, used to sign
 * relay-authored events (NIP-43 member list kind 13534,
 * role definitions kind 33534, join/leave notices
 * 8000/8001). The secret key comes from the
 * identity_key_hex option when set, else NOSTRC_RELAY_KEY
 * (hex64), else from <data_dir>/relay.key,
 * created with mode 0600 on first open. */
int identity_init(const char *data_dir);
int identity_ready(void);
/* Fill out with OS randomness. 0 ok, -1 fail. */
int identity_random(uint8_t *out, size_t len);
void identity_pubkey_hex(char out[65]);

/* Build and sign an event with empty content. tags_json
 * is a JSON array of tag arrays, already escaped, e.g.
 * [["-"],["member","<hex>"]]. created_at is forced past
 * the previous relay event of the same kind so a
 * replaceable/addressable update in the same second
 * always wins. On success out holds the raw event JSON
 * (NUL-terminated, len excludes the NUL). 0 ok, -1 fail. */
int identity_sign(int kind, const char *tags_json, buf *out);
#endif
