#ifndef VALIDATE_H
#define VALIDATE_H
#include "event.h"

/* Per-kind and per-tag shape validation beyond the kinds in
 * event.c: NIP-03 (1040), NIP-04 (4), NIP-14 (subject),
 * NIP-18 (6/16/q), NIP-25 (7/17), NIP-30 (emoji/30030),
 * NIP-31 (alt), NIP-36 (content-warning), NIP-38 (30315),
 * NIP-39 (10011), NIP-46 (24133), NIP-58 (8/10008/30008/
 * 30009), NIP-59 (13/1059/21059).
 * 0 ok, -1 invalid; *reason gets a static message. */
int validate_kinds(const event *ev, const char **reason);
#endif
