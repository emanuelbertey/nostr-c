#ifndef VALIDATE_H
#define VALIDATE_H
#include "event.h"

/* Per-kind and per-tag shape validation beyond the kinds in
 * event.c: NIP-03 (1040), NIP-04 (4), NIP-14 (subject),
 * NIP-18 (6/16/q), NIP-25 (7/17), NIP-30 (emoji/30030),
 * NIP-31 (alt), NIP-36 (content-warning), NIP-38 (30315),
 * NIP-39 (10011), NIP-46 (24133), NIP-58 (8/10008/30008/
 * 30009), NIP-59 (13/1059/21059), plus validate2.c
 * (NIP-32/34/35/37/51/52), validate3.c
 * (NIP-54/56/64/72), validate4.c (NIP-22/23/53/68/71/
 * 73/88/99), validate5.c (NIP-15/28/69/82),
 * validate6.c (NIP-84/85/89/94) and validate7.c
 * (NIP-47/57/75), validate8.c (NIP-60/61/87/90/96),
 * validate9.c (NIP-5A/7D/A0/A4/B0/B7) and validate10.c
 * (NIP-C0/C7/CC/CD/F4) for their kinds.
 * 0 ok, -1 invalid; *reason gets a static message. */
int validate_kinds(const event *ev, const char **reason);
/* Later groups: 0 ok, -1 invalid, 1 not handled. */
int validate_kinds2(const event *ev, const char **reason);
int validate_kinds3(const event *ev, const char **reason);
int validate_kinds4(const event *ev, const char **reason);
int validate_kinds5(const event *ev, const char **reason);
int validate_kinds6(const event *ev, const char **reason);
int validate_kinds7(const event *ev, const char **reason);
int validate_kinds8(const event *ev, const char **reason);
int validate_kinds9(const event *ev, const char **reason);
int validate_kinds10(const event *ev, const char **reason);
/* Generic tags from the ninth group: NIP-48 proxy,
 * NIP-A3 payto. 0 ok, -1 invalid. */
int validate_generic9(const event *ev, const char **reason);
/* Generic tags from the sixth group: NIP-92 imeta,
 * NIP-89 client, NIP-05 identifier. 0 ok, -1 invalid. */
int validate_generic6(const event *ev, const char **reason);
/* Generic tags from the seventh group: NIP-57 zap split,
 * NIP-75 goal. 0 ok, -1 invalid. */
int validate_generic7(const event *ev, const char **reason);
/* NIP-73 i/k pairing for kinds 1 and 17. */
int validate_external(const event *ev, const char **reason);
#endif
