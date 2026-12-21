#ifndef POW_H
#define POW_H
#include "event.h"

/* NIP-13 proof of work. The relay minimum comes from
 * the min_pow option when options were passed, else the
 * NOSTRC_MIN_POW environment variable (leading zero bits
 * required in the event id); 0 or unset means no minimum,
 * which is also what NIP-11 reports as
 * limitation.min_pow_difficulty. Read once per process. */
int pow_min_difficulty(void);
/* Leading zero bits of a 32-byte id. */
int pow_difficulty(const uint8_t id[32]);
/* With a minimum set, an event must carry a nonce tag
 * ["nonce", <value>, <committed difficulty>] whose
 * committed difficulty reaches the minimum and whose id
 * actually reaches the commitment (no lucky ids with a
 * low or missing commitment). 0 ok, -1 invalid; *reason
 * gets a static "pow: ..." message. */
int pow_validate(const event *ev, const char **reason);
#endif
