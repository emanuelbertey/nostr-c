#ifndef DELEGATION_H
#define DELEGATION_H
#include "event.h"

/* NIP-26 delegated event signing. An event without a
 * delegation tag passes. With one, the tag must be
 * ["delegation", <delegator pubkey hex64>, <conditions>,
 * <token hex128>] where the token is the delegator's
 * Schnorr signature over sha256 of
 * "nostr:delegation:<delegatee pubkey hex>:<conditions>"
 * and the conditions (kind=<n> alternatives,
 * created_at><ts>, created_at<<ts>, joined by '&') must
 * hold for this event. 0 ok, -1 invalid; *reason gets a
 * static message naming NIP-26. */
int delegation_validate(const event *ev, const char **reason);
#endif
