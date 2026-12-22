#ifndef ADMIN_H
#define ADMIN_H
#include "buf.h"
#include <stddef.h>
#include <stdint.h>
#include "yyjson.h"

struct nostrc_relay;

/* NIP-86 relay management: ban/allow lists for pubkeys,
 * events, kinds and IPs, relay name/description/icon,
 * and the NIP-43 members/roles/invite claims the RPC
 * administers. State persists in <data_dir>/management.tsv
 * and is rewritten on every change. One relay per process
 * is assumed, like the env-based admin list in httpauth.c. */
void admin_init(struct nostrc_relay *relay, const char *data_dir);

/* EVENT gate: nonzero when management blocks this event
 * (banned pubkey/event, disallowed kind, or an allowlist
 * exists and the author is not on it). */
int admin_event_blocked(const uint8_t pub[32], const uint8_t id[32],
                        int kind);
int admin_ip_blocked(const char *ip);

/* Relay info override ("name"/"description"/"icon") set
 * via RPC, malloc'd, or NULL when unset. */
char *admin_info(const char *key);

/* NIP-43 join/leave (kinds 28934/28936). Join consumes a
 * valid invite claim and adds the member; returns 0 when
 * the author is a member afterwards (already-member is
 * success), -1 for a missing/invalid claim. Both publish
 * the relay-signed member list (13534) and notice
 * (8000/8001) when membership changes. */
int admin_join(const uint8_t pub[32], const char *claim);
void admin_leave(const uint8_t pub[32]);

/* NIP-43 invite: mint a claim, register it, and sign the
 * ephemeral kind 28935 invite event carrying it. The raw
 * event JSON goes to out (not stored; deliver only to the
 * requesting connection) and the claim code to claim_out.
 * 0 ok, -1 when the pending-claims ceiling is hit. */
int admin_invite(buf *out, char claim_out[64]);
int admin_claim_valid(const char *claim);

/* Dispatch one authenticated RPC method. params is the
 * JSON array from the request (may be NULL). Fills reply
 * with the {"result":...,"error":...} body and returns
 * the HTTP status (200, or 400 for bad params/method). */
/* Console (operator) ban list access, same state as RPC. */
void admin_console_ban(const char *pubhex, const char *reason);
int admin_console_unban(const char *pubhex);
int admin_console_is_banned(const char *pubhex);
/* Malloc'd "pubhex\treason\n" lines, caller frees. */
char *admin_console_ban_list(void);
int admin_rpc(const char *method, yyjson_val *params, buf *reply);
#endif
