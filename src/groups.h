#ifndef GROUPS_H
#define GROUPS_H
#include "event.h"
#include "filter.h"
#include <stddef.h>
#include <stdint.h>

struct nostrc_relay;

/* NIP-29 relay-based groups. State (groups, members with
 * roles, pending invite codes) persists in
 * <data_dir>/groups.tsv, rewritten on every change. The
 * relay signs group metadata 39000, admins 39001, members
 * 39002 and roles 39003 with its own identity. One relay
 * per process is assumed, like admin.c. */
void groups_init(struct nostrc_relay *relay, const char *data_dir);

/* Group gate for one verified EVENT, run in the verify
 * stage like the NIP-43 join/leave handling. Returns:
 *   0  not consumed: store/fanout as usual (plain content,
 *      or a moderation event 9000-9006 already applied)
 *   1  consumed by the relay (create/delete group, invite,
 *      join, leave): OK true, never stored or fanned out,
 *      so invite codes never leak through REQ
 *  -1  rejected; reason holds the OK false message
 * Content carrying an "h" tag for a known group is gated
 * here too: restricted groups only accept members, and a
 * supported_kinds list limits the kinds. An "h" tag naming
 * no known group is plain content (other NIPs use it). */
int groups_handle(const event *ev, char *reason, size_t reason_len);

/* Visibility of an event that may belong to a group:
 * metadata 39000-39003 is public; anything else with an
 * "h" tag naming a private group is only visible when one
 * of the viewer's authenticated pubkeys is a member. */
/* Any filter asking by #h for a private group the viewer
 * is not a member of: REQ answers its public part with an
 * AUTH challenge and the NIP-67 "auth" EOSE hint. */
int groups_filter_needs_auth(filter *filters, int nfilters,
                             const uint8_t (*pubs)[32], int npubs);
int groups_visible(const uint8_t (*pubs)[32], int npubs,
                   int kind, const tagv *tags, int ntags);
#endif
