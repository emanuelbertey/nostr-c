#ifndef HTTPAUTH_H
#define HTTPAUTH_H
#include <stddef.h>

/* NIP-98 HTTP auth for the management RPC endpoint:
 * the Authorization header carries "Nostr <base64>" of a
 * signed kind 27235 event binding the exact URL, method
 * and payload hash, created within the last minute, from
 * a pubkey listed in the admins_csv option (else
 * NOSTRC_ADMINS, comma/space separated
 * hex64). Returns the HTTP status and fills reply with a
 * JSON body ({"result":...,"error":...}). Any auth
 * failure is 401; authenticated calls dispatch to the
 * NIP-86 management methods in admin.c. */
int httpauth_rpc(const char *method, const char *target,
                 const char *host, const char *auth_header,
                 const char *body, size_t bodylen,
                 char *reply, size_t cap);
#endif
