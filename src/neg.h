#ifndef NEG_H
#define NEG_H
#include "filter.h"
#include "privacy.h"
typedef struct neg_session neg_session;
/* Open a session over events matching filter. filter_key is
 * the filter JSON text, used for the shared set cache. */
neg_session *neg_open(store *s,const filter *f,const char *filter_key,
                      const viewer *viewer);
/* Reconcile one hex message; returns malloc'd hex reply or
 * NULL when done. Sets *err on malformed input. */
char *neg_reconcile(neg_session *ns,const char *msg_hex,int *err);
void neg_close(neg_session *ns);
#endif
