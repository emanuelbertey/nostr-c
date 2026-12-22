#ifndef OPTIONS_H
#define OPTIONS_H
#include "../include/nostrc.h"

/* Process-wide relay options set through
 * nostrc_open_options(). One relay per process is
 * assumed, like the identity and management state.
 * Strings are copied; the caller keeps ownership of the
 * nostrc_options it passed in. Nothing here touches the
 * process environment: each consumer asks options first
 * and falls back to its NOSTRC_* variable only when the
 * matching option is unset. */

/* Validate and install options (NULL installs defaults:
 * private-kind gate on, everything else unset). Returns
 * 0 on success, -1 when identity_key_hex is not a valid
 * hex64 secret key or an admins_csv entry is not hex64;
 * on failure the previous options stay installed. */
int options_apply(const nostrc_options *options);
/* Drop installed options (relay close). */
void options_clear(void);
/* Nonzero after a successful options_apply() with a
 * non-NULL struct, until options_clear(). */
int options_present(void);

const char *options_identity_key_hex(void); /* or NULL */
const char *options_public_url(void);       /* or NULL */
const char *options_admins_csv(void);       /* or NULL */
const char *options_name(void);             /* or NULL */
const char *options_description(void);      /* or NULL */
const char *options_icon_url(void);         /* or NULL */
const char *options_contact(void);          /* or NULL */
/* Only meaningful when options_present(): the explicit
 * minimum, 0 = none (overrides NOSTRC_MIN_POW). */
int options_min_pow(void);
/* 1 (default) gates private kinds behind NIP-42 AUTH;
 * 0 serves and accepts them without AUTH. */
int options_private_events(void);
int options_dev_mode(void);
#endif
