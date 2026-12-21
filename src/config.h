#ifndef CONFIG_H
#define CONFIG_H
/* Thread configuration for the relay pipeline.
 * Every stage count is controllable: flags on the binary,
 * NOSTRC_*_THREADS environment variables, or keys in a
 * relay.toml-style file (net_threads, verify_threads,
 * write_threads, query_threads). 0 = default from cores. */
#include "../include/nostrc.h"

/* Fill defaults from online cores, then apply environment. */
void config_defaults(nostrc_threads *t);
/* Apply key = value lines from a TOML-ish file. Missing file
 * is fine (returns 0); returns -1 only on unreadable values. */
int config_load_file(nostrc_threads *t,const char *path);
/* Clamp to sane ranges (1..64, write 1..16). */
void config_clamp(nostrc_threads *t);
#endif
