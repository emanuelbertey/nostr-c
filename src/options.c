/* Relay options from nostrc_open_options(). See options.h. */
#define _GNU_SOURCE
#include "options.h"
#include "hex.h"
#include <pthread.h>
#include <stdlib.h>
#include <string.h>

static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
static int present;
static int private_events = 1;
static int dev_mode = 0;
static int min_pow;
static char *identity_key_hex, *public_url, *admins_csv;
static char *name, *description, *icon_url, *contact;

static char *dup_or_null(const char *s){
  return s ? strdup(s) : NULL;
}

/* A secret key must be a scalar in [1, curve order). */
static int valid_secret_hex(const char *s){
  static const char order[] =
    "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141";
  if(!s || !is_hex64(s, strlen(s))) return 0;
  int nonzero = 0;
  for(int i = 0; i < 64; i++)
    if(s[i] != '0') nonzero = 1;
  if(!nonzero) return 0;
  /* Case-insensitive compare against the order: normalize
   * by folding A-F to a-f first. */
  char lower[65];
  for(int i = 0; i < 64; i++)
    lower[i] = (s[i] >= 'A' && s[i] <= 'F') ? s[i] + 32 : s[i];
  lower[64] = 0;
  return strcmp(lower, order) < 0;
}
static int valid_admins_csv(const char *csv){
  if(!csv) return 1;
  const char *p = csv;
  while(*p){
    while(*p == ' ' || *p == ',' || *p == ';' || *p == '\t') p++;
    if(!*p) break;
    const char *start = p;
    while(*p && *p != ' ' && *p != ',' && *p != ';' && *p != '\t') p++;
    if(!is_hex64(start, (size_t)(p - start))) return 0;
  }
  return 1;
}

int options_apply(const nostrc_options *options){
  if(options){
    if(options->identity_key_hex &&
       !valid_secret_hex(options->identity_key_hex))
      return -1;
    if(!valid_admins_csv(options->admins_csv)) return -1;
  }
  pthread_mutex_lock(&mu);
  free(identity_key_hex); free(public_url); free(admins_csv);
  free(name); free(description); free(icon_url); free(contact);
  identity_key_hex = public_url = admins_csv = NULL;
  name = description = icon_url = contact = NULL;
  present = options != NULL;
  private_events = 1;
  dev_mode = 0;
  min_pow = 0;
  if(options){
    identity_key_hex = dup_or_null(options->identity_key_hex);
    public_url = dup_or_null(options->public_url);
    admins_csv = dup_or_null(options->admins_csv);
    name = dup_or_null(options->name);
    description = dup_or_null(options->description);
    icon_url = dup_or_null(options->icon_url);
    contact = dup_or_null(options->contact);
    min_pow = options->min_pow;
    if(min_pow < 0) min_pow = 0;
    if(min_pow > 256) min_pow = 256;
    private_events = options->private_events ? 1 : 0;
    dev_mode = options->dev_mode ? 1 : 0;
  }
  pthread_mutex_unlock(&mu);
  return 0;
}
void options_clear(void){
  options_apply(NULL);
}
int options_present(void){ return present; }
const char *options_identity_key_hex(void){ return identity_key_hex; }
const char *options_public_url(void){ return public_url; }
const char *options_admins_csv(void){ return admins_csv; }
const char *options_name(void){ return name; }
const char *options_description(void){ return description; }
const char *options_icon_url(void){ return icon_url; }
const char *options_contact(void){ return contact; }
int options_min_pow(void){ return min_pow; }
int options_private_events(void){ return private_events; }

int options_dev_mode(void){ return dev_mode; }
