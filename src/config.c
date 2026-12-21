/* Thread-count configuration: defaults, env, relay.toml. */
#define _GNU_SOURCE
#include "config.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int env_int(const char *name,int fallback){
  const char *v=getenv(name);
  if(!v||!*v) return fallback;
  int n=atoi(v);
  return n>0?n:fallback;
}
void config_defaults(nostrc_threads *t){
  /* Default shape: two net loops (connections are data,
   * but one loop flushing 1,000 subscribers serializes
   * delivery: fanout p50 419 ms at net=1 vs 193 ms at
   * net=2 in the same session), verification is the CPU
   * stage so it gets the threads, one writer keeps group
   * commit + store order simple, two query threads
   * assemble answers, two fanout workers append
   * deliveries partitioned by conn. */
  t->net_threads=2;
  t->verify_threads=4;
  t->write_threads=1;
  t->query_threads=2;
  t->fanout_threads=2;
  t->net_threads=env_int("NOSTRC_NET_THREADS",t->net_threads);
  t->verify_threads=env_int("NOSTRC_VERIFY_THREADS",t->verify_threads);
  t->write_threads=env_int("NOSTRC_WRITE_THREADS",t->write_threads);
  t->query_threads=env_int("NOSTRC_QUERY_THREADS",t->query_threads);
  t->fanout_threads=env_int("NOSTRC_FANOUT_THREADS",t->fanout_threads);
}
int config_load_file(nostrc_threads *t,const char *path){
  FILE *f=fopen(path,"r");
  if(!f) return 0;
  char line[512];
  while(fgets(line,sizeof line,f)){
    char key[64]; long val;
    /* Accept "key = 4", "key=4", under any [section]. */
    char *eq=strchr(line,'=');
    if(!eq) continue;
    if(sscanf(line," %63[a-z_]",key)!=1) continue;
    val=strtol(eq+1,NULL,10);
    if(val<=0) continue;
    if(!strcmp(key,"net_threads")||!strcmp(key,"net")) t->net_threads=(int)val;
    else if(!strcmp(key,"verify_threads")||!strcmp(key,"verify")) t->verify_threads=(int)val;
    else if(!strcmp(key,"write_threads")||!strcmp(key,"write")) t->write_threads=(int)val;
    else if(!strcmp(key,"query_threads")||!strcmp(key,"query")) t->query_threads=(int)val;
    else if(!strcmp(key,"fanout_threads")||!strcmp(key,"fanout")) t->fanout_threads=(int)val;
  }
  fclose(f);
  return 0;
}
static int clamp(int v,int hi){ return v<1?1:(v>hi?hi:v); }
void config_clamp(nostrc_threads *t){
  t->net_threads=clamp(t->net_threads,64);
  t->verify_threads=clamp(t->verify_threads,64);
  t->write_threads=clamp(t->write_threads,16);
  t->query_threads=clamp(t->query_threads,64);
  t->fanout_threads=clamp(t->fanout_threads,16);
}
