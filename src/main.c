/* nostrc relay binary.
 * Usage: nostrc [port] [data_dir] [options]
 *   --config FILE        relay.toml with thread keys
 *   --net-threads N      epoll/WSAPoll/kqueue loops
 *   --verify-threads N   EVENT parse + signature verify
 *   --write-threads N    group-commit store + fanout
 *   --query-threads N    REQ/COUNT/NEG + JSON assembly
 *   --fanout-threads N   subscription delivery append
 *   --dev                benchmark mode: private kinds served
 *                        without AUTH and gift wraps with
 *                        non-NIP-44 content stored (same as
 *                        ndart --dev; loading test datasets)
 * Environment: NOSTRC_NET_THREADS, NOSTRC_VERIFY_THREADS,
 * NOSTRC_WRITE_THREADS, NOSTRC_QUERY_THREADS,
 * NOSTRC_FANOUT_THREADS. */
#include "../include/nostrc.h"
#include "config.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(int argc,char **argv){
  int port=7777;
  const char *dir="./data";
  nostrc_threads t={0,0,0,0,0};
  config_defaults(&t);
  config_load_file(&t,"relay.toml");
  int pos=0,dev=0;
  for(int i=1;i<argc;i++){
    if(!strcmp(argv[i],"--config")&&i+1<argc)
      config_load_file(&t,argv[++i]);
    else if(!strcmp(argv[i],"--net-threads")&&i+1<argc)
      t.net_threads=atoi(argv[++i]);
    else if(!strcmp(argv[i],"--verify-threads")&&i+1<argc)
      t.verify_threads=atoi(argv[++i]);
    else if(!strcmp(argv[i],"--write-threads")&&i+1<argc)
      t.write_threads=atoi(argv[++i]);
    else if(!strcmp(argv[i],"--query-threads")&&i+1<argc)
      t.query_threads=atoi(argv[++i]);
    else if(!strcmp(argv[i],"--fanout-threads")&&i+1<argc)
      t.fanout_threads=atoi(argv[++i]);
    else if(!strcmp(argv[i],"--dev"))
      dev=1;
    else if(pos==0) port=atoi(argv[i]),pos++;
    else if(pos==1) dir=argv[i],pos++;
  }
  nostrc_relay *r;
  if(dev){
    nostrc_options o;
    memset(&o,0,sizeof o);
    o.threads=t;
    o.private_events=0;
    o.dev_mode=1;
    r=nostrc_open_options(dir,port,&o);
  }else
    r=nostrc_open_config(dir,port,&t);
  if(!r){ fprintf(stderr,"nostrc: cannot open %s\n",dir); return 1; }
  nostrc_threads used; nostrc_threads_used(r,&used);
  printf("nostrc listening on %d, data %s, %ld events%s, "
         "threads net=%d verify=%d write=%d query=%d fanout=%d\n",
         port,dir,nostrc_event_count(r),dev?" (dev mode)":"",
         used.net_threads,used.verify_threads,
         used.write_threads,used.query_threads,used.fanout_threads);
  fflush(stdout);
  nostrc_serve(r);
  nostrc_close(r);
  return 0;
}
