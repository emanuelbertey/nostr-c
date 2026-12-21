#ifndef PIPELINE_H
#define PIPELINE_H
/* Staged pipeline: net threads read frames, verify pool
 * parses+verifies EVENTs, write pool group-commits to the
 * store, query pool runs REQ/COUNT/NEG and assembles JSON.
 * A per-connection sequencer releases jobs in message
 * order, so parallelism never reorders one client's
 * EVENT -> REQ or OK stream. One task in flight per
 * connection; parallelism is across connections. */
#include "event.h"
#include <stddef.h>
#include <stdint.h>
typedef struct conn conn;
typedef struct nostrc_relay nostrc_relay;

enum job_action {
  ACT_STORE=0,  /* verified, insert via group commit */
  ACT_REJECT,   /* verified shape, send OK false */
  ACT_EPHEMERAL,/* fanout only, no store */
  ACT_NOTICE,   /* malformed, send NOTICE */
  ACT_DUPLICATE /* id already stored, OK duplicate */
};
typedef struct job {
  conn *c;
  uint64_t seq;
  char *msg; size_t len;
  int is_event;
  int prepared;      /* verify stage done (EVENT only) */
  int dispatched;    /* released to write/query pool */
  int action;        /* enum job_action */
  int ev_valid;
  event ev;
  char *raw; size_t rawlen;
  char reason[80];
  struct job *next;  /* pending list */
  struct job *vnext; /* verify queue */
  struct job *qnext; /* query queue */
} job;
typedef struct write_task {
  job *head; int n;  /* consecutive EVENTs, one conn */
  struct write_task *next;
} write_task;

/* relay.c: submit one complete WS message (takes msg). */
void relay_submit(conn *c,char *msg,size_t len);
/* Pool worker entry points (server.c spawns them). */
void *relay_verify_loop(void *arg);
void *relay_write_loop(void *arg);
void *relay_query_loop(void *arg);
void relay_pipeline_wake(nostrc_relay *r); /* shutdown */
#endif
