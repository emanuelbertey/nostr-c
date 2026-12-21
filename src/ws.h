#ifndef WS_H
#define WS_H
#include <stddef.h>
#include <sys/uio.h>
/* Compute Sec-WebSocket-Accept value for a client key. */
void ws_accept_key(const char *key,char *out,size_t outlen);
/* Read one complete text/binary message (handles masking,
 * fragmentation, ping/pong, close). Returns malloc'd payload
 * or NULL on close/error. */
char *ws_read_message(int fd,size_t *len);
/* Send one text frame from parts without copying payload. */
int ws_send_parts(int fd,struct iovec *parts,int nparts);
int ws_send_text(int fd,const char *data,size_t len);
/* Build a text frame header for payload len; returns header size. */
int ws_frame_header(unsigned char hdr[10],size_t len);
/* Nonzero when pipelined input is already buffered. */
int ws_buffered(void);
#include "buf.h"
/* Incremental frame parser for nonblocking/epoll use:
 * caller appends received bytes to `in`; each call either
 * extracts one complete message (return 1, *msg malloc'd,
 * *opcode 1/2), a ping to answer (return 2, payload in
 * *msg), needs more bytes (0), or close/error (-1).
 * Fragmentation is reassembled inside `frag`. */
typedef struct { buf frag; } ws_parser;
int ws_parse_next(ws_parser *p,buf *in,char **msg,size_t *len,int *opcode);
#endif
