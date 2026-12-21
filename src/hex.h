#ifndef HEX_H
#define HEX_H
#include <stddef.h>
#include <stdint.h>
int hex_decode(const char *s,size_t hexlen,uint8_t *out,size_t outlen);
void hex_encode(const uint8_t *in,size_t len,char *out);
int is_hex64(const char *s,size_t len);
#endif
