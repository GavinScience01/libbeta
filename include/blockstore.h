#ifndef BLOCKSTORE_H
#define BLOCKSTORE_H
#include <stdint.h>
#include <stddef.h>

int blockstore_put(const uint8_t *cid, const uint8_t *data, size_t len);
int blockstore_get(const uint8_t *cid, uint8_t *data, size_t *len);

#endif
