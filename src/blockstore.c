// blockstore.c - simple file-backed block store for Bitswap
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <errno.h>

#define BLOCKSTORE_DIR "blockstore"

// Store a block by CID (sha256, 32 bytes)
int blockstore_put(const uint8_t *cid, const uint8_t *data, size_t len) {
    char fname[128];
    snprintf(fname, sizeof(fname), BLOCKSTORE_DIR "/%02x%02x%02x...", cid[0], cid[1], cid[2]);
    mkdir(BLOCKSTORE_DIR, 0700);
    FILE *f = fopen(fname, "wb");
    if (!f) return -1;
    if (fwrite(data, 1, len, f) != len) { fclose(f); return -2; }
    fclose(f);
    return 0;
}

// Load a block by CID
int blockstore_get(const uint8_t *cid, uint8_t *data, size_t *len) {
    char fname[128];
    snprintf(fname, sizeof(fname), BLOCKSTORE_DIR "/%02x%02x%02x...", cid[0], cid[1], cid[2]);
    FILE *f = fopen(fname, "rb");
    if (!f) return -1;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    if (sz < 0 || (size_t)sz > *len) { fclose(f); return -2; }
    rewind(f);
    if (fread(data, 1, sz, f) != (size_t)sz) { fclose(f); return -3; }
    *len = sz;
    fclose(f);
    return 0;
}
