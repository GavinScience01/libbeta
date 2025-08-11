//libbeta_encoding.c - encoding utilities for libbeta
#include "libbeta.h"
#include <stdint.h>
#include <stddef.h>

//encode unsigned big-endian 16/32/64-bit
void libbeta_put_be16(uint8_t *out, uint16_t v) {
    out[0] = (v >> 8) & 0xFF;
    out[1] = v & 0xFF;
}

void libbeta_put_be32(uint8_t *out, uint32_t v) {
    out[0] = (v >> 24) & 0xFF;
    out[1] = (v >> 16) & 0xFF;
    out[2] = (v >> 8) & 0xFF;
    out[3] = v & 0xFF;
}

void libbeta_put_be64(uint8_t *out, uint64_t v) {
    for (int i = 0; i < 8; ++i) out[i] = (v >> (56 - 8*i)) & 0xFF;
}

//decode unsigned big-endian 16/32/64-bit
uint16_t libbeta_get_be16(const uint8_t *in) {
    return ((uint16_t)in[0] << 8) | in[1];
}

uint32_t libbeta_get_be32(const uint8_t *in) {
    return ((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16) | ((uint32_t)in[2] << 8) | in[3];
}

uint64_t libbeta_get_be64(const uint8_t *in) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | in[i];
    return v;
}

//quic varint encoding/decoding (RFC 9000 §16)
size_t libbeta_varint_encode(uint64_t v, uint8_t *out) {
    if (v < (1ULL << 6)) {
        out[0] = v & 0x3F;
        return 1;
    } else if (v < (1ULL << 14)) {
        out[0] = 0x40 | ((v >> 8) & 0x3F);
        out[1] = v & 0xFF;
        return 2;
    } else if (v < (1ULL << 30)) {
        out[0] = 0x80 | ((v >> 24) & 0x3F);
        out[1] = (v >> 16) & 0xFF;
        out[2] = (v >> 8) & 0xFF;
        out[3] = v & 0xFF;
        return 4;
    } else {
        out[0] = 0xC0 | ((v >> 56) & 0x3F);
        for (int i = 1; i < 8; ++i) out[i] = (v >> (8*(7-i))) & 0xFF;
        return 8;
    }
}

size_t libbeta_varint_decode(const uint8_t *in, uint64_t *v) {
    uint8_t tag = in[0] >> 6;
    if (tag == 0) {
        *v = in[0] & 0x3F;
        return 1;
    } else if (tag == 1) {
        *v = ((uint64_t)(in[0] & 0x3F) << 8) | in[1];
        return 2;
    } else if (tag == 2) {
        *v = ((uint64_t)(in[0] & 0x3F) << 24) | ((uint64_t)in[1] << 16) | ((uint64_t)in[2] << 8) | in[3];
        return 4;
    } else {
        *v = ((uint64_t)(in[0] & 0x3F) << 56);
        for (int i = 1; i < 8; ++i) *v |= (uint64_t)in[i] << (8*(7-i));
        return 8;
    }
}
