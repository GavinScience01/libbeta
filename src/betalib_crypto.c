//betalib_crypto.c - cryptography primitives for betalib
#include "betalib.h"
#include <sodium.h>

//sha256 hash
typedef struct {
    uint8_t hash[32];
} betalib_sha256_t;

int betalib_sha256(const void *data, size_t len, betalib_sha256_t *out) {
    if (!data || !out) return -1;
    crypto_hash_sha256(out->hash, data, len);
    return 0;
}

//x25519 keypair
typedef struct {
    uint8_t priv[32];
    uint8_t pub[32];
} betalib_x25519_keypair_t;

int betalib_x25519_keygen(betalib_x25519_keypair_t *kp) {
    if (!kp) return -1;
    crypto_box_keypair(kp->pub, kp->priv);
    return 0;
}

//ed25519 keypair
typedef struct {
    uint8_t priv[64];
    uint8_t pub[32];
} betalib_ed25519_keypair_t;

int betalib_ed25519_keygen(betalib_ed25519_keypair_t *kp) {
    if (!kp) return -1;
    crypto_sign_keypair(kp->pub, kp->priv);
    return 0;
}

//ed25519 sign
int betalib_ed25519_sign(const uint8_t *msg, size_t msglen, const betalib_ed25519_keypair_t *kp, uint8_t *sig64) {
    if (!msg || !kp || !sig64) return -1;
    unsigned long long siglen;
    crypto_sign_detached(sig64, &siglen, msg, msglen, kp->priv);
    return siglen == 64 ? 0 : -1;
}

//ed25519 verify
int betalib_ed25519_verify(const uint8_t *msg, size_t msglen, const uint8_t *sig64, const uint8_t *pub32) {
    if (!msg || !sig64 || !pub32) return -1;
    return crypto_sign_verify_detached(sig64, msg, msglen, pub32);
}

//todo: chacha20-poly1305, hkdf, x25519-kyber768 hybrid, etc.
