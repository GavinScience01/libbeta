//libbeta_crypto.c - cryptography primitives for libbeta
#include "libbeta.h"
#include <sodium.h>

int libbeta_sha256(const void *data, size_t len, libbeta_sha256_t *out) {
    if (!data || !out) return -1;
    crypto_hash_sha256(out->hash, data, len);
    return 0;
}

int libbeta_x25519_keygen(libbeta_x25519_keypair_t *kp) {
    if (!kp) return -1;
    crypto_box_keypair(kp->pub, kp->priv);
    return 0;
}

int libbeta_ed25519_keygen(libbeta_ed25519_keypair_t *kp) {
    if (!kp) return -1;
    // crypto_sign_keypair outputs pubkey, then privkey (64 bytes)
    // But libsodium's privkey contains both sk and pk, so we use crypto_sign_keypair as intended
    return crypto_sign_keypair(kp->pub, kp->priv);
}

//ed25519 sign
int libbeta_ed25519_sign(const uint8_t *msg, size_t msglen, const libbeta_ed25519_keypair_t *kp, uint8_t *sig64) {
    if (!msg || !kp || !sig64) return -1;
    unsigned long long siglen;
    // priv contains both sk and pk (64 bytes)
    if (crypto_sign_detached(sig64, &siglen, msg, msglen, kp->priv) != 0) return -1;
    return siglen == 64 ? 0 : -1;
}

//ed25519 verify
int libbeta_ed25519_verify(const uint8_t *msg, size_t msglen, const uint8_t *sig64, const uint8_t *pub32) {
    if (!msg || !sig64 || !pub32) return -1;
    // crypto_sign_verify_detached returns 0 on success, 1 on failure
    return crypto_sign_verify_detached(sig64, msg, msglen, pub32) == 0 ? 1 : 0;
}

//x25519 derive (ECDH)
int libbeta_x25519_derive(const uint8_t *priv, const uint8_t *pub, uint8_t *ss) {
    if (!priv || !pub || !ss) return -1;
    // libsodium: crypto_scalarmult_curve25519
    return crypto_scalarmult_curve25519(ss, priv, pub);
}

//chacha20-poly1305 AEAD (stubs)
int libbeta_chacha20poly1305_encrypt(const uint8_t *key, const uint8_t *nonce, const uint8_t *aad, size_t aadlen, const uint8_t *plaintext, size_t plen, uint8_t *ciphertext, uint8_t *tag) {
    // TODO: implement using crypto_aead_chacha20poly1305_ietf_encrypt
    return 0;
}
int libbeta_chacha20poly1305_decrypt(const uint8_t *key, const uint8_t *nonce, const uint8_t *aad, size_t aadlen, const uint8_t *ciphertext, size_t clen, const uint8_t *tag, uint8_t *plaintext) {
    // TODO: implement using crypto_aead_chacha20poly1305_ietf_decrypt
    return 0;
}


// Portable HKDF-SHA256 implementation using libsodium primitives
#include <sodium.h>
#include <string.h>

static void hmac_sha256(const uint8_t *key, size_t keylen, const uint8_t *data, size_t datalen, uint8_t *out) {
    crypto_auth_hmacsha256_state st;
    crypto_auth_hmacsha256_init(&st, key, keylen);
    crypto_auth_hmacsha256_update(&st, data, datalen);
    crypto_auth_hmacsha256_final(&st, out);
}

int libbeta_hkdf_sha256(const uint8_t *salt, size_t saltlen, const uint8_t *ikm, size_t ikmlen, const uint8_t *info, size_t infolen, uint8_t *okm, size_t okmlen) {
    uint8_t prk[32];
    // Extract
    hmac_sha256(salt, saltlen, ikm, ikmlen, prk);
    // Expand
    uint8_t t[32];
    size_t tlen = 0, pos = 0;
    uint8_t ctr = 1;
    while (pos < okmlen) {
        crypto_auth_hmacsha256_state st;
        crypto_auth_hmacsha256_init(&st, prk, 32);
        if (tlen > 0) crypto_auth_hmacsha256_update(&st, t, tlen);
        if (info && infolen > 0) crypto_auth_hmacsha256_update(&st, info, infolen);
        crypto_auth_hmacsha256_update(&st, &ctr, 1);
        crypto_auth_hmacsha256_final(&st, t);
        size_t cpy = (okmlen-pos < 32) ? (okmlen-pos) : 32;
        memcpy(okm+pos, t, cpy);
        pos += cpy;
        tlen = 32;
        ctr++;
    }
    sodium_memzero(prk, 32);
    sodium_memzero(t, 32);
    return 0;
}

//x25519-kyber768 hybrid (stub)
int libbeta_hybrid_keygen(uint8_t *pk, uint8_t *sk) {
    // TODO: implement hybrid PQ keygen
    return 0;
}
int libbeta_hybrid_derive(const uint8_t *sk, const uint8_t *pk, uint8_t *ss) {
    // TODO: implement hybrid PQ derive
    return 0;
}

// OID registry (stub)
int libbeta_oid_lookup(const char *oid, char *name, size_t namelen) {
    // TODO: implement OID lookup
    return 0;
}
