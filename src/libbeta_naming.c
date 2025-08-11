//libbeta_naming.c - naming & trust (self-certifying IDs, alias ledger)
#include "libbeta.h"
#include <string.h>
#include <sodium.h>

//verify self-certifying id
int libbeta_verify_peerid(const libbeta_peerid_t *peer, const uint8_t *pubkey32) {
    if (!peer || !pubkey32) return 0;
    uint8_t hash[32];
    crypto_hash_sha256(hash, pubkey32, 32);
    return memcmp(hash, peer->id, 32) == 0;
}

//todo: implement alias ledger, quorum certificate, emergency advance, etc.
