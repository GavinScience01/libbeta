//betalib_overlay.c - overlay mesh and peer discovery
#include "betalib.h"
#include <stdio.h>
#include <string.h>
#include <sodium.h>

//simple peer discovery: generate fake peerids for demo
int betalib_overlay_discover(betalib_ctx *ctx, betalib_peerid_t *peers, size_t max_peers) {
    if (!ctx || !peers || max_peers == 0) return 0;
    for (size_t i = 0; i < max_peers; ++i) {
        memset(peers[i].id, (int)i, 32);
    }
    return (int)max_peers;
}

//dummy connect to peer (to be replaced with real mesh logic)
betalib_err_t betalib_overlay_connect_peer(betalib_ctx *ctx, const betalib_peerid_t *peer) {
    if (!ctx || !peer) return BETALIB_ERR_INVALID;
    //todo: establish overlay stream
    return BETALIB_OK;
}

//todo: implement bitswap, block exchange, anti-abuse, etc.
