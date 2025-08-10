
//betalib_privacy.c - privacy layer (mixnet, modes)
#include "betalib.h"
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

//set privacy mode
betalib_err_t betalib_set_privacy(betalib_ctx *ctx, betalib_privacy_mode_t mode) {
    if (!ctx) return BETALIB_ERR_INVALID;
    ctx->privacy_mode = mode;
    //configure mixnet hops, trust, etc. (stub)
    return BETALIB_OK;
}

//select mixnodes for a stream (stub: random selection)
int betalib_select_mixnodes(const betalib_peerid_t *all, size_t n, betalib_peerid_t *out, size_t hops) {
    if (!all || !out || n < hops) return 0;
    for (size_t i = 0; i < hops; ++i) out[i] = all[i];
    return (int)hops;
}

//todo: implement beacon set, peer trust, etc.
