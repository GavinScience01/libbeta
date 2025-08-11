
//libbeta_privacy.c - privacy layer (mixnet, modes)
#include "libbeta.h"
#include <stdint.h>
#include <string.h>
#include <stdlib.h>

//set privacy mode
libbeta_err_t libbeta_set_privacy(libbeta_ctx *ctx, libbeta_privacy_mode_t mode) {
    if (!ctx) return LIBBETA_ERR_INVALID;
    ctx->privacy_mode = mode;
    //configure mixnet hops, trust, etc. (stub)
    return LIBBETA_OK;
}

//select mixnodes for a stream (stub: random selection)
int libbeta_select_mixnodes(const libbeta_peerid_t *all, size_t n, libbeta_peerid_t *out, size_t hops) {
    if (!all || !out || n < hops) return 0;
    for (size_t i = 0; i < hops; ++i) out[i] = all[i];
    return (int)hops;
}

//todo: implement beacon set, peer trust, etc.
