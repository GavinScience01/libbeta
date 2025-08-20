//libbeta.c - main implementation
#include "libbeta.h"
#include <stdlib.h>
#include <string.h>
#include <sodium.h>

libbeta_err_t libbeta_global_init(void) {
    //todo: initialize crypto libs, networking, etc.
    return LIBBETA_OK;
}

void libbeta_global_cleanup(void) {
    //todo: cleanup crypto libs, networking, etc.
}

libbeta_ctx *libbeta_ctx_new(void) {
    libbeta_ctx *ctx = calloc(1, sizeof(libbeta_ctx));
    if (!ctx) return NULL;
    
    // Initialize with balanced privacy mode
    ctx->privacy_mode = LIBBETA_PRIVACY_BALANCED;
    ctx->min_hops = 2;         // Default for balanced mode
    ctx->min_trust_score = 60; // Default for balanced mode
    
    // Generate self_id
    randombytes_buf(ctx->self_id.id, sizeof(ctx->self_id.id));
    
    return ctx;
}

void libbeta_ctx_free(libbeta_ctx *ctx) {
    if (ctx) {
        //todo: free internal state
        free(ctx);
    }
}

libbeta_err_t libbeta_connect(libbeta_ctx *ctx, const libbeta_conn_params_t *params) {
    if (!ctx || !params) return LIBBETA_ERR_INVALID;
    //todo: perform access ticket handshake, TLS/QUIC calibration, Noise XK, etc.
    ctx->connected = 1;
    return LIBBETA_OK;
}

void libbeta_disconnect(libbeta_ctx *ctx) {
    if (ctx) {
        //todo: close connections, cleanup
        ctx->connected = 0;
    }
}

libbeta_stream *libbeta_stream_open(libbeta_ctx *ctx, const libbeta_peerid_t *peer) {
    if (!ctx || !peer || !ctx->connected) return NULL;
    libbeta_stream *s = calloc(1, sizeof(libbeta_stream));
    if (!s) return NULL;
    memcpy(&s->peer, peer, sizeof(libbeta_peerid_t));
    s->open = 1;
    //todo: open overlay stream
    return s;
}

void libbeta_stream_close(libbeta_stream *stream) {
    if (stream) {
        //todo: close stream
        stream->open = 0;
        free(stream);
    }
}

ssize_t libbeta_stream_send(libbeta_stream *stream, const void *buf, size_t len) {
    if (!stream || !stream->open) return -1;
    //todo: send data on overlay stream
    return (ssize_t)len;
}

ssize_t libbeta_stream_recv(libbeta_stream *stream, void *buf, size_t maxlen) {
    if (!stream || !stream->open) return -1;
    //todo: receive data from overlay stream
    return 0;
}

libbeta_err_t libbeta_get_peerid(libbeta_ctx *ctx, libbeta_peerid_t *out) {
    if (!ctx || !out) return LIBBETA_ERR_INVALID;
    memcpy(out, &ctx->self_id, sizeof(libbeta_peerid_t));
    return LIBBETA_OK;
}

int libbeta_bootstrap(libbeta_ctx *ctx, libbeta_peerid_t *peers, size_t max_peers) {
    if (!ctx || !peers || max_peers == 0) return 0;
    //todo: perform rotating rendezvous, PoW, etc.
    return 0;
}

const char *libbeta_strerror(libbeta_err_t err) {
    switch (err) {
        case LIBBETA_OK: return "ok";
        case LIBBETA_ERR_GENERIC: return "generic error";
        case LIBBETA_ERR_CRYPTO: return "crypto error";
        case LIBBETA_ERR_NETWORK: return "network error";
        case LIBBETA_ERR_PROTOCOL: return "protocol error";
        case LIBBETA_ERR_TIMEOUT: return "timeout";
        case LIBBETA_ERR_UNSUPPORTED: return "unsupported";
        case LIBBETA_ERR_INVALID: return "invalid argument";
        default: return "unknown error";
    }
}

//todo: implement cryptography, overlay mesh, privacy, naming, payments, governance, etc.
