#ifndef BETALIB_H
#define BETALIB_H

#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>

#define BETALIB_VERSION "1.1.0"

typedef enum {
    BETALIB_OK = 0,
    BETALIB_ERR_GENERIC = -1,
    BETALIB_ERR_CRYPTO = -2,
    BETALIB_ERR_NETWORK = -3,
    BETALIB_ERR_PROTOCOL = -4,
    BETALIB_ERR_TIMEOUT = -5,
    BETALIB_ERR_UNSUPPORTED = -6,
    BETALIB_ERR_INVALID = -7
} betalib_err_t;

typedef struct betalib_ctx betalib_ctx;

typedef struct {
    uint8_t id[32];
} betalib_peerid_t;

typedef struct {
    const char *origin_host;
    uint16_t origin_port;
    const char *access_ticket;
    size_t access_ticket_len;
    int use_quic;
} betalib_conn_params_t;

typedef struct betalib_stream betalib_stream;

betalib_err_t betalib_global_init(void);
void betalib_global_cleanup(void);
betalib_ctx *betalib_ctx_new(void);
void betalib_ctx_free(betalib_ctx *ctx);
betalib_err_t betalib_connect(betalib_ctx *ctx, const betalib_conn_params_t *params);
void betalib_disconnect(betalib_ctx *ctx);
betalib_stream *betalib_stream_open(betalib_ctx *ctx, const betalib_peerid_t *peer);
void betalib_stream_close(betalib_stream *stream);
ssize_t betalib_stream_send(betalib_stream *stream, const void *buf, size_t len);
ssize_t betalib_stream_recv(betalib_stream *stream, void *buf, size_t maxlen);
betalib_err_t betalib_get_peerid(betalib_ctx *ctx, betalib_peerid_t *out);
int betalib_bootstrap(betalib_ctx *ctx, betalib_peerid_t *peers, size_t max_peers);

typedef enum {
    BETALIB_PRIVACY_STRICT = 0,
    BETALIB_PRIVACY_BALANCED = 1,
    BETALIB_PRIVACY_PERFORMANCE = 2
} betalib_privacy_mode_t;

betalib_err_t betalib_set_privacy(betalib_ctx *ctx, betalib_privacy_mode_t mode);
const char *betalib_strerror(betalib_err_t err);

#endif // BETALIB_H
