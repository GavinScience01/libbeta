#ifndef BETANET_H
#define BETANET_H

#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>

//betanet version
#define BETANET_VERSION "1.1.0"

//error codes
typedef enum {
    BETANET_OK = 0,
    BETANET_ERR_GENERIC = -1,
    BETANET_ERR_CRYPTO = -2,
    BETANET_ERR_NETWORK = -3,
    BETANET_ERR_PROTOCOL = -4,
    BETANET_ERR_TIMEOUT = -5,
    BETANET_ERR_UNSUPPORTED = -6,
    BETANET_ERR_INVALID = -7
} betanet_err_t;

//opaque context for betanet session
typedef struct betanet_ctx betanet_ctx;

//peer id (32 bytes)
typedef struct {
    uint8_t id[32];
} betanet_peerid_t;

//betanet connection parameters
typedef struct {
    const char *origin_host;
    uint16_t origin_port;
    const char *access_ticket;
    size_t access_ticket_len;
    int use_quic; //0: TCP, 1: QUIC
} betanet_conn_params_t;

//betanet stream type
typedef struct betanet_stream betanet_stream;

//initialize betanet library
betanet_err_t betanet_global_init(void);

//cleanup betanet library
void betanet_global_cleanup(void);

//create a new betanet context
betanet_ctx *betanet_ctx_new(void);

//free a betanet context
void betanet_ctx_free(betanet_ctx *ctx);

//connect to betanet overlay mesh
betanet_err_t betanet_connect(betanet_ctx *ctx, const betanet_conn_params_t *params);

//disconnect from overlay mesh
void betanet_disconnect(betanet_ctx *ctx);

//open a new stream to a peer
betanet_stream *betanet_stream_open(betanet_ctx *ctx, const betanet_peerid_t *peer);

//close a stream
void betanet_stream_close(betanet_stream *stream);

//send data on a stream
ssize_t betanet_stream_send(betanet_stream *stream, const void *buf, size_t len);

//receive data from a stream
ssize_t betanet_stream_recv(betanet_stream *stream, void *buf, size_t maxlen);

//get own peer id
betanet_err_t betanet_get_peerid(betanet_ctx *ctx, betanet_peerid_t *out);

//bootstrap discovery (returns number of peers found)
int betanet_bootstrap(betanet_ctx *ctx, betanet_peerid_t *peers, size_t max_peers);

//set privacy mode (strict, balanced, performance)
typedef enum {
    BETANET_PRIVACY_STRICT = 0,
    BETANET_PRIVACY_BALANCED = 1,
    BETANET_PRIVACY_PERFORMANCE = 2
} betanet_privacy_mode_t;

betanet_err_t betanet_set_privacy(betanet_ctx *ctx, betanet_privacy_mode_t mode);

//get last error string
const char *betanet_strerror(betanet_err_t err);

#endif // BETANET_H
