//example_betalib_client.c - example usage of betalib C library
#include <betalib.h>
#include <stdio.h>

int main() {
    if (betalib_global_init() != BETALIB_OK) {
        printf("failed to init betalib\n");
        return 1;
    }
    betalib_ctx *ctx = betalib_ctx_new();
    if (!ctx) {
        printf("failed to create ctx\n");
        return 1;
    }
    betalib_conn_params_t params = {
        .origin_host = "example.com",
        .origin_port = 443,
        .access_ticket = NULL, //todo: set real ticket
        .access_ticket_len = 0,
        .use_quic = 0
    };
    if (betalib_connect(ctx, &params) != BETALIB_OK) {
        printf("connect failed\n");
        betalib_ctx_free(ctx);
        return 1;
    }
    //todo: discover peers, open stream, send/recv data
    betalib_disconnect(ctx);
    betalib_ctx_free(ctx);
    betalib_global_cleanup();
    printf("done\n");
    return 0;
}
