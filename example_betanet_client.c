//example_betanet_client.c - example usage of betanet C library
#include <betalib.h>
#include <stdio.h>

int main() {
    if (betanet_global_init() != BETANET_OK) {
        printf("failed to init betanet\n");
        return 1;
    }
    betanet_ctx *ctx = betanet_ctx_new();
    if (!ctx) {
        printf("failed to create ctx\n");
        return 1;
    }
    betanet_conn_params_t params = {
        .origin_host = "example.com",
        .origin_port = 443,
        .access_ticket = NULL, //todo: set real ticket
        .access_ticket_len = 0,
        .use_quic = 0
    };
    if (betanet_connect(ctx, &params) != BETANET_OK) {
        printf("connect failed\n");
        betanet_ctx_free(ctx);
        return 1;
    }
    //todo: discover peers, open stream, send/recv data
    betanet_disconnect(ctx);
    betanet_ctx_free(ctx);
    betanet_global_cleanup();
    printf("done\n");
    return 0;
}
