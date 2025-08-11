// libbeta_packet.c - Packet control system for Betanet L1/L2
#include "libbeta_packet.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <stdarg.h>

struct libbeta_packet {
    libbeta_scion_hdr_t path_hdr;
    uint8_t type;
    uint64_t stream_id;
    void *payload;
    size_t payload_len;
    libbeta_packet_cb cb;
    void *userdata;
};

libbeta_packet *libbeta_packet_easy_init(void) {
    libbeta_packet *pkt = (libbeta_packet*)calloc(1, sizeof(libbeta_packet));
    if (pkt) pkt->path_hdr.version = 0x02;
    return pkt;
}

void libbeta_packet_easy_cleanup(libbeta_packet *pkt) {
    if (!pkt) return;
    if (pkt->payload) free(pkt->payload);
    free(pkt);
}

int libbeta_packet_easy_setopt(libbeta_packet *pkt, libbeta_pkt_opt_t opt, ...) {
    if (!pkt) return -1;
    va_list ap;
    va_start(ap, opt);
    switch (opt) {
        case LIBBETA_PKT_OPT_PATH_HDR: {
            libbeta_scion_hdr_t *hdr = va_arg(ap, libbeta_scion_hdr_t*);
            if (hdr) memcpy(&pkt->path_hdr, hdr, sizeof(libbeta_scion_hdr_t));
            break;
        }
        case LIBBETA_PKT_OPT_PAYLOAD: {
            void *data = va_arg(ap, void*);
            size_t len = va_arg(ap, size_t);
            if (pkt->payload) free(pkt->payload);
            pkt->payload = malloc(len);
            if (!pkt->payload) { va_end(ap); return -2; }
            memcpy(pkt->payload, data, len);
            pkt->payload_len = len;
            break;
        }
        case LIBBETA_PKT_OPT_TYPE:
            pkt->type = (uint8_t)va_arg(ap, int);
            break;
        case LIBBETA_PKT_OPT_STREAM_ID:
            pkt->stream_id = va_arg(ap, uint64_t);
            break;
        case LIBBETA_PKT_OPT_CALLBACK:
            pkt->cb = va_arg(ap, libbeta_packet_cb);
            break;
        case LIBBETA_PKT_OPT_USERDATA:
            pkt->userdata = va_arg(ap, void*);
            break;
        default:
            va_end(ap);
            return -3;
    }
    va_end(ap);
    return 0;
}

int libbeta_packet_easy_send(libbeta_packet *pkt) {
    // For demo: just print what would be sent
    if (!pkt) return -1;
    printf("[libbeta_packet] SEND: type=%u, stream_id=%llu, payload_len=%zu\n",
        pkt->type, (unsigned long long)pkt->stream_id, pkt->payload_len);
    // In real implementation, would serialize and send over network
    return 0;
}

int libbeta_packet_poll(int timeout_ms) {
    // For demo: no-op
    (void)timeout_ms;
    return 0;
}
