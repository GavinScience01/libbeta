// libbeta_packet.h - Packet control system for Betanet L1/L2
// Inspired by libcurl's easy/multi interface, adapted for Betanet
#ifndef LIBBETA_PACKET_H
#define LIBBETA_PACKET_H

#include <stdint.h>
#include <stddef.h>
#include "libbeta.h"

#ifdef __cplusplus
extern "C" {
#endif

// Packet types
#define LIBBETA_PKT_TYPE_STREAM  0x00
#define LIBBETA_PKT_TYPE_PING    0x01
#define LIBBETA_PKT_TYPE_CLOSE   0x02
#define LIBBETA_PKT_TYPE_KEY_UPDATE 0x03
#define LIBBETA_PKT_TYPE_WINDOW_UPDATE 0x04

// SCION Path Header (L1)
typedef struct {
    uint8_t version;      // Always 0x02
    uint8_t reserved;     // Reserved, must be 0
    uint8_t type;         // 0x01 (single path) or 0x03 (path list)
    uint8_t hdr_len;      // Total header length
    uint16_t payload_len; // Payload length
    // Path segments, variable length
    uint8_t segments[64]; // For demo, max 64 bytes
    uint8_t segments_len; // Actual length
} libbeta_scion_hdr_t;

// Unified packet control handle (like CURL *easy)
typedef struct libbeta_packet libbeta_packet;

// Packet control options
typedef enum {
    LIBBETA_PKT_OPT_PATH_HDR,   // Set SCION path header (libbeta_scion_hdr_t*)
    LIBBETA_PKT_OPT_PAYLOAD,    // Set payload (void*, size_t)
    LIBBETA_PKT_OPT_TYPE,       // Set packet type (uint8_t)
    LIBBETA_PKT_OPT_STREAM_ID,  // Set stream id (uint64_t)
    LIBBETA_PKT_OPT_CALLBACK,   // Set callback for received packets
    LIBBETA_PKT_OPT_USERDATA    // Set user data pointer
} libbeta_pkt_opt_t;

typedef void (*libbeta_packet_cb)(const void *data, size_t len, void *userdata);

// Create/destroy packet handle
libbeta_packet *libbeta_packet_easy_init(void);
void libbeta_packet_easy_cleanup(libbeta_packet *pkt);

// Set options (like curl_easy_setopt)
int libbeta_packet_easy_setopt(libbeta_packet *pkt, libbeta_pkt_opt_t opt, ...);

// Send packet (async, returns immediately)
int libbeta_packet_easy_send(libbeta_packet *pkt);

// Poll for events (like curl_multi_poll)
int libbeta_packet_poll(int timeout_ms);

#ifdef __cplusplus
}
#endif

#endif // LIBBETA_PACKET_H
