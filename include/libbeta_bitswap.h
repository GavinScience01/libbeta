#ifndef LIBBETA_BITSWAP_H
#define LIBBETA_BITSWAP_H

#include "libbeta.h"

#ifdef __cplusplus
extern "C" {
#endif

// Add a block CID to the want-list with specified priority
int libbeta_bitswap_add_want(const uint8_t *cid, int priority);

// Remove a block CID from the want-list
int libbeta_bitswap_remove_want(const uint8_t *cid);

// Send the local want-list to a peer
int libbeta_bitswap_send_want_list(const libbeta_peerid_t *peer);

// Handle a received block from a peer
int libbeta_bitswap_handle_block(const uint8_t *cid, const uint8_t *data, size_t len);

// Request wanted blocks from connected peers
int libbeta_bitswap_request_blocks(void);

// Add a peer to the Bitswap session
int libbeta_bitswap_add_peer(const libbeta_peerid_t *peer);

// Remove a peer from the Bitswap session
int libbeta_bitswap_remove_peer(const libbeta_peerid_t *peer);

#ifdef __cplusplus
}
#endif

#endif // LIBBETA_BITSWAP_H
