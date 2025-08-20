#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <sodium.h>
#include <time.h>
#include "libbeta.h"
#include "libbeta_bitswap.h"
#include "blockstore.h"

#define MAX_WANT_LIST_SIZE 1024
#define MAX_PEERS 64

typedef struct {
    uint8_t cid[32];
    uint64_t timestamp;
    int priority;
} want_entry_t;

typedef struct {
    want_entry_t entries[MAX_WANT_LIST_SIZE];
    size_t count;
} want_list_t;

typedef struct {
    want_list_t want_list;
    libbeta_peerid_t connected_peers[MAX_PEERS];
    size_t peer_count;
} bitswap_state_t;

static bitswap_state_t g_bitswap_state = {0};

int libbeta_bitswap_add_want(const uint8_t *cid, int priority) {
    if (!cid || g_bitswap_state.want_list.count >= MAX_WANT_LIST_SIZE) 
        return -1;
    
    // Check if already in want-list
    for (size_t i = 0; i < g_bitswap_state.want_list.count; i++) {
        if (memcmp(g_bitswap_state.want_list.entries[i].cid, cid, 32) == 0) {
            g_bitswap_state.want_list.entries[i].priority = priority;
            return 0;
        }
    }
    
    // Add new entry
    memcpy(g_bitswap_state.want_list.entries[g_bitswap_state.want_list.count].cid, cid, 32);
    g_bitswap_state.want_list.entries[g_bitswap_state.want_list.count].priority = priority;
    g_bitswap_state.want_list.entries[g_bitswap_state.want_list.count].timestamp = 
        (uint64_t)time(NULL);
    g_bitswap_state.want_list.count++;
    return 0;
}

int libbeta_bitswap_remove_want(const uint8_t *cid) {
    if (!cid) return -1;
    
    for (size_t i = 0; i < g_bitswap_state.want_list.count; i++) {
        if (memcmp(g_bitswap_state.want_list.entries[i].cid, cid, 32) == 0) {
            if (i < g_bitswap_state.want_list.count - 1) {
                memmove(&g_bitswap_state.want_list.entries[i],
                       &g_bitswap_state.want_list.entries[i + 1],
                       sizeof(want_entry_t) * (g_bitswap_state.want_list.count - i - 1));
            }
            g_bitswap_state.want_list.count--;
            return 0;
        }
    }
    return -1;
}

int libbeta_bitswap_send_want_list(const libbeta_peerid_t *peer) {
    if (!peer) return -1;
    
    // TODO: Send want-list to peer over transport layer
    // This is a placeholder for the actual network send
    
    return 0;
}

int libbeta_bitswap_handle_block(const uint8_t *cid, const uint8_t *data, size_t len) {
    if (!cid || !data || len == 0) return -1;
    
    // Store the received block
    if (blockstore_put(cid, data, len) != 0) {
        return -1;
    }
    
    // Remove from want-list if present
    libbeta_bitswap_remove_want(cid);
    
    return 0;
}

int libbeta_bitswap_request_blocks(void) {
    // Request blocks from peers in order of priority
    for (size_t i = 0; i < g_bitswap_state.want_list.count; i++) {
        // Skip entries older than 5 minutes to prevent stale requests
        if (time(NULL) - g_bitswap_state.want_list.entries[i].timestamp > 300) {
            continue;
        }
        
        // Request from all connected peers
        for (size_t j = 0; j < g_bitswap_state.peer_count; j++) {
            // TODO: Send actual block request to peer
            // This is a placeholder for the actual network request
        }
    }
    return 0;
}

int libbeta_bitswap_add_peer(const libbeta_peerid_t *peer) {
    if (!peer || g_bitswap_state.peer_count >= MAX_PEERS) return -1;
    
    // Check if peer already exists
    for (size_t i = 0; i < g_bitswap_state.peer_count; i++) {
        if (memcmp(g_bitswap_state.connected_peers[i].id, peer->id, 32) == 0) {
            return 0;
        }
    }
    
    // Add new peer
    memcpy(&g_bitswap_state.connected_peers[g_bitswap_state.peer_count], 
           peer, sizeof(libbeta_peerid_t));
    g_bitswap_state.peer_count++;
    
    // Send our want-list to the new peer
    libbeta_bitswap_send_want_list(peer);
    
    return 0;
}

int libbeta_bitswap_remove_peer(const libbeta_peerid_t *peer) {
    if (!peer) return -1;
    
    for (size_t i = 0; i < g_bitswap_state.peer_count; i++) {
        if (memcmp(g_bitswap_state.connected_peers[i].id, peer->id, 32) == 0) {
            if (i < g_bitswap_state.peer_count - 1) {
                memmove(&g_bitswap_state.connected_peers[i],
                       &g_bitswap_state.connected_peers[i + 1],
                       sizeof(libbeta_peerid_t) * (g_bitswap_state.peer_count - i - 1));
            }
            g_bitswap_state.peer_count--;
            return 0;
        }
    }
    return -1;
}
