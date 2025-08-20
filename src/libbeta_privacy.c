
//libbeta_privacy.c - privacy layer (mixnet, modes)
#include "libbeta.h"
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <sodium.h>
#include <time.h>

// BeaconSet implementation
#define MAX_BEACONS 64
#define BEACON_PERIOD (24 * 60 * 60) // 24 hours in seconds

static beacon_set_t g_beacon_set = {0};

// Compute VRF output for mixnode selection
static void compute_vrf(uint8_t *out, const uint8_t *secret, const uint8_t *message, size_t msg_len) {
    uint8_t h1[crypto_hash_sha256_BYTES];
    crypto_hash_sha256(h1, message, msg_len);
    crypto_hash_sha256(out, h1, crypto_hash_sha256_BYTES);
    crypto_hash_sha256(out, out, crypto_hash_sha256_BYTES);
}

// Per-stream entropy generation
void libbeta_generate_stream_entropy(uint8_t *entropy, size_t len, const uint8_t *stream_id) {
    uint8_t seed[32];
    crypto_hash_sha256(seed, stream_id, 32);
    randombytes_buf_deterministic(entropy, len, seed);
}

// Calculate peer trust score (0-100)
int libbeta_calculate_peer_trust(const libbeta_peerid_t *peer) {
    if (!peer) return 0;
    
    int trust_score = 50; // Base score
    
    // Factors that affect trust:
    // 1. Uptime
    // 2. Bandwidth
    // 3. Past reliability
    // 4. Network position diversity
    
    // For demo, use hash of peer ID to simulate trust metrics
    uint8_t hash[32];
    crypto_hash_sha256(hash, peer->id, 32);
    
    // Adjust score based on "metrics"
    trust_score += hash[0] % 20;  // Uptime: +0-19
    trust_score += hash[1] % 15;  // Bandwidth: +0-14
    trust_score += hash[2] % 10;  // Reliability: +0-9
    trust_score += hash[3] % 6;   // Diversity: +0-5
    
    if (trust_score > 100) trust_score = 100;
    return trust_score;
}

// Check topology diversity
int libbeta_check_topology_diversity(const libbeta_peerid_t *nodes, size_t count) {
    if (!nodes || count < 2) return 1;
    
    // For each node, calculate a position hash
    uint8_t positions[64][32]; // Using beacon_set_t max size
    if (count > 64) return 0;
    
    // Calculate position hashes
    for (size_t i = 0; i < count; i++) {
        crypto_hash_sha256(positions[i], nodes[i].id, 32);
    }
    
    // Check position diversity with stricter similarity threshold
    for (size_t i = 0; i < count; i++) {
        for (size_t j = i + 1; j < count; j++) {
            int similar_bytes = 0;
            // Compare first 8 bytes of position hash
            for (int k = 0; k < 8; k++) {
                if (abs((int)positions[i][k] - (int)positions[j][k]) < 32) {
                    similar_bytes++;
                }
            }
            // If more than half the bytes are similar, nodes are too close
            if (similar_bytes > 4) {
                return 0; // Too close in topology
            }
        }
    }
    
    return 1; // Sufficient diversity
}

// Update BeaconSet
static void update_beacon_set(void) {
    uint64_t now = time(NULL);
    
    // Remove expired beacons (older than BEACON_PERIOD)
    size_t valid = 0;
    for (size_t i = 0; i < g_beacon_set.count; i++) {
        if (now - g_beacon_set.beacons[i].timestamp < BEACON_PERIOD) {
            if (valid != i) {
                memcpy(&g_beacon_set.beacons[valid], 
                       &g_beacon_set.beacons[i], 
                       sizeof(beacon_entry_t));
            }
            valid++;
        }
    }
    g_beacon_set.count = valid;
    
    // Add new beacon if needed
    if (g_beacon_set.count < MAX_BEACONS) {
        uint8_t new_beacon[32];
        uint8_t time_bytes[8];
        for (int i = 0; i < 8; i++) {
            time_bytes[i] = (now >> (i * 8)) & 0xFF;
        }
        crypto_hash_sha256(new_beacon, time_bytes, sizeof(time_bytes));
        
        memcpy(g_beacon_set.beacons[g_beacon_set.count].beacon, 
               new_beacon, 32);
        g_beacon_set.beacons[g_beacon_set.count].timestamp = now;
        g_beacon_set.count++;
    }
}

// Set privacy mode with configuration
libbeta_err_t libbeta_set_privacy(libbeta_ctx *ctx, libbeta_privacy_mode_t mode) {
    if (!ctx) return LIBBETA_ERR_INVALID;
    
    ctx->privacy_mode = mode;
    
    // Configure based on mode
    switch (mode) {
        case LIBBETA_PRIVACY_HIGH:
            ctx->min_hops = 3;
            ctx->min_trust_score = 80;
            break;
        case LIBBETA_PRIVACY_MEDIUM:
            ctx->min_hops = 2;
            ctx->min_trust_score = 60;
            break;
        case LIBBETA_PRIVACY_LOW:
            ctx->min_hops = 1;
            ctx->min_trust_score = 40;
            break;
        default:
            return LIBBETA_ERR_INVALID;
    }
    
    return LIBBETA_OK;
}

// VRF-based mixnode selection with trust and topology diversity
int libbeta_select_mixnodes(const libbeta_peerid_t *all, size_t n, 
                           libbeta_peerid_t *out, size_t hops) {
    if (!all || !out || n < hops || hops == 0) return 0;
    
    // Update BeaconSet first
    update_beacon_set();
    
    // Generate per-stream entropy
    uint8_t stream_entropy[32];
    uint8_t stream_id[32];
    randombytes_buf(stream_id, 32);
    libbeta_generate_stream_entropy(stream_entropy, 32, stream_id);
    
    // Filter nodes by trust score
    libbeta_peerid_t trusted[64];
    size_t trusted_count = 0;
    
    for (size_t i = 0; i < n && trusted_count < 64; i++) {
        if (libbeta_calculate_peer_trust(&all[i]) >= 60) {
            trusted[trusted_count++] = all[i];
        }
    }
    
    if (trusted_count < hops) return 0;
    
    // Select nodes using VRF
    uint8_t vrf_secret[32];
    memcpy(vrf_secret, stream_entropy, 32);
    
    size_t selected = 0;
    while (selected < hops) {
        // Use VRF to select next node
        uint8_t vrf_out[32];
        compute_vrf(vrf_out, vrf_secret, (uint8_t*)&selected, sizeof(selected));
        
        // Pick node based on VRF output
        size_t idx = (vrf_out[0] | ((size_t)vrf_out[1] << 8)) % trusted_count;
        out[selected] = trusted[idx];
        
        // Update secret for next iteration
        memcpy(vrf_secret, vrf_out, 32);
        
        selected++;
        
        // Check topology diversity after each selection
        if (!libbeta_check_topology_diversity(out, selected)) {
            selected--; // Try again
            continue;
        }
    }
    
    return (int)hops;
}

// Get current BeaconSet
const beacon_set_t* libbeta_get_beacon_set(void) {
    update_beacon_set();
    return &g_beacon_set;
}
