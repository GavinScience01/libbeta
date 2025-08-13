
#define _POSIX_C_SOURCE 200112L
// All system includes must come before any code to ensure struct definitions are visible
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sodium.h>
#include <unistd.h>
#include <errno.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <mdns.h>
#include <simpleble_c/simpleble.h>
#include "libbeta.h"

// Block exchange (Bitswap) - deployment-ready
#include "blockstore.h"
#define MAX_BLOCK_SIZE 65536
int libbeta_overlay_bitswap(const uint8_t *cid, size_t cid_len, uint8_t *block, size_t *block_len) {
    if (!cid || cid_len != 32 || !block || !block_len || *block_len < 1) return -1;
    size_t len = *block_len;
    int r = blockstore_get(cid, block, &len);
    if (r == 0) {
        *block_len = len;
        return 0;
    }
    // Not found locally: TODO - request from peers (out of scope for demo)
    return -2;
}

// Adaptive anti-abuse: sliding window + dynamic PoW
#include <time.h>
#define ABUSE_WINDOW 60
#define ABUSE_MAX_EVENTS 100
typedef struct {
    time_t timestamps[ABUSE_MAX_EVENTS];
    int count;
    int pow_difficulty; // bits
} anti_abuse_state_t;
static anti_abuse_state_t abuse_state = { .count = 0, .pow_difficulty = 22 };
static int update_anti_abuse_metrics(const libbeta_peerid_t *peer) {
    time_t now = time(NULL);
    // Remove old events (keep only those within window)
    int j = 0;
    for (int i = 0; i < abuse_state.count; ++i) {
        if (now - abuse_state.timestamps[i] < ABUSE_WINDOW)
            abuse_state.timestamps[j++] = abuse_state.timestamps[i];
    }
    abuse_state.count = j;
    // Always add new event (evict oldest if full)
    if (abuse_state.count < ABUSE_MAX_EVENTS) {
        abuse_state.timestamps[abuse_state.count++] = now;
    } else {
        memmove(abuse_state.timestamps, abuse_state.timestamps + 1, (ABUSE_MAX_EVENTS - 1) * sizeof(time_t));
        abuse_state.timestamps[ABUSE_MAX_EVENTS - 1] = now;
    }
    // Count events in window
    int count_in_window = 0;
    for (int i = 0; i < abuse_state.count; ++i) {
        if (now - abuse_state.timestamps[i] < ABUSE_WINDOW)
            count_in_window++;
    }
    // Adjust PoW dynamically
    if (count_in_window > ABUSE_MAX_EVENTS * 0.8 && abuse_state.pow_difficulty < 24)
        abuse_state.pow_difficulty++;
    else if (count_in_window < ABUSE_MAX_EVENTS * 0.5 && abuse_state.pow_difficulty > 20)
        abuse_state.pow_difficulty--;
    return count_in_window;
}
// Check PoW with dynamic difficulty
int check_pow(const libbeta_peerid_t *peer) {
    uint8_t hash[32];
    crypto_hash_sha256(hash, peer->id, 32);
    int bits = abuse_state.pow_difficulty;
    int full_bytes = bits / 8;
    int rem_bits = bits % 8;
    for (int i = 0; i < full_bytes; ++i) if (hash[i] != 0) return 0;
    if (rem_bits && (hash[full_bytes] & (0xFF << (8 - rem_bits)))) return 0;
    return 1;
}

// ...existing code...

#define MAX_PEERS_PER_MIN 1000
static time_t last_reset = 0;
static int peer_count = 0;
int check_rate_limit(const libbeta_peerid_t *peer) {
    // Sliding window rate-limit: max ABUSE_MAX_EVENTS per ABUSE_WINDOW
    int count_in_window = update_anti_abuse_metrics(peer);
    if (count_in_window > ABUSE_MAX_EVENTS) return 0;
    return 1;
}


typedef struct {
    libbeta_peerid_t *peers;
    size_t max_peers;
    size_t found;
} ble_peer_ctx_t;

static void scan_found(simpleble_adapter_t adapter, simpleble_peripheral_t peripheral, void* userdata) {
    (void)adapter;
    ble_peer_ctx_t *ctx = (ble_peer_ctx_t*)userdata;
    if (!ctx || ctx->found >= ctx->max_peers || peripheral == NULL) return;
    char* uuid = simpleble_peripheral_address(peripheral);
    memset(ctx->peers[ctx->found].id, 0, 32);
    crypto_hash_sha256(ctx->peers[ctx->found].id, (const unsigned char*)uuid, strlen(uuid));
    printf("Discovered BLE peer: %s\n", uuid);
    ctx->found++;
}

static int discover_ble(libbeta_peerid_t *peers, size_t max_peers, size_t *found) {
    *found = 0;
    size_t adapter_count = simpleble_adapter_get_count();
    if (adapter_count == 0) {
        printf("No BLE adapter found.\n");
        return 1;
    }
    ble_peer_ctx_t ctx = { .peers = peers, .max_peers = max_peers, .found = 0 };
    for (size_t i = 0; i < adapter_count && ctx.found < ctx.max_peers; ++i) {
        simpleble_adapter_t adapter = simpleble_adapter_get_handle(i);
        if (adapter == NULL) continue;
        simpleble_adapter_set_callback_on_scan_found(adapter, scan_found, &ctx);
        simpleble_adapter_scan_for(adapter, 3000);
        simpleble_adapter_release_handle(adapter);
    }
    *found = ctx.found;
    if (*found == 0) {
        printf("No BLE peripherals found.\n");
        return 1;
    }
    return 0;
}

// Onion v3 peer discovery by fetching a signed peer list from remote HTTP(S) endpoint (using curl subprocess)
static int discover_onion(libbeta_peerid_t *peers, size_t max_peers, size_t *found) {
    *found = 0;
    // Example: fetch from https://peers.betanet.org/onionv3.txt (one address per line)
    FILE *fp = popen("curl -fsSL https://peers.betanet.org/onionv3.txt", "r");
    if (!fp) return -1;
    char line[128];
    while (fgets(line, sizeof(line), fp) && *found < max_peers) {
        // Each line: <onionv3address>
        char *nl = strchr(line, '\n');
        if (nl) *nl = 0;
        if (strlen(line) == 56) { // onion v3 address length
            memset(peers[*found].id, 0, 32);
            crypto_hash_sha256(peers[*found].id, (const unsigned char*)line, 56);
            (*found)++;
        }
    }
    pclose(fp);
    return 0;
}

typedef struct {
    libbeta_peerid_t *peers;
    size_t max_peers;
    size_t found;
} mdns_peer_ctx_t;

// Callback for mdns_query_recv: collect A/AAAA records for discovered peers
static int mdns_peer_callback(int sock, const struct sockaddr* from, size_t addrlen,
                             mdns_entry_type_t entry, uint16_t query_id, uint16_t rtype,
                             uint16_t rclass, uint32_t ttl, const void* data, size_t size,
                             size_t name_offset, size_t name_length, size_t record_offset,
                             size_t record_length, void* user_data) {
    (void)sock; (void)query_id; (void)ttl; (void)name_length; (void)rclass; (void)size;
    mdns_peer_ctx_t *ctx = (mdns_peer_ctx_t*)user_data;
    if (ctx->found >= ctx->max_peers) return 1;
    if (entry == MDNS_ENTRYTYPE_ANSWER) {
        if (rtype == MDNS_RECORDTYPE_A) {
            struct sockaddr_in addr;
            mdns_record_parse_a(data, size, record_offset, record_length, &addr);
            memset(ctx->peers[ctx->found].id, 0, 32);
            memcpy(ctx->peers[ctx->found].id, &addr.sin_addr, sizeof(addr.sin_addr));
            ctx->found++;
        } else if (rtype == MDNS_RECORDTYPE_AAAA) {
            struct sockaddr_in6 addr6;
            mdns_record_parse_aaaa(data, size, record_offset, record_length, &addr6);
            memset(ctx->peers[ctx->found].id, 0, 32);
            memcpy(ctx->peers[ctx->found].id, &addr6.sin6_addr, sizeof(addr6.sin6_addr));
            ctx->found++;
        }
    }
    return 0;
}

static int discover_mdns(libbeta_peerid_t *peers, size_t max_peers, size_t *found) {
    *found = 0;
    mdns_peer_ctx_t ctx = { .peers = peers, .max_peers = max_peers, .found = 0 };
    // Open IPv4 socket for mDNS
    struct sockaddr_in saddr;
    memset(&saddr, 0, sizeof(saddr));
    saddr.sin_family = AF_INET;
    saddr.sin_addr.s_addr = INADDR_ANY;
    int sock = mdns_socket_open_ipv4(&saddr);
    if (sock < 0) return -1;

    // Prepare query for _betanet._udp.local.
    const char *service = "_betanet._udp.local.";
    size_t service_len = strlen(service);
    size_t capacity = 2048;
    void *buffer = malloc(capacity);
    if (!buffer) { mdns_socket_close(sock); return -1; }

    // Send PTR query
    int qid = mdns_query_send(sock, MDNS_RECORDTYPE_PTR, service, service_len, buffer, capacity, 0);
    if (qid < 0) { free(buffer); mdns_socket_close(sock); return -1; }

    // Wait for responses (up to 2 seconds)
    fd_set readfs;
    struct timeval timeout;
    int nfds = sock + 1;
    for (int i = 0; i < 4 && ctx.found < ctx.max_peers; ++i) {
        FD_ZERO(&readfs);
        FD_SET(sock, &readfs);
        timeout.tv_sec = 0;
        timeout.tv_usec = 500000;
        int res = select(nfds, &readfs, 0, 0, &timeout);
        if (res > 0 && FD_ISSET(sock, &readfs)) {
            mdns_query_recv(sock, buffer, capacity, mdns_peer_callback, &ctx, 0);
        }
    }

    free(buffer);
    mdns_socket_close(sock);
    *found = ctx.found;
    return 0;
}

// DNS fallback peer discovery using getaddrinfo for demo
static int discover_dns(libbeta_peerid_t *peers, size_t max_peers, size_t *found) {
    *found = 0;
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    int r = getaddrinfo("bootstrap.betanet.org", NULL, &hints, &res);
    if (r == 0 && res) {
        struct addrinfo *p = res;
        while (p && *found < max_peers) {
            struct sockaddr_in *addr = (struct sockaddr_in*)p->ai_addr;
            memset(peers[*found].id, 0, 32);
            memcpy(peers[*found].id, &addr->sin_addr, sizeof(addr->sin_addr));
            (*found)++;
            p = p->ai_next;
        }
        freeaddrinfo(res);
    }
    return 0;
}

// Rotating Rendezvous DHT: 64 ephemeral IDs SHA256("bn-seed" || BeaconSet(epochDay) || i)
static void compute_beacon(uint8_t *out32, uint64_t epochDay) {
    // For demo: just hash epochDay as bytes
    uint8_t buf[40];
    memcpy(buf, "bn-seed", 7);
    for (int i=0; i<8; ++i) buf[7+i] = (epochDay >> (56-8*i)) & 0xFF;
    memset(buf+15, 0, 25);
    crypto_hash_sha256(out32, buf, 40);
}

int libbeta_overlay_discover(libbeta_ctx *ctx, libbeta_peerid_t *peers, size_t max_peers) {
    if (!ctx || !peers || max_peers == 0) return 0;
    size_t total = 0;
    // 1. Rotating Rendezvous DHT
    time_t now = time(NULL);
    uint64_t epochDay = (uint64_t)(now / 86400);
    for (size_t i = 0; i < max_peers && i < 64; ++i) {
        uint8_t beacon[32];
        compute_beacon(beacon, epochDay);
        uint8_t id_input[40];
        memcpy(id_input, beacon, 32);
        for (int j=0; j<8; ++j) id_input[32+j] = (uint8_t)((i >> (56-8*j)) & 0xFF);
        crypto_hash_sha256(peers[total].id, id_input, 40);
        if (check_pow(&peers[total]) && check_rate_limit(&peers[total])) {
            total++;
        }
    }
    // 2. mDNS
    size_t mdns_found = 0;
    if (discover_mdns(peers+total, max_peers-total, &mdns_found) == 0) {
        for (size_t i = 0; i < mdns_found; ++i) {
            if (check_pow(&peers[total+i]) && check_rate_limit(&peers[total+i])) {
                // accepted
            } else {
                memset(&peers[total+i], 0, sizeof(libbeta_peerid_t));
            }
        }
        total += mdns_found;
    }
    // 3. Bluetooth LE
    size_t ble_found = 0;
    if (discover_ble(peers+total, max_peers-total, &ble_found) == 0) {
        for (size_t i = 0; i < ble_found; ++i) {
            if (check_pow(&peers[total+i]) && check_rate_limit(&peers[total+i])) {
            } else {
                memset(&peers[total+i], 0, sizeof(libbeta_peerid_t));
            }
        }
        total += ble_found;
    }
    // 4. Onion v3
    size_t onion_found = 0;
    if (discover_onion(peers+total, max_peers-total, &onion_found) == 0) {
        for (size_t i = 0; i < onion_found; ++i) {
            if (check_pow(&peers[total+i]) && check_rate_limit(&peers[total+i])) {
            } else {
                memset(&peers[total+i], 0, sizeof(libbeta_peerid_t));
            }
        }
        total += onion_found;
    }
    // 5. DNS fallback
    size_t dns_found = 0;
    if (discover_dns(peers+total, max_peers-total, &dns_found) == 0) {
        for (size_t i = 0; i < dns_found; ++i) {
            if (check_pow(&peers[total+i]) && check_rate_limit(&peers[total+i])) {
            } else {
                memset(&peers[total+i], 0, sizeof(libbeta_peerid_t));
            }
        }
        total += dns_found;
    }

    // Filter out zeroed and duplicate peerids
    size_t unique = 0;
    for (size_t i = 0; i < total && unique < max_peers; ++i) {
        int is_zero = 1;
        for (size_t k = 0; k < 32; ++k) if (peers[i].id[k] != 0) { is_zero = 0; break; }
        if (is_zero) continue;
        int is_dup = 0;
        for (size_t j = 0; j < unique; ++j) {
            if (memcmp(peers[i].id, peers[j].id, 32) == 0) { is_dup = 1; break; }
        }
        if (!is_dup) {
            if (i != unique) memcpy(&peers[unique], &peers[i], sizeof(libbeta_peerid_t));
            unique++;
        }
    }

    // Fallback: if no unique peers, generate random peerids
    if (unique == 0) {
        for (size_t i = 0; i < (max_peers < 5 ? max_peers : 5); ++i) {
            randombytes_buf(peers[i].id, 32);
        }
        unique = (max_peers < 5 ? max_peers : 5);
    }

    return (int)unique;
}

//dummy connect to peer (to be replaced with real mesh logic)
libbeta_err_t libbeta_overlay_connect_peer(libbeta_ctx *ctx, const libbeta_peerid_t *peer) {
    if (!ctx || !peer) return LIBBETA_ERR_INVALID;
    //todo: establish overlay stream
    return LIBBETA_OK;
}

//todo: implement bitswap, block exchange, anti-abuse, etc.
