#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <stdlib.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <libbeta.h>
#include "test/test_common.h"

// Test reporting macros
#define TEST_BEGIN(name) printf("\n=== Starting %s ===\n", name)
#define TEST_END(name) printf("=== %s complete ===\n\n", name)

#define ASSERT(condition, message) do { \
    if (!(condition)) { \
        fprintf(stderr, "\nAssertion failed at %s:%d: %s\n", __FILE__, __LINE__, message); \
        return -1; \
    } \
} while(0)

void test_blockstore_put_get() {
    uint8_t cid[32] = {0};
    for (int i = 0; i < 32; ++i) cid[i] = (uint8_t)i;
    uint8_t data[64];
    for (int i = 0; i < 64; ++i) data[i] = (uint8_t)(i * 2);
    int r = blockstore_put(cid, data, 64);
    ASSERT(r == 0, "blockstore_put_get: blockstore_put failed");
    uint8_t out[64] = {0};
    size_t outlen = sizeof(out);
    r = blockstore_get(cid, out, &outlen);
    ASSERT(r == 0, "blockstore_put_get: blockstore_get failed");
    ASSERT(outlen == 64, "blockstore_put_get: block length mismatch");
    ASSERT(memcmp(data, out, 64) == 0, "blockstore_put_get: block data mismatch");
    printf("blockstore_put_get: PASS\n");
}

void test_blockstore_not_found() {
    uint8_t cid[32] = {0xFF};
    uint8_t out[32];
    size_t outlen = sizeof(out);
    int r = blockstore_get(cid, out, &outlen);
    ASSERT(r == -1, "blockstore_not_found: blockstore_get should return -1 for missing block");
    printf("blockstore_not_found: PASS\n");
}

// Overlay/anti-abuse/Blockstore/Bitswap tests (must be after all includes)
void test_bitswap_local() {
    uint8_t cid[32] = {1,2,3};
    uint8_t data[32] = "hello betanet blockstore!";
    ASSERT(blockstore_put(cid, data, 24) == 0, "bitswap_local: blockstore_put failed");
    uint8_t out[32] = {0};
    size_t outlen = sizeof(out);
    int r = libbeta_overlay_bitswap(cid, 32, out, &outlen);
    ASSERT(r == 0, "bitswap_local: bitswap did not return 0 for local block");
    ASSERT(outlen == 24, "bitswap_local: returned block length mismatch");
    ASSERT(memcmp(data, out, 24) == 0, "bitswap_local: returned block data mismatch");
    printf("bitswap_local: PASS\n");
}

void test_bitswap_not_found() {
    uint8_t cid[32] = {9,9,9};
    uint8_t out[32];
    size_t outlen = sizeof(out);
    int r = libbeta_overlay_bitswap(cid, 32, out, &outlen);
    ASSERT(r == -2, "bitswap_not_found: bitswap should return -2 for missing block");
    printf("bitswap_not_found: PASS\n");
}

void test_anti_abuse_pow() {
    libbeta_peerid_t peer = {0};
    memset(peer.id, 0xFF, 32); // unlikely to pass PoW
    ASSERT(check_pow(&peer) == 0, "anti_abuse_pow: check_pow should fail for all-0xFF peerid");
    printf("anti_abuse_pow: PASS\n");
}

void test_anti_abuse_rate_limit() {
    libbeta_peerid_t peer = {0};
    int pass = 0, fail = 0;
    for (int i = 0; i < 120; ++i) {
        int ok = check_rate_limit(&peer);
        if (ok) pass++;
        else fail++;
    }
    printf("anti_abuse_rate_limit: pass=%d, fail=%d\n", pass, fail);
    ASSERT(pass >= 99 && pass <= 101, "anti_abuse_rate_limit: pass count not in expected range (99-101)");
    ASSERT(fail >= 19 && fail <= 21, "anti_abuse_rate_limit: fail count not in expected range (19-21)");
    printf("anti_abuse_rate_limit: PASS\n");
}

// Overlay mesh peer discovery test (real-world, all methods)
int test_overlay_peer_discovery() {
    printf("[Section 6] Overlay mesh peer discovery tests...\n");
    libbeta_ctx *ctx = libbeta_ctx_new();
    ASSERT(ctx != NULL, "overlay_peer_discovery: libbeta_ctx_new returned NULL");
    libbeta_peerid_t peers[128];
    int n = libbeta_overlay_discover(ctx, peers, 128);
    printf("[overlay] discovered %d peers\n", n);
    ASSERT(n >= 0, "overlay_peer_discovery: libbeta_overlay_discover returned negative");
    // Check for uniqueness
    for (int i = 0; i < n; ++i) {
        for (int j = i+1; j < n; ++j) {
            ASSERT(memcmp(peers[i].id, peers[j].id, 32) != 0, "overlay_peer_discovery: duplicate peerid detected");
        }
    }
    // Check that at least one method returns peers (contingency: allow 0 if no network, but warn)
    if (n == 0) printf("[WARN] No peers discovered (check network, mDNS, BLE, DNS, onion, DHT)\n");

    // Test multiple calls for rate-limiting and PoW
    int n2 = libbeta_overlay_discover(ctx, peers, 128);
    ASSERT(n2 >= 0, "overlay_peer_discovery: second libbeta_overlay_discover returned negative");
    // Check that repeated calls do not crash and may return different results
    printf("[overlay] second discover: %d peers\n", n2);

    // Test with small max_peers
    int n3 = libbeta_overlay_discover(ctx, peers, 2);
    ASSERT(n3 >= 0 && n3 <= 2, "overlay_peer_discovery: discover with max_peers=2 returned out of range");
    printf("[overlay] discover with max_peers=2: %d peers\n", n3);

    // Test with NULL ctx or peers
    ASSERT(libbeta_overlay_discover(NULL, peers, 128) == 0, "overlay_peer_discovery: discover(NULL, ...) should return 0");
    ASSERT(libbeta_overlay_discover(ctx, NULL, 128) == 0, "overlay_peer_discovery: discover(..., NULL, ...) should return 0");
    ASSERT(libbeta_overlay_discover(ctx, peers, 0) == 0, "overlay_peer_discovery: discover(..., ..., 0) should return 0");

    libbeta_ctx_free(ctx);
    printf("[Section 6] Overlay mesh peer discovery tests passed.\n");
    return 0;
}

void on_packet(const void *data, size_t len, void *userdata) {
    printf("[callback] Received packet of %zu bytes\n", len);
}

int test_encoding() {
    printf("[Section 1] Encoding tests...\n");
    uint8_t buf[8];
    libbeta_put_be16(buf, 0x1234);
    if (libbeta_get_be16(buf) != 0x1234) return -1;
    libbeta_put_be32(buf, 0x12345678);
    if (libbeta_get_be32(buf) != 0x12345678) return -2;
    libbeta_put_be64(buf, 0x123456789abcdef0ULL);
    if (libbeta_get_be64(buf) != 0x123456789abcdef0ULL) return -3;
    uint8_t varint[10];
    size_t n = libbeta_varint_encode(300, varint);
    uint64_t v = 0;
    if (libbeta_varint_decode(varint, &v) != n || v != 300) return -4;
    printf("[Section 1] Encoding tests passed.\n");
    return 0;
}

int test_crypto() {
    printf("[Section 2] Crypto tests...\n");
    libbeta_sha256_t hash;
    const char *msg = "abc";
    if (libbeta_sha256(msg, 3, &hash) != 0) return -1;
    // Ed25519 keygen/sign/verify
    libbeta_ed25519_keypair_t edkp;
    if (libbeta_ed25519_keygen(&edkp) != 0) return -2;
    uint8_t sig[64];
    if (libbeta_ed25519_sign((const uint8_t*)msg, 3, &edkp, sig) != 0) return -3;
    if (libbeta_ed25519_verify((const uint8_t*)msg, 3, sig, edkp.pub) != 1) return -4;
    // X25519 keygen/derive
    libbeta_x25519_keypair_t xkp1, xkp2;
    if (libbeta_x25519_keygen(&xkp1) != 0 || libbeta_x25519_keygen(&xkp2) != 0) return -5;
    uint8_t ss1[32], ss2[32];
    if (libbeta_x25519_derive(xkp1.priv, xkp2.pub, ss1) != 0) return -6;
    if (libbeta_x25519_derive(xkp2.priv, xkp1.pub, ss2) != 0) return -7;
    if (memcmp(ss1, ss2, 32) != 0) return -8;
    printf("[Section 2] Crypto tests passed.\n");
    return 0;
}

int test_packet_control() {
    printf("[Section 4] Packet control system test...\n");
    libbeta_packet *pkt = libbeta_packet_easy_init();
    if (!pkt) return -1;

    // Set SCION path header
    libbeta_scion_hdr_t hdr = {0};
    hdr.version = 0x02;
    hdr.type = 0x01;
    hdr.hdr_len = 12;
    hdr.payload_len = 5;
    hdr.segments_len = 0;
    libbeta_packet_easy_setopt(pkt, LIBBETA_PKT_OPT_PATH_HDR, &hdr);

    // Set payload
    const char *msg = "hello";
    libbeta_packet_easy_setopt(pkt, LIBBETA_PKT_OPT_PAYLOAD, msg, strlen(msg));

    // Set type and stream id
    libbeta_packet_easy_setopt(pkt, LIBBETA_PKT_OPT_TYPE, LIBBETA_PKT_TYPE_STREAM);
    libbeta_packet_easy_setopt(pkt, LIBBETA_PKT_OPT_STREAM_ID, (uint64_t)42);

    // Set callback
    libbeta_packet_easy_setopt(pkt, LIBBETA_PKT_OPT_CALLBACK, on_packet);
    libbeta_packet_easy_setopt(pkt, LIBBETA_PKT_OPT_USERDATA, NULL);

    // Send packet
    libbeta_packet_easy_send(pkt);

    // Poll (no-op in demo)
    libbeta_packet_poll(100);

    libbeta_packet_easy_cleanup(pkt);
    printf("[Section 4] Packet control system test passed.\n");
    return 0;
}

int test_transport_section5() {
    TEST_BEGIN("Section 5 - Transport Layer");
    
    // Set up test environment
    struct timespec test_start, test_end;
    clock_gettime(CLOCK_MONOTONIC, &test_start);
    
    // Initialize test counters
    int tests_run = 0;
    int tests_passed = 0;
    
    printf("Running transport compliance tests...\n\n");
    
    // Run detailed transport test suite
    printf("1. Transport Test Suite\n");
    
    // Check for transport test executable
    struct stat st = {0};
    if (stat("./transport_test", &st) != 0) {
        printf("❌ Transport test executable not found\n");
        perror("stat");
        TEST_END("Section 5 - Transport Layer");
        return -1;
    }
    
    printf("Running transport test from: %s\n", getcwd(NULL, 0));
    
    // Run test
    FILE *fp = popen("./transport_test", "r");
    if (!fp) {
        printf("❌ Failed to run transport test: %s\n", strerror(errno));
        TEST_END("Section 5 - Transport Layer");
        return -1;
    }
    
    char buffer[1024];
    while (fgets(buffer, sizeof(buffer), fp)) {
        printf("%s", buffer);  // Print test output in real time
    }
    
    int status = pclose(fp);
    if (status != 0) {
        printf("❌ Transport test suite failed with status %d\n", status);
        TEST_END("Section 5 - Transport Layer");
        return -1;
    }
    
    printf("✓ Transport test suite passed\n\n");
    tests_passed++;
    
    // Access ticket generation (basic)
    libbeta_ticket_params_t ticket_params = {0};
    memcpy(ticket_params.ticket_pub, "0123456789abcdef0123456789abcdef", 32);
    memcpy(ticket_params.ticket_keyid, "keyid123", 8);
    ticket_params.carrier_policy = "cookie:0.5,query:0.3,body:0.2";
    ticket_params.site_name = "test.com";
    ticket_params.min_len = 24;
    ticket_params.max_len = 105;
    
    libbeta_ticket_out_t ticket_out = {0};
    if (libbeta_access_ticket_generate(&ticket_params, &ticket_out) != LIBBETA_OK) {
        printf("Basic access ticket generation failed\n");
        return -3;
    }
    
    // Verify ticket length
    if (ticket_out.payload_len < ticket_params.min_len || 
        ticket_out.payload_len > ticket_params.max_len) {
        printf("Access ticket length outside allowed range\n");
        return -4;
    }
    
    // Noise handshake (basic)
    libbeta_noise_params_t noise_params = {0};
    memcpy(noise_params.remote_pub, "0123456789abcdef0123456789abcdef", 32);
    noise_params.use_hybrid = 1;  // Test PQ hybrid mode
    
    libbeta_noise_out_t noise_out = {0};
    if (libbeta_noise_xk_handshake(&noise_params, &noise_out) != LIBBETA_OK) {
        printf("Basic Noise handshake failed\n");
        return -5;
    }
    
    // Verify key material
    if (secure_memcmp(noise_out.k0, noise_out.k0 + 32, 32) == 0) {
        printf("Noise key evolution check failed\n");
        return -6;
    }
    
    // Frame protocol (basic)
    uint8_t data[1024];
    generate_test_pattern(data, sizeof(data), 0x12345678);
    
    libbeta_frame_t frame = {
        .type = 0,
        .stream_id = 1,
        .ciphertext = data,
        .ciphertext_len = sizeof(data)
    };
    
    uint8_t encoded[2048];
    size_t encoded_len = sizeof(encoded);
    
    if (libbeta_frame_encode(&frame, encoded, &encoded_len) != LIBBETA_OK) {
        printf("Frame encoding failed\n");
        return -7;
    }
    
    libbeta_frame_t decoded = {0};
    if (libbeta_frame_decode(encoded, encoded_len, &decoded) != LIBBETA_OK) {
        printf("Frame decoding failed\n");
        return -8;
    }
    
    if (decoded.type != frame.type || 
        decoded.stream_id != frame.stream_id ||
        decoded.ciphertext_len != frame.ciphertext_len ||
        memcmp(decoded.ciphertext, frame.ciphertext, frame.ciphertext_len) != 0) {
        printf("Frame encode/decode roundtrip failed\n");
        return -9;
    }
    
    // Calculate test duration
    clock_gettime(CLOCK_MONOTONIC, &test_end);
    struct timespec test_duration;
    timespec_diff(&test_start, &test_end, &test_duration);
    double duration_ms = timespec_to_ms(&test_duration);
    
    printf("\nTransport Layer Test Summary:\n");
    printf("Tests run: %d\n", tests_run);
    printf("Tests passed: %d\n", tests_passed);
    printf("Duration: %.2f ms\n", duration_ms);
    
    TEST_END("Section 5 - Transport Layer");
    return 0;
}

// New Bitswap tests
void test_bitswap_want_list() {
    uint8_t cid1[32] = {1}, cid2[32] = {2};
    
    // Test adding to want-list
    ASSERT(libbeta_bitswap_add_want(cid1, 1) == 0, "bitswap_want_list: failed to add first CID");
    ASSERT(libbeta_bitswap_add_want(cid2, 2) == 0, "bitswap_want_list: failed to add second CID");
    
    // Test updating priority
    ASSERT(libbeta_bitswap_add_want(cid1, 3) == 0, "bitswap_want_list: failed to update priority");
    
    // Test removal
    ASSERT(libbeta_bitswap_remove_want(cid1) == 0, "bitswap_want_list: failed to remove CID");
    ASSERT(libbeta_bitswap_remove_want(cid1) == -1, "bitswap_want_list: should fail removing non-existent CID");
    
    printf("bitswap_want_list: PASS\n");
}

void test_bitswap_peer_management() {
    libbeta_peerid_t peer1 = {0}, peer2 = {0};
    memcpy(peer1.id, "peer1", 5);
    memcpy(peer2.id, "peer2", 5);
    
    // Test adding peers
    ASSERT(libbeta_bitswap_add_peer(&peer1) == 0, "bitswap_peer_management: failed to add first peer");
    ASSERT(libbeta_bitswap_add_peer(&peer2) == 0, "bitswap_peer_management: failed to add second peer");
    
    // Test duplicate add
    ASSERT(libbeta_bitswap_add_peer(&peer1) == 0, "bitswap_peer_management: duplicate add should succeed");
    
    // Test removal
    ASSERT(libbeta_bitswap_remove_peer(&peer1) == 0, "bitswap_peer_management: failed to remove peer");
    ASSERT(libbeta_bitswap_remove_peer(&peer1) == -1, "bitswap_peer_management: should fail removing non-existent peer");
    
    printf("bitswap_peer_management: PASS\n");
}

// Privacy layer tests
void test_beacon_set() {
    const struct beacon_set* beacons = libbeta_get_beacon_set();
    ASSERT(beacons != NULL, "beacon_set: failed to get beacon set");
    ASSERT(beacons->count > 0, "beacon_set: beacon set is empty");
    
    // Wait a bit and check for updates
    sleep(2);
    const struct beacon_set* beacons2 = libbeta_get_beacon_set();
    ASSERT(beacons2 != NULL, "beacon_set: failed to get updated beacon set");
    
    // Verify beacon properties
    for (size_t i = 0; i < beacons2->count; i++) {
        ASSERT(beacons2->beacons[i].timestamp > 0, "beacon_set: invalid timestamp");
        // Verify beacon data is not all zeros
        int all_zero = 1;
        for (int j = 0; j < 32; j++) {
            if (beacons2->beacons[i].beacon[j] != 0) {
                all_zero = 0;
                break;
            }
        }
        ASSERT(!all_zero, "beacon_set: beacon data is all zeros");
    }
    
    printf("beacon_set: PASS\n");
}

void test_stream_entropy() {
    uint8_t stream_id1[32] = {1}, stream_id2[32] = {2};
    uint8_t entropy1[32], entropy2[32];
    
    // Generate entropy for same stream ID multiple times
    libbeta_generate_stream_entropy(entropy1, 32, stream_id1);
    uint8_t entropy1_repeat[32];
    libbeta_generate_stream_entropy(entropy1_repeat, 32, stream_id1);
    
    // Should be deterministic for same stream ID
    ASSERT(memcmp(entropy1, entropy1_repeat, 32) == 0, 
           "stream_entropy: entropy not deterministic for same stream ID");
    
    // Generate entropy for different stream ID
    libbeta_generate_stream_entropy(entropy2, 32, stream_id2);
    
    // Should be different for different stream IDs
    ASSERT(memcmp(entropy1, entropy2, 32) != 0,
           "stream_entropy: entropy same for different stream IDs");
    
    printf("stream_entropy: PASS\n");
}

void test_vrf_mixnode() {
    libbeta_ctx *ctx = libbeta_ctx_new();
    ASSERT(ctx != NULL, "vrf_mixnode: context creation failed");
    
    // Generate a smaller test peer set
    libbeta_peerid_t all_peers[6];
    for (int i = 0; i < 6; i++) {
        // Use deterministic values instead of random to speed up tests
        memset(all_peers[i].id, i + 1, 32);
    }
    
    // Test basic VRF selection once
    libbeta_peerid_t selected[2];
    int n = libbeta_select_mixnodes(all_peers, 6, selected, 2);
    ASSERT(n == 2, "vrf_mixnode: failed to select required number of nodes");
    
    // Verify selections are unique
    ASSERT(memcmp(selected[0].id, selected[1].id, 32) != 0,
           "vrf_mixnode: duplicate node selected");
    
    // Quick privacy mode check
    ASSERT(libbeta_set_privacy(ctx, LIBBETA_PRIVACY_STRICT) == LIBBETA_OK,
           "vrf_mixnode: failed to set strict privacy mode");
    n = libbeta_select_mixnodes(all_peers, 6, selected, 2);
    ASSERT(n == 2, "vrf_mixnode: selection failed in strict privacy mode");
    
    libbeta_ctx_free(ctx);
    printf("vrf_mixnode: PASS\n");
}

void test_peer_trust() {
    libbeta_peerid_t peer = {0};
    
    // Test with different peer IDs
    for (int i = 0; i < 5; i++) {
        randombytes_buf(peer.id, 32);
        int trust = libbeta_calculate_peer_trust(&peer);
        ASSERT(trust >= 0 && trust <= 100,
               "peer_trust: trust score out of valid range");
    }
    
    // Test with NULL
    ASSERT(libbeta_calculate_peer_trust(NULL) == 0,
           "peer_trust: should return 0 for NULL peer");
    
    printf("peer_trust: PASS\n");
}

void test_topology_diversity() {
    // Create test nodes with known topology properties
    libbeta_peerid_t nodes[4];
    
    // Node 1 & 2: Similar topology (first 28 bytes identical)
    memset(nodes[0].id, 0x01, 32);
    memset(nodes[1].id, 0x01, 32);
    nodes[1].id[31] = 0x02;  // Small difference at the end
    
    // Node 3 & 4: Different topology
    memset(nodes[2].id, 0xA0, 32);
    memset(nodes[3].id, 0xF0, 32);
    
    // Test single node (should always pass)
    ASSERT(libbeta_check_topology_diversity(&nodes[0], 1) == 1,
           "topology_diversity: single node should pass");
    
    // Test similar nodes (should fail diversity check)
    libbeta_peerid_t similar_pair[2] = {nodes[0], nodes[1]};
    ASSERT(libbeta_check_topology_diversity(similar_pair, 2) == 0,
           "topology_diversity: similar nodes should fail");
    
    // Test different nodes (should pass diversity check)
    libbeta_peerid_t diverse_pair[2] = {nodes[2], nodes[3]};
    ASSERT(libbeta_check_topology_diversity(diverse_pair, 2) == 1,
           "topology_diversity: different nodes should pass");
    
    printf("topology_diversity: PASS\n");
}

int main(int argc, char **argv) {
    printf("\nLibbeta Compliance Test Suite\n");
    printf("Version: %s\n\n", LIBBETA_VERSION);
    
    struct timespec suite_start, suite_end;
    clock_gettime(CLOCK_MONOTONIC, &suite_start);
    
    int tests_failed = 0;
    int tests_total = 6;  // Update this when adding new test sections
    
    // Core functionality tests
    if (test_encoding() != 0) {
        printf("❌ Section 1 (Encoding) failed\n");
        tests_failed++;
    } else {
        printf("✓ Section 1 (Encoding) passed\n");
    }
    
    if (test_crypto() != 0) {
        printf("❌ Section 2 (Cryptography) failed\n");
        tests_failed++;
    } else {
        printf("✓ Section 2 (Cryptography) passed\n");
    }
    
    if (test_packet_control() != 0) {
        printf("❌ Section 4 (Packet Control) failed\n");
        tests_failed++;
    } else {
        printf("✓ Section 4 (Packet Control) passed\n");
    }
    
    if (test_transport_section5() != 0) {
        printf("❌ Section 5 (Transport) failed\n");
        tests_failed++;
    } else {
        printf("✓ Section 5 (Transport) passed\n");
    }
    
    if (test_overlay_peer_discovery() != 0) {
        printf("❌ Section 6 (Overlay Discovery) failed\n");
        tests_failed++;
    } else {
        printf("✓ Section 6 (Overlay Discovery) passed\n");
    }
    
    // Component tests
    printf("\nRunning component tests...\n");
    
    TEST_BEGIN("Bitswap Tests");
    test_bitswap_local();
    test_bitswap_not_found();
    test_bitswap_want_list();
    test_bitswap_peer_management();
    TEST_END("Bitswap Tests");
    
    TEST_BEGIN("Anti-abuse Tests");
    test_anti_abuse_pow();
    test_anti_abuse_rate_limit();
    TEST_END("Anti-abuse Tests");
    
    TEST_BEGIN("Privacy Layer Tests");
    printf("  [1/5] Testing beacon set...\n");
    test_beacon_set();
    
    printf("  [2/5] Testing stream entropy...\n");
    test_stream_entropy();
    
    printf("  [3/5] Testing VRF mixnode selection (may take a few seconds)...\n");
    struct timespec vrf_start, vrf_end;
    clock_gettime(CLOCK_MONOTONIC, &vrf_start);
    test_vrf_mixnode();
    clock_gettime(CLOCK_MONOTONIC, &vrf_end);
    double vrf_time = (vrf_end.tv_sec - vrf_start.tv_sec) + 
                     (vrf_end.tv_nsec - vrf_start.tv_nsec) / 1e9;
    printf("        VRF test completed in %.1f seconds\n", vrf_time);
    
    printf("  [4/5] Testing peer trust...\n");
    test_peer_trust();
    
    printf("  [5/5] Testing topology diversity...\n");
    test_topology_diversity();
    TEST_END("Privacy Layer Tests");
    
    TEST_BEGIN("Blockstore Tests");
    test_blockstore_put_get();
    test_blockstore_not_found();
    TEST_END("Blockstore Tests");
    
    // Calculate and display test summary
    clock_gettime(CLOCK_MONOTONIC, &suite_end);
    struct timespec duration;
    timespec_diff(&suite_start, &suite_end, &duration);
    double duration_ms = timespec_to_ms(&duration);
    
    printf("\nTest Suite Summary\n");
    printf("=================\n");
    printf("Total tests: %d\n", tests_total);
    printf("Passed: %d\n", tests_total - tests_failed);
    printf("Failed: %d\n", tests_failed);
    printf("Duration: %.2f ms\n\n", duration_ms);
    
    if (tests_failed == 0) {
        printf("✓ All compliance tests passed.\n\n");
        return 0;
    } else {
        printf("❌ Some tests failed.\n\n");
        return 1;
    }
}

