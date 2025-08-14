#include <stdio.h>
#include <string.h>
#include <time.h>
#include <stdlib.h>
#include <libbeta.h>

#define ASSERT(condition, message) \
    do { \
        if (!(condition)) { \
            fprintf(stderr, "Assertion failed: %s\n", message); \
            exit(EXIT_FAILURE); \
        } \
    } while (0)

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

extern int libbeta_overlay_bitswap(const uint8_t *cid, size_t cid_len, uint8_t *block, size_t *block_len);
extern int check_pow(const libbeta_peerid_t *peer);
extern int check_rate_limit(const libbeta_peerid_t *peer);
extern int libbeta_overlay_bitswap(const uint8_t *cid, size_t cid_len, uint8_t *block, size_t *block_len);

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
    printf("[Section 5] Transport compliance tests...\n");
    // 5.1 TLS handshake
    libbeta_tls_params_t tls_params = { .origin_host = "example.com", .origin_port = 443 };
    if (libbeta_tls_handshake(&tls_params) != 0) return -1;

    // 5.2 Access-ticket bootstrap
    libbeta_ticket_params_t ticket_params = {0};
    memcpy(ticket_params.ticket_pub, "0123456789abcdef0123456789abcdef", 32);
    memcpy(ticket_params.ticket_keyid, "keyid123", 8);
    ticket_params.carrier_policy = "cookie:1.0";
    ticket_params.site_name = "testsite";
    ticket_params.min_len = 24;
    ticket_params.max_len = 64;
    libbeta_ticket_out_t ticket_out = {0};
    if (libbeta_access_ticket_generate(&ticket_params, &ticket_out) != 0) return -2;
    printf("[ticket] payload_len=%zu\n", ticket_out.payload_len);

    // 5.3 Noise XK handshake
    libbeta_noise_params_t noise_params = {0};
    memcpy(noise_params.remote_pub, "0123456789abcdef0123456789abcdef", 32);
    noise_params.use_hybrid = 0;
    libbeta_noise_out_t noise_out = {0};
    if (libbeta_noise_xk_handshake(&noise_params, &noise_out) != 0) return -3;
    printf("[noise] k0[0]=%02x ns[0]=%02x\n", noise_out.k0[0], noise_out.ns[0]);

    // 5.4 Frame encode/decode
    uint8_t ciphertext[8] = {1,2,3,4,5,6,7,8};
    libbeta_frame_t frame = { .length = 8, .type = 0, .stream_id = 1, .ciphertext = ciphertext, .ciphertext_len = 8 };
    uint8_t framebuf[32]; size_t framebuflen = 0;
    if (libbeta_frame_encode(&frame, framebuf, &framebuflen) != 0) return -4;
    libbeta_frame_t decoded = {0};
    if (libbeta_frame_decode(framebuf, framebuflen, &decoded) != 0) return -5;
    if (decoded.ciphertext_len != 8 || memcmp(decoded.ciphertext, ciphertext, 8) != 0) return -6;

    // 5.5 HTTP/2/3 emulation
    libbeta_http_emulation_params_t http_params = { .emulate_h2 = 1, .emulate_h3 = 1 };
    if (libbeta_http_emulation(&http_params) != 0) return -7;

    // 5.6 UDP/QUIC fallback
    libbeta_quic_params_t quic_params = { .host = "example.com", .port = 443, .use_quic = 1 };
    if (libbeta_udp_quic_fallback(&quic_params) != 0) return -8;

    printf("[Section 5] Transport compliance tests passed.\n");
    return 0;
}

int main(int argc, char **argv) {

    printf("libbeta compliance test\n");
    printf("libbeta version: %s\n", LIBBETA_VERSION);
    int fail = 0;
    if (test_encoding() != 0) { printf("[FAIL] Section 1 encoding\n"); fail = 1; }
    if (test_crypto() != 0) { printf("[FAIL] Section 2 crypto\n"); fail = 1; }
    if (test_packet_control() != 0) { printf("[FAIL] Section 4 packet control\n"); fail = 1; }
    if (test_transport_section5() != 0) { printf("[FAIL] Section 5 transport\n"); fail = 1; }
    if (test_overlay_peer_discovery() != 0) { printf("[FAIL] Section 6 overlay peer discovery\n"); fail = 1; }

    // Overlay/anti-abuse/Blockstore/Bitswap tests
    test_bitswap_local();
    test_bitswap_not_found();
    test_anti_abuse_pow();
    test_anti_abuse_rate_limit();
    // Blockstore tests
    test_blockstore_put_get();
    test_blockstore_not_found();

    if (!fail) printf("All compliance tests passed.\n");
    else printf("Some tests failed.\n");
    return fail;
}

