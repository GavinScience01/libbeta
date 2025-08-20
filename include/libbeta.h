#ifndef LIBBETA_H
#define LIBBETA_H

#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>
#include <openssl/ssl.h>

#define LIBBETA_VERSION "1.1.0"

#include "libbeta_packet.h"

typedef enum {
    LIBBETA_OK = 0,
    LIBBETA_ERR_GENERIC = -1,
    LIBBETA_ERR_CRYPTO = -2,
    LIBBETA_ERR_NETWORK = -3,
    LIBBETA_ERR_PROTOCOL = -4,
    LIBBETA_ERR_TIMEOUT = -5,
    LIBBETA_ERR_UNSUPPORTED = -6,
    LIBBETA_ERR_INVALID = -7
} libbeta_err_t;

#define LIBBETA_VERSION "1.1.0"

//ssl help
int ssl_write_nonblocking(SSL *ssl, int sock, const void *buf, int len);
int ssl_read_nonblocking(SSL *ssl, int sock, void *buf, int len);
void wait_for_event(int sock, int want_read);

//encoding utilities
void libbeta_put_be16(uint8_t *out, uint16_t v);
void libbeta_put_be32(uint8_t *out, uint32_t v);
void libbeta_put_be64(uint8_t *out, uint64_t v);
uint16_t libbeta_get_be16(const uint8_t *in);
uint32_t libbeta_get_be32(const uint8_t *in);
uint64_t libbeta_get_be64(const uint8_t *in);
size_t libbeta_varint_encode(uint64_t v, uint8_t *out);
size_t libbeta_varint_decode(const uint8_t *in, uint64_t *v);

//cryptography primitives
typedef struct {
    uint8_t hash[32];
} libbeta_sha256_t;
int libbeta_sha256(const void *data, size_t len, libbeta_sha256_t *out);

typedef struct {
    uint8_t priv[32];
    uint8_t pub[32];
} libbeta_x25519_keypair_t;
int libbeta_x25519_keygen(libbeta_x25519_keypair_t *kp);
int libbeta_x25519_derive(const uint8_t *priv, const uint8_t *pub, uint8_t *ss);

typedef struct {
    uint8_t pub[32];
    uint8_t priv[64];
} libbeta_ed25519_keypair_t;
int libbeta_ed25519_keygen(libbeta_ed25519_keypair_t *kp);
int libbeta_ed25519_sign(const uint8_t *msg, size_t msglen, const libbeta_ed25519_keypair_t *kp, uint8_t *sig64);
int libbeta_ed25519_verify(const uint8_t *msg, size_t msglen, const uint8_t *sig64, const uint8_t *pub32);

//chacha20-poly1305 AEAD
int libbeta_chacha20poly1305_encrypt(const uint8_t *key, const uint8_t *nonce, const uint8_t *aad, size_t aadlen, const uint8_t *plaintext, size_t plen, uint8_t *ciphertext, uint8_t *tag);
int libbeta_chacha20poly1305_decrypt(const uint8_t *key, const uint8_t *nonce, const uint8_t *aad, size_t aadlen, const uint8_t *ciphertext, size_t clen, const uint8_t *tag, uint8_t *plaintext);

//hkdf-sha256
int libbeta_hkdf_sha256(const uint8_t *salt, size_t saltlen, const uint8_t *ikm, size_t ikmlen, const uint8_t *info, size_t infolen, uint8_t *okm, size_t okmlen);

//x25519-kyber768 hybrid (stub)
int libbeta_hybrid_keygen(uint8_t *pk, uint8_t *sk);
int libbeta_hybrid_derive(const uint8_t *sk, const uint8_t *pk, uint8_t *ss);

//crypto registry (OIDs)
int libbeta_oid_lookup(const char *oid, char *name, size_t namelen);

// BeaconSet entry
typedef struct beacon_entry {
    uint8_t beacon[32];
    uint64_t timestamp;
} beacon_entry_t;

// BeaconSet container
typedef struct beacon_set {
    beacon_entry_t beacons[64];
    size_t count;
} beacon_set_t;

typedef struct {
    uint8_t id[32];
} libbeta_peerid_t;

typedef enum {
    LIBBETA_PRIVACY_HIGH = 0,
    LIBBETA_PRIVACY_MEDIUM = 1,
    LIBBETA_PRIVACY_LOW = 2,
    LIBBETA_PRIVACY_STRICT = 0,      // Alias for HIGH
    LIBBETA_PRIVACY_BALANCED = 1,    // Alias for MEDIUM
    LIBBETA_PRIVACY_PERFORMANCE = 2   // Alias for LOW
} libbeta_privacy_mode_t;

typedef struct {
    const char *origin_host;
    uint16_t origin_port;
    const char *access_ticket;
    size_t access_ticket_len;
    int use_quic;
} libbeta_conn_params_t;

typedef struct {
    int connected;
    libbeta_peerid_t self_id;
    libbeta_privacy_mode_t privacy_mode;
    int min_hops;               // Minimum number of hops for mixing
    int min_trust_score;        // Minimum trust score for peer selection
    //...internal state...
} libbeta_ctx;

typedef struct {
    libbeta_peerid_t peer;
    int open;
    //...internal stream state...
} libbeta_stream;

libbeta_err_t libbeta_global_init(void);
void libbeta_global_cleanup(void);
libbeta_ctx *libbeta_ctx_new(void);
void libbeta_ctx_free(libbeta_ctx *ctx);
libbeta_err_t libbeta_connect(libbeta_ctx *ctx, const libbeta_conn_params_t *params);
void libbeta_disconnect(libbeta_ctx *ctx);
libbeta_stream *libbeta_stream_open(libbeta_ctx *ctx, const libbeta_peerid_t *peer);
void libbeta_stream_close(libbeta_stream *stream);
ssize_t libbeta_stream_send(libbeta_stream *stream, const void *buf, size_t len);
ssize_t libbeta_stream_recv(libbeta_stream *stream, void *buf, size_t maxlen);
libbeta_err_t libbeta_get_peerid(libbeta_ctx *ctx, libbeta_peerid_t *out);
int libbeta_bootstrap(libbeta_ctx *ctx, libbeta_peerid_t *peers, size_t max_peers);

libbeta_err_t libbeta_set_privacy(libbeta_ctx *ctx, libbeta_privacy_mode_t mode);

// Bitswap Protocol Functions
int libbeta_bitswap_add_want(const uint8_t *cid, int priority);
int libbeta_bitswap_remove_want(const uint8_t *cid);
int libbeta_bitswap_send_want_list(const libbeta_peerid_t *peer);
int libbeta_bitswap_handle_block(const uint8_t *cid, const uint8_t *data, size_t len);
int libbeta_bitswap_request_blocks(void);
int libbeta_bitswap_add_peer(const libbeta_peerid_t *peer);
int libbeta_bitswap_remove_peer(const libbeta_peerid_t *peer);

// Privacy Layer Functions
const beacon_set_t* libbeta_get_beacon_set(void);
void libbeta_generate_stream_entropy(uint8_t *entropy, size_t len, const uint8_t *stream_id);
int libbeta_calculate_peer_trust(const libbeta_peerid_t *peer);
int libbeta_check_topology_diversity(const libbeta_peerid_t *nodes, size_t count);
libbeta_err_t libbeta_set_privacy(libbeta_ctx *ctx, libbeta_privacy_mode_t mode);
int libbeta_select_mixnodes(const libbeta_peerid_t *all, size_t n, 
                           libbeta_peerid_t *out, size_t hops);

// Section 5: Cover Transport (HTX, TLS, Noise, etc.)

// --- 5.1 TLS handshake ---
typedef struct {
    const char *origin_host;
    uint16_t origin_port;
    // Add more fields as needed for calibration, ALPN, etc.
} libbeta_tls_params_t;
int libbeta_tls_handshake(const libbeta_tls_params_t *params);
int libbeta_server_handshake(SSL *ssl);
int libbeta_server_read(SSL *ssl, void *buf, int len);
int libbeta_server_write(SSL *ssl, const void *buf, int len);
void libbeta_server_cleanup(SSL *ssl, int client_fd);
int libbeta_alpn_select_cb(SSL *ssl, 
                         const unsigned char **out,
                         unsigned char *outlen,
                         const unsigned char *in,
                         unsigned int inlen,
                         void *arg);

// --- 5.2 Access-ticket bootstrap ---
typedef struct {
    uint8_t ticket_pub[32];
    uint8_t ticket_keyid[8];
    const char *carrier_policy; // e.g. "cookie:0.5,query:0.3,body:0.2"
    const char *site_name;     // for cookie
    size_t min_len, max_len;   // padding range
} libbeta_ticket_params_t;
typedef struct {
    uint8_t cli_pub[32];
    uint8_t cli_priv[32];
    uint8_t nonce32[32];
    uint8_t access_ticket[32];
    uint8_t payload[128]; // encoded ticket (max 64+)
    size_t payload_len;
} libbeta_ticket_out_t;
int libbeta_access_ticket_generate(const libbeta_ticket_params_t *params, libbeta_ticket_out_t *out);

// --- 5.3 Noise XK handshake (with PQ) ---
typedef struct {
    uint8_t remote_pub[32]; // X25519 or hybrid
    int use_hybrid;         // 0=X25519, 1=hybrid
    // Add more as needed
} libbeta_noise_params_t;
typedef struct {
    uint8_t k0[64]; // derived session key
    uint8_t ns[12]; // nonce salt
} libbeta_noise_out_t;
int libbeta_noise_xk_handshake(const libbeta_noise_params_t *params, libbeta_noise_out_t *out);

// --- 5.4 Frame format ---
typedef struct {
    uint32_t length; // 24 bits used
    uint8_t type;
    uint64_t stream_id;
    uint8_t *ciphertext;
    size_t ciphertext_len;
} libbeta_frame_t;
int libbeta_frame_encode(const libbeta_frame_t *frame, uint8_t *out, size_t *outlen);
int libbeta_frame_decode(const uint8_t *in, size_t inlen, libbeta_frame_t *frame);

// --- 5.5 HTTP/2/3 emulation ---
typedef struct {
    // Add fields for H2 SETTINGS, PING, PRIORITY, etc.
    int emulate_h2;
    int emulate_h3;
} libbeta_http_emulation_params_t;
int libbeta_http_emulation(const libbeta_http_emulation_params_t *params);

// --- 5.6 UDP/QUIC fallback ---
typedef struct {
    const char *host;
    uint16_t port;
    int use_quic;
} libbeta_quic_params_t;
int libbeta_udp_quic_fallback(const libbeta_quic_params_t *params);

const char *libbeta_strerror(libbeta_err_t err);

#endif // LIBBETA_H
