//libbeta_transport.c - cover transport (HTX, TLS, Noise, etc.)
#define _POSIX_C_SOURCE 200112L
#include "libbeta.h"
#include <stdio.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <sodium.h>
#include <string.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/time.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>

// Internal structures
typedef struct {
    SSL *ssl;
    SSL_CTX *ctx;
    int socket;
    char alpn[16];
    uint8_t handshake_hash[32];
} tls_state_t;

// Helper functions for synchronous I/O
static int ssl_read_blocking(SSL *ssl, void *buf, int len) {
    ERR_clear_error();
    int ret = SSL_read(ssl, buf, len);
    if (ret <= 0) {
        int err = SSL_get_error(ssl, ret);
        if (err == SSL_ERROR_ZERO_RETURN) {
            // Clean shutdown
            return 0;
        }
        fprintf(stderr, "SSL_read failed with error %d\n", err);
        unsigned long ssl_err;
        while ((ssl_err = ERR_get_error()) != 0) {
            char err_buf[256];
            ERR_error_string_n(ssl_err, err_buf, sizeof(err_buf));
            fprintf(stderr, "SSL read error: %s\n", err_buf);
        }
        return -1;
    }
    return ret;
}

static int ssl_write_blocking(SSL *ssl, const void *buf, int len) {
    ERR_clear_error();
    int written = 0;
    while (written < len) {
        int ret = SSL_write(ssl, (const char*)buf + written, len - written);
        if (ret <= 0) {
            int err = SSL_get_error(ssl, ret);
            fprintf(stderr, "SSL_write failed with error %d\n", err);
            unsigned long ssl_err;
            while ((ssl_err = ERR_get_error()) != 0) {
                char err_buf[256];
                ERR_error_string_n(ssl_err, err_buf, sizeof(err_buf));
                fprintf(stderr, "SSL write error: %s\n", err_buf);
            }
            return -1;
        }
        written += ret;
    }
    return written;
}

// Section 5.1: TLS handshake (origin-mirroring, calibration, ALPN)
static void print_ssl_error(const char *context) {
    unsigned long err;
    while ((err = ERR_get_error()) != 0) {
        char err_buf[256];
        ERR_error_string_n(err, err_buf, sizeof(err_buf));
        fprintf(stderr, "SSL error in %s: %s\n", context, err_buf);
    }
}

int libbeta_server_handshake(SSL *ssl) {
    ERR_clear_error();
    int ret = SSL_accept(ssl);
    if (ret != 1) {
        fprintf(stderr, "Server: SSL_accept failed\n");
        unsigned long err;
        while ((err = ERR_get_error()) != 0) {
            char err_buf[256];
            ERR_error_string_n(err, err_buf, sizeof(err_buf));
            fprintf(stderr, "Server SSL error: %s\n", err_buf);
        }
        return -1;
    }

    // Log connection info
    fprintf(stderr, "Server: SSL handshake completed successfully\n");
    fprintf(stderr, "Server: Using cipher: %s\n", SSL_get_cipher(ssl));
    fprintf(stderr, "Server: Protocol version: %s\n", SSL_get_version(ssl));

    return 0;
}

int libbeta_server_read(SSL *ssl, void *buf, int len) {
    ERR_clear_error();
    int ret = SSL_read(ssl, buf, len);
    if (ret <= 0) {
        int err = SSL_get_error(ssl, ret);
        if (err == SSL_ERROR_ZERO_RETURN) {
            // Clean shutdown
            fprintf(stderr, "Server: Client closed connection\n");
            return 0;
        }
        fprintf(stderr, "Server: SSL_read failed with error %d\n", err);
        unsigned long ssl_err;
        while ((ssl_err = ERR_get_error()) != 0) {
            char err_buf[256];
            ERR_error_string_n(ssl_err, err_buf, sizeof(err_buf));
            fprintf(stderr, "Server SSL error: %s\n", err_buf);
        }
        return -1;
    }
    return ret;
}

int libbeta_server_write(SSL *ssl, const void *buf, int len) {
    ERR_clear_error();
    int written = 0;
    while (written < len) {
        int ret = SSL_write(ssl, (const char*)buf + written, len - written);
        if (ret <= 0) {
            int err = SSL_get_error(ssl, ret);
            fprintf(stderr, "Server: SSL_write failed with error %d\n", err);
            unsigned long ssl_err;
            while ((ssl_err = ERR_get_error()) != 0) {
                char err_buf[256];
                ERR_error_string_n(ssl_err, err_buf, sizeof(err_buf));
                fprintf(stderr, "Server SSL error: %s\n", err_buf);
            }
            return -1;
        }
        written += ret;
    }
    return written;
}

void libbeta_server_cleanup(SSL *ssl, int client_fd) {
    if (ssl) {
        SSL_shutdown(ssl);
        SSL_free(ssl);
    }
    if (client_fd >= 0) {
        close(client_fd);
    }
}

// ALPN callback function
int libbeta_alpn_select_cb(SSL *ssl, 
                         const unsigned char **out,
                         unsigned char *outlen,
                         const unsigned char *in,
                         unsigned int inlen,
                         void *arg) {
    const unsigned char *server_protos = (const unsigned char *)arg;
    
    fprintf(stderr, "Server: ALPN callback invoked. Client offers %d bytes of protocols\n", inlen);
    
    // Debug client's offered protocols
    for (unsigned int i = 0; i < inlen; i += in[i] + 1) {
        if (i + 1 + in[i] > inlen)
            break;
        fprintf(stderr, "Server: Client offers protocol: %.*s\n", in[i], &in[i+1]);
    }
    
    // We only support h2
    const unsigned char h2_proto[] = "\x02h2";
    unsigned int h2_len = 2;  // Length of "h2"
    
    // Search for h2 in client's list
    for (unsigned int i = 0; i < inlen; i += in[i] + 1) {
        if (i + 1 + in[i] > inlen)
            break;
            
        if (in[i] == h2_len && memcmp(&in[i+1], "h2", h2_len) == 0) {
            *out = (const unsigned char*)"h2";
            *outlen = h2_len;
            fprintf(stderr, "Server: Selected protocol: h2\n");
            return SSL_TLSEXT_ERR_OK;
        }
    }
    
    fprintf(stderr, "Server: No matching protocol found\n");
    return SSL_TLSEXT_ERR_ALERT_FATAL;
}

int libbeta_tls_handshake(const libbeta_tls_params_t *params) {
    if (!params || !params->origin_host) return LIBBETA_ERR_INVALID;
    
    fprintf(stderr, "Starting TLS handshake with %s:%d\n", params->origin_host, params->origin_port);
    
    // Initialize OpenSSL (make thread-safe)
    static int ssl_initialized = 0;
    if (!ssl_initialized) {
        SSL_library_init();
        SSL_load_error_strings();
        OpenSSL_add_all_algorithms();
        ssl_initialized = 1;
    }
    
    // Create context with method that allows all TLS versions
    SSL_CTX *ctx = NULL;
    ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        fprintf(stderr, "TLS handshake error: %s\n", 
                ERR_error_string(ERR_get_error(), NULL));
        return LIBBETA_ERR_CRYPTO;
    }
    
    // Log supported protocol versions
    fprintf(stderr, "OpenSSL supported versions:\n");
    fprintf(stderr, "TLS 1.2: %s\n", SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) ? "yes" : "no");
    fprintf(stderr, "TLS 1.3: %s\n", SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) ? "yes" : "no");
    
    // Reset and configure for actual use - try TLS 1.2+ first
    SSL_CTX_set_options(ctx, SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3 | SSL_OP_NO_COMPRESSION);
    if (!SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION)) {
        fprintf(stderr, "Failed to set minimum TLS version to 1.2\n");
        SSL_CTX_free(ctx);
        return LIBBETA_ERR_CRYPTO;
    }
    
    // Don't set max version to allow negotiation with TLS 1.3 servers
    fprintf(stderr, "TLS: Allowing versions 1.2 and above\n");
    
    // Load test CA certificate with full path
    const char *ca_path = "test/certs/ca.crt";
    fprintf(stderr, "Loading CA certificate from: %s\n", ca_path);
    if (SSL_CTX_load_verify_locations(ctx, ca_path, NULL) != 1) {
        fprintf(stderr, "Failed to load CA certificate from %s\n", ca_path);
        print_ssl_error("SSL_CTX_load_verify_locations");
        SSL_CTX_free(ctx);
        return LIBBETA_ERR_CRYPTO;
    }
    fprintf(stderr, "CA certificate loaded successfully\n");
    
    // Set both TLS 1.3 and 1.2 ciphersuites
    const char *tls13_ciphersuites = "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256";
    if (SSL_CTX_set_ciphersuites(ctx, tls13_ciphersuites) != 1) {
        fprintf(stderr, "Failed to set TLS 1.3 ciphersuites\n");
        print_ssl_error("SSL_CTX_set_ciphersuites");
        SSL_CTX_free(ctx);
        return LIBBETA_ERR_CRYPTO;
    }
    fprintf(stderr, "TLS 1.3 ciphersuites set: %s\n", tls13_ciphersuites);

    // Set TLS 1.2 ciphersuites
    const char *tls12_ciphers = "ECDHE-ECDSA-AES256-GCM-SHA384:"
                               "ECDHE-RSA-AES256-GCM-SHA384:"
                               "ECDHE-ECDSA-CHACHA20-POLY1305:"
                               "ECDHE-RSA-CHACHA20-POLY1305:"
                               "ECDHE-ECDSA-AES128-GCM-SHA256:"
                               "ECDHE-RSA-AES128-GCM-SHA256:"
                               "!aNULL:!eNULL:!EXPORT:!DES:!RC4:!MD5:!PSK:"
                               "!aECDH:!EDH-DSS-DES-CBC3-SHA:!EDH-RSA-DES-CBC3-SHA:"
                               "!KRB5-DES-CBC3-SHA:!DHE";
    
    if (SSL_CTX_set_cipher_list(ctx, tls12_ciphers) != 1) {
        fprintf(stderr, "Failed to set TLS 1.2 cipher list\n");
        print_ssl_error("SSL_CTX_set_cipher_list");
        SSL_CTX_free(ctx);
        return LIBBETA_ERR_CRYPTO;
    }
    fprintf(stderr, "TLS 1.2 ciphers configured\n");
    
    // Set curves list prioritizing secure curves
    if (SSL_CTX_set1_curves_list(ctx, "X25519:P-256:P-384") != 1) {
        fprintf(stderr, "Failed to set curves list\n");
        SSL_CTX_free(ctx);
        return LIBBETA_ERR_CRYPTO;
    }

    // Set up ALPN for HTTP/2
    const unsigned char alpn_h2[] = "\x02h2";
    fprintf(stderr, "Client: Setting up ALPN with protocol list: h2\n");
    
    if (SSL_CTX_set_alpn_protos(ctx, alpn_h2, sizeof(alpn_h2) - 1) != 0) {
        fprintf(stderr, "Failed to set ALPN protocols\n");
        print_ssl_error("SSL_CTX_set_alpn_protos");
        SSL_CTX_free(ctx);
        return LIBBETA_ERR_CRYPTO;
    }
    
    fprintf(stderr, "Client: ALPN protocols configured\n");
    
    // Enable automatic EC curve selection
    SSL_CTX_set_options(ctx, SSL_OP_SINGLE_ECDH_USE);
    
    // Create SSL object
    SSL *ssl = NULL;
    ssl = SSL_new(ctx);
    if (!ssl) {
        fprintf(stderr, "Failed to create SSL object: %s\n",
                ERR_error_string(ERR_get_error(), NULL));
        SSL_CTX_free(ctx);
        return LIBBETA_ERR_CRYPTO;
    }

    // Log SSL object configuration
    long ver = SSL_get_version(ssl);
    fprintf(stderr, "SSL object created with version: 0x%lx\n", ver);
    fprintf(stderr, "SSL method name: %s\n", SSL_get_version(ssl));
    
    // Verify SSL configuration
    SSL_set_verify(ssl, SSL_VERIFY_PEER, NULL);
    SSL_set_verify_depth(ssl, 4);  // Allow chain of up to 4 certs

    // Create socket and connect
    fprintf(stderr, "Creating socket for connection to %s:%d\n", params->origin_host, params->origin_port);
    
    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = AF_UNSPEC;  // Allow both IPv4 and IPv6
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_ADDRCONFIG;  // Only return addresses we can use
    
    char port_str[8];
    snprintf(port_str, sizeof(port_str), "%u", params->origin_port);
    
    int err = getaddrinfo(params->origin_host, port_str, &hints, &res);
    if (err != 0) {
        fprintf(stderr, "Failed to resolve %s:%s - %s\n", 
                params->origin_host, port_str, gai_strerror(err));
        
        if (ssl) SSL_free(ssl);
        if (ctx) SSL_CTX_free(ctx);
        ERR_clear_error(); 
        return LIBBETA_ERR_NETWORK;
    }
    fprintf(stderr, "Successfully resolved %s\n", params->origin_host);

    // Set hostname for SNI
    SSL_set_tlsext_host_name(ssl, params->origin_host);

    // Try each address until we successfully connect
    int sock = -1;
    struct addrinfo *rp;
    for (rp = res; rp != NULL; rp = rp->ai_next) {
        sock = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (sock < 0) {
            fprintf(stderr, "Socket creation failed: %s\n", strerror(errno));
            continue;
        }
        fprintf(stderr, "Socket created successfully\n");

        // Set socket options
        int flags = 1;
        if (setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &flags, sizeof(flags)) < 0) {
            close(sock);
            continue;
        }

        // Set reasonable timeouts
        struct timeval tv;
        tv.tv_sec = 30;  // 30 second timeout for connect
        tv.tv_usec = 0;
        if (setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0 ||
            setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) < 0) {
            close(sock);
            continue;
        }

        if (connect(sock, rp->ai_addr, rp->ai_addrlen) != -1)
            break;  // Success

        close(sock);
    }

    if (rp == NULL) {  // No address succeeded
        fprintf(stderr, "Failed to connect to any resolved addresses\n");
        freeaddrinfo(res);
        if (ssl) {
            SSL_free(ssl);
            ssl = NULL;
        }
        if (ctx) {
            SSL_CTX_free(ctx);
            ctx = NULL;
        }
        ERR_clear_error();  // Clear any pending OpenSSL errors
        return LIBBETA_ERR_NETWORK;
    }

    freeaddrinfo(res);
    res = NULL;

    // Socket remains blocking for simpler I/O

    // Configure SSL with socket
    if (SSL_set_fd(ssl, sock) != 1) {  // Associate socket with SSL object
        fprintf(stderr, "Failed to set SSL file descriptor\n");
        close(sock);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return LIBBETA_ERR_NETWORK;
    }

    SSL_set_connect_state(ssl);     // Set as client
    fprintf(stderr, "Starting TLS handshake...\n");
    ERR_clear_error();

    // Simple blocking handshake
    int ret = SSL_connect(ssl);
    if (ret != 1) {
        fprintf(stderr, "SSL_connect failed\n");
        unsigned long err;
        while ((err = ERR_get_error()) != 0) {
            char err_buf[256];
            ERR_error_string_n(err, err_buf, sizeof(err_buf));
            fprintf(stderr, "Client SSL error: %s\n", err_buf);
        }
        close(sock);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return LIBBETA_ERR_CRYPTO;
    }
    fprintf(stderr, "Client: Handshake successful\n");

    // Now that handshake is complete, get ALPN protocol
    const unsigned char *alpn_proto = NULL;
    unsigned int alpn_len = 0;
    SSL_get0_alpn_selected(ssl, &alpn_proto, &alpn_len);

    // Log negotiated protocol
    if (alpn_len > 0) {
        char proto[32] = {0};
        if (alpn_len < sizeof(proto)) {
            memcpy(proto, alpn_proto, alpn_len);
            fprintf(stderr, "Client: Negotiated ALPN protocol: %s\n", proto);
        }
    } else {
        fprintf(stderr, "Client: No ALPN protocol was negotiated\n");
    }

    // Create state for future use
    tls_state_t *state = calloc(1, sizeof(tls_state_t));
    if (!state) {
        close(sock);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        return LIBBETA_ERR_GENERIC;
    }

    state->ssl = ssl;
    state->ctx = ctx;
    state->socket = sock;
    if (alpn_len > 0 && alpn_len < sizeof(state->alpn)) {
        memcpy(state->alpn, alpn_proto, alpn_len);
    }

    // Hash the handshake for future verification
    unsigned char handshake_data[32];
    size_t handshake_len = 0;
    if (SSL_SESSION_get_master_key(SSL_get_session(ssl), handshake_data, sizeof(handshake_data)) > 0) {
        crypto_hash_sha256(state->handshake_hash, handshake_data, handshake_len);
    }

    const char *msg = "hello server";
    int to_send = (int)strlen(msg);
    int written = 0;
    while (written < to_send) {
        int w = SSL_write(ssl, msg + written, to_send - written);
        if (w > 0) { written += w; continue; }
        int err = SSL_get_error(ssl, w);
        if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
            // optionally wait on socket readiness
            continue;
        }
        fprintf(stderr, "SSL_write error %d\n", err);
        break;
    }

    // read reply (blocking)
    char rbuf[4096];
    int n = SSL_read(ssl, rbuf, sizeof(rbuf));
    if (n > 0) {
        fprintf(stderr, "Client: got reply: %.*s\n", n, rbuf);
    } else {
        int err = SSL_get_error(ssl, n);
        fprintf(stderr, "Client: SSL_read returned %d err=%d\n", n, err);
    }

    // when done, cleanup
    SSL_shutdown(ssl);
    close(sock);
    SSL_free(ssl);
    SSL_CTX_free(ctx);

    return LIBBETA_OK;
}


// Section 5.2: Access-ticket bootstrap
int libbeta_access_ticket_generate(const libbeta_ticket_params_t *params, libbeta_ticket_out_t *out) {
    if (!params || !out) return LIBBETA_ERR_INVALID;
    
    // Validate input parameters
    if (params->min_len < 24 || params->max_len > 128 || 
        params->min_len > params->max_len) {
        fprintf(stderr, "Invalid ticket length parameters: min=%zu, max=%zu\n",
                params->min_len, params->max_len);
        return LIBBETA_ERR_INVALID;
    }
    
    // Generate client keypair
    if (sodium_init() < 0) {
        fprintf(stderr, "Failed to initialize sodium\n");
        return LIBBETA_ERR_CRYPTO;
    }
    
    randombytes_buf(out->cli_priv, 32);
    if (crypto_scalarmult_base(out->cli_pub, out->cli_priv) != 0) {
        fprintf(stderr, "Failed to generate client public key\n");
        return LIBBETA_ERR_CRYPTO;
    }
    
    // Generate nonce
    randombytes_buf(out->nonce32, 32);
    
    // Compute shared secret
    uint8_t shared[32];
    if (crypto_scalarmult(shared, out->cli_priv, params->ticket_pub) != 0) {
        fprintf(stderr, "Failed to compute shared secret\n");
        return LIBBETA_ERR_CRYPTO;
    }
    
    // Generate salt using current hour
    time_t now = time(NULL);
    uint64_t hour = (uint64_t)(now / 3600);
    uint8_t salt_in[48] = {0}; // Increased buffer size
    memcpy(salt_in, "betanet-ticket-v1", 17);
    memcpy(salt_in + 17, params->ticket_keyid, 8);
    for (int i = 0; i < 8; ++i) {
        salt_in[25 + i] = (hour >> (56-8*i)) & 0xFF;
    }
    
    uint8_t salt[32];
    crypto_hash_sha256(salt, salt_in, sizeof(salt_in));
    
    // Generate access ticket
    if (libbeta_hkdf_sha256(salt, 32, shared, 32, NULL, 0, 
                           out->access_ticket, 32) != 0) {
        fprintf(stderr, "Failed to generate access ticket\n");
        return LIBBETA_ERR_CRYPTO;
    }
    
    // Calculate base payload size
    const size_t base_size = 1 + 32 + 8 + 32 + 32; // version + pubkey + keyid + nonce + ticket
    
    // Validate and calculate padding
    if (base_size > params->max_len) {
        fprintf(stderr, "Base payload size %zu exceeds max_len %zu\n", 
                base_size, params->max_len);
        return LIBBETA_ERR_INVALID;
    }
    
    size_t available_padding = params->max_len - base_size;
    size_t min_padding = (params->min_len > base_size) ? 
                        params->min_len - base_size : 0;
                        
    if (min_padding > available_padding) {
        fprintf(stderr, "Required padding %zu exceeds available space %zu\n",
                min_padding, available_padding);
        return LIBBETA_ERR_INVALID;
    }
    
    // Compose payload with padding
    out->payload[0] = 0x01; // version
    size_t offset = 1;
    memcpy(out->payload + offset, out->cli_pub, 32);
    offset += 32;
    memcpy(out->payload + offset, params->ticket_keyid, 8);
    offset += 8;
    memcpy(out->payload + offset, out->nonce32, 32);
    offset += 32;
    memcpy(out->payload + offset, out->access_ticket, 32);
    offset += 32;
    
    // Add random padding
    size_t padding = min_padding;
    if (available_padding > min_padding) {
        padding += randombytes_uniform(available_padding - min_padding + 1);
    }
    randombytes_buf(out->payload + offset, padding);
    out->payload_len = offset + padding;
    
    sodium_memzero(shared, sizeof(shared)); // Clean up sensitive data
    return LIBBETA_OK;
    // accessTicket = HKDF(sharedSecret, salt, "", 32)
    libbeta_hkdf_sha256(salt, 32, shared, 32, NULL, 0, out->access_ticket, 32);
    // Compose payload: 0x01 || cliPub32 || ticketKeyID8 || nonce32 || accessTicket32 || pad
    size_t max_pad = (params->max_len > base_size) ? params->max_len - base_size : 0;
    size_t min_pad = (params->min_len > base_size) ? params->min_len - base_size : 0;
    size_t padlen = (max_pad > min_pad) ? min_pad + randombytes_uniform(max_pad - min_pad + 1) : min_pad;
    
    out->payload[0] = 0x01;
    size_t off = 1;
    memcpy(out->payload+off, out->cli_pub, 32); off += 32;
    memcpy(out->payload+off, params->ticket_keyid, 8); off += 8;
    memcpy(out->payload+off, out->nonce32, 32); off += 32;
    memcpy(out->payload+off, out->access_ticket, 32); off += 32;
    randombytes_buf(out->payload+off, padlen); off += padlen;
    out->payload_len = off;
    // (Carrier encoding for cookie/query/body is left to caller)
    return 0;
}


// Noise Protocol internal state
typedef struct {
    uint8_t ck[32];   // Chaining key
    uint8_t h[32];    // Handshake hash
    uint8_t eph_priv[32];  // Ephemeral private key
    uint8_t eph_pub[32];   // Ephemeral public key
} noise_state_t;

// Initialize Noise state
static void noise_init(noise_state_t *state, const uint8_t *prologue, size_t prologue_len) {
    const char *protocol_name = "Noise_XK_25519_ChaChaPoly_SHA256";
    
    // Use direct hashing instead of state-based API
    crypto_hash_sha256(state->h, (const uint8_t*)protocol_name, strlen(protocol_name));
    
    // Mix in prologue
    if (prologue && prologue_len > 0) {
        crypto_hash_sha256_state hs;
        crypto_hash_sha256_init(&hs);
        crypto_hash_sha256_update(&hs, state->h, 32);
        crypto_hash_sha256_update(&hs, prologue, prologue_len);
        crypto_hash_sha256_final(&hs, state->h);

        unsigned char tmp[crypto_hash_sha256_BYTES];
        crypto_hash_sha256_final(&hs, tmp);
        memcpy(state->h, tmp, sizeof tmp);
        sodium_memzero(&hs, sizeof hs);
        sodium_memzero(tmp, sizeof tmp);
    }
    
    // Initialize chaining key
    memcpy(state->ck, state->h, 32);
}

// Mix hash
static void noise_mix_hash(noise_state_t *state, const uint8_t *data, size_t len) {
    crypto_hash_sha256_state h_state;
    crypto_hash_sha256_init(&h_state);
    crypto_hash_sha256_update(&h_state, state->h, 32);
    if (data && len > 0) {
        crypto_hash_sha256_update(&h_state, data, len);
    }
    crypto_hash_sha256_final(&h_state, state->h);
}

// Mix key (HKDF)
static void noise_mix_key(noise_state_t *state, const uint8_t *input, size_t input_len) {
    uint8_t temp_k[32];
    const uint8_t info[] = "BetanetNoiseKey_v1";
    
    // HKDF(ck, input, info)
    libbeta_hkdf_sha256(state->ck, 32, input, input_len, info, sizeof(info)-1, temp_k, 32);
    
    // Update chaining key
    memcpy(state->ck, temp_k, 32);
}

// Section 5.3: Noise XK handshake (with PQ)
int libbeta_noise_xk_handshake(const libbeta_noise_params_t *params, libbeta_noise_out_t *out) {
    if (!params || !out) return LIBBETA_ERR_INVALID;

    noise_state_t state;
    uint8_t temp_k[32];
    const uint8_t prologue[] = "BetanetNoise_v1.1.0";
    
    // Initialize protocol state
    noise_init(&state, prologue, sizeof(prologue)-1);
    
    // Generate ephemeral keypair
    randombytes_buf(state.eph_priv, 32);
    if (crypto_scalarmult_base(state.eph_pub, state.eph_priv) != 0) {
        return LIBBETA_ERR_CRYPTO;
    }
    
    // Mix ephemeral public key
    noise_mix_hash(&state, state.eph_pub, 32);
    
    if (!params->use_hybrid) {
        // Standard X25519
        // e -> s
        if (crypto_scalarmult(temp_k, state.eph_priv, params->remote_pub) != 0) {
            return LIBBETA_ERR_CRYPTO;
        }
    } else {
        // Hybrid PQ
        // First X25519
        if (crypto_scalarmult(temp_k, state.eph_priv, params->remote_pub) != 0) {
            return LIBBETA_ERR_CRYPTO;
        }
        
        // Mix in PQ shared secret (if available)
        // TODO: Add proper PQ hybrid support
        uint8_t pq_shared[32];
        randombytes_buf(pq_shared, 32); // Placeholder
        for (int i = 0; i < 32; i++) {
            temp_k[i] ^= pq_shared[i];
        }
    }
    
    // Mix in DH result
    noise_mix_key(&state, temp_k, 32);
    
    // Generate final keys
    const uint8_t info_k[] = "BetanetTransportKey_v1";
    const uint8_t info_ns[] = "BetanetNonceSalt_v1";
    
    // k0 (first 32 bytes for encryption, next 32 for key evolution)
    libbeta_hkdf_sha256(state.ck, 32, NULL, 0, info_k, sizeof(info_k)-1, out->k0, 64);
    
    // Nonce salt
    libbeta_hkdf_sha256(state.h, 32, NULL, 0, info_ns, sizeof(info_ns)-1, out->ns, 12);
    
    // Clean up sensitive data
    sodium_memzero(&state, sizeof(state));
    sodium_memzero(temp_k, sizeof(temp_k));
    
    return LIBBETA_OK;
}


// Frame constants
#define FRAME_HEADER_SIZE 13  // 3 (length) + 1 (type) + 8 (stream_id) + 1 (flags)
#define FRAME_MAX_SIZE 0xFFFFFF
#define FRAME_FLAG_FIN 0x01
#define FRAME_FLAG_SYN 0x02
#define FRAME_FLAG_RST 0x04
#define FRAME_FLAG_ACK 0x08

// Frame flow control state
typedef struct {
    uint64_t next_stream_id;
    size_t window_size;
    size_t consumed_bytes;
    uint64_t max_data;
    uint64_t max_stream_data;
    int initialized;
} flow_control_t;

// Initial window size is deliberately small to enforce flow control
static flow_control_t flow_state = {
    .next_stream_id = 1,
    .window_size = 1024,  // Small window to enforce flow control
    .consumed_bytes = 0,
    .max_data = 1048576,
    .max_stream_data = 262144,
    .initialized = 0  // Flag to track initialization
};

// Section 5.4: Frame format
int libbeta_frame_encode(const libbeta_frame_t *frame, uint8_t *out, size_t *outlen) {
    if (!frame || !out || !outlen) return LIBBETA_ERR_INVALID;

    // Initialize flow control if needed
    if (!flow_state.initialized) {
        flow_state.window_size = 1024;  // Small window to test flow control
        flow_state.consumed_bytes = 0;
        flow_state.initialized = 1;
    }
    
    uint32_t payload_len = frame->ciphertext_len;
    if (payload_len > FRAME_MAX_SIZE) return LIBBETA_ERR_INVALID;
    
    // Check flow control limits
    size_t total_size = frame->ciphertext_len;
    if (total_size > flow_state.window_size || 
        flow_state.consumed_bytes + total_size > flow_state.max_data) {
        return LIBBETA_ERR_PROTOCOL;
    }
    
    // Write 24-bit length
    out[0] = (payload_len >> 16) & 0xFF;
    out[1] = (payload_len >> 8) & 0xFF;
    out[2] = payload_len & 0xFF;
    
    // Frame type
    out[3] = frame->type;
    
    // Stream ID (64-bit fixed width for simplicity)
    for (int i = 0; i < 8; i++) {
        out[4 + i] = (frame->stream_id >> ((7-i) * 8)) & 0xFF;
    }
    
    // Flags byte (reserved for future use)
    out[12] = 0;
    
    // Payload
    if (payload_len > 0) {
        memcpy(out + FRAME_HEADER_SIZE, frame->ciphertext, payload_len);
    }
    
    *outlen = FRAME_HEADER_SIZE + payload_len;
    
    // Update flow control state
    flow_state.consumed_bytes += payload_len;
    
    return LIBBETA_OK;
}

int libbeta_frame_decode(const uint8_t *in, size_t inlen, libbeta_frame_t *frame) {
    if (!in || !frame || inlen < FRAME_HEADER_SIZE) return LIBBETA_ERR_INVALID;
    
    // Decode length
    frame->length = ((uint32_t)in[0] << 16) | ((uint32_t)in[1] << 8) | in[2];
    
    // Validate length
    if (frame->length > FRAME_MAX_SIZE) return LIBBETA_ERR_PROTOCOL;
    if (inlen < FRAME_HEADER_SIZE + frame->length) return LIBBETA_ERR_INVALID;
    
    // Frame type
    frame->type = in[3];
    
    // Stream ID
    frame->stream_id = 0;
    for (int i = 0; i < 8; i++) {
        frame->stream_id |= ((uint64_t)in[4 + i]) << ((7-i) * 8);
    }
    
    // Validate against flow control
    if (frame->length > flow_state.window_size) {
        return LIBBETA_ERR_PROTOCOL;
    }
    
    // Point to payload
    frame->ciphertext = (uint8_t*)(in + FRAME_HEADER_SIZE);
    frame->ciphertext_len = frame->length;
    
    // Update window
    if (flow_state.window_size >= frame->length) {
        flow_state.window_size -= frame->length;
    } else {
        flow_state.window_size = 0;
    }
    
    return LIBBETA_OK;
}


// Section 5.5: HTTP/2/3 emulation (adaptive)
int libbeta_http_emulation(const libbeta_http_emulation_params_t *params) {
    if (!params) return LIBBETA_ERR_INVALID;
    
    static int seeded = 0;
    if (!seeded) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        srandom((unsigned int)ts.tv_nsec);
        seeded = 1;
    }
    
    // Emulate HTTP/2 behavior
    if (params->emulate_h2) {
        // Random delay between 100-600ms for testing
        struct timespec delay = {0, 0};
        delay.tv_nsec = 100000000 + (random() % 500000000);
        
        // Apply delay with proper error handling
        while (nanosleep(&delay, &delay) == -1) {
            if (errno != EINTR) {
                fprintf(stderr, "HTTP emulation sleep failed: %s\n", 
                        strerror(errno));
                return LIBBETA_ERR_GENERIC;
            }
        }
        
        // Simulate SETTINGS frame
        uint8_t settings[] = {
            0x00, 0x00, 0x0c, // Length
            0x04, // Type (SETTINGS)
            0x00, // Flags
            0x00, 0x00, 0x00, 0x00 // Stream ID
        };
        
        // We don't actually send these bytes, just simulate the timing
        (void)settings;
    }
    
    return LIBBETA_OK;
}


// UDP context for fallback connections
typedef struct {
    int sock;
    struct sockaddr_storage peer_addr;
    socklen_t peer_addr_len;
    uint8_t send_key[32];
    uint8_t recv_key[32];
    uint64_t send_counter;
    uint64_t recv_counter;
} udp_context_t;

// Section 5.6: UDP/QUIC fallback (anti-correlation)
int libbeta_udp_quic_fallback(const libbeta_quic_params_t *params) {
    if (!params || !params->host) return LIBBETA_ERR_INVALID;

    udp_context_t *ctx = calloc(1, sizeof(udp_context_t));
    if (!ctx) return LIBBETA_ERR_GENERIC;

    // Resolve address
    struct addrinfo hints = {0}, *res = NULL;
    hints.ai_family = AF_UNSPEC; // Allow IPv4 or IPv6
    hints.ai_socktype = SOCK_DGRAM;
    
    char port_str[8];
    snprintf(port_str, sizeof(port_str), "%u", params->port);
    
    int err = getaddrinfo(params->host, port_str, &hints, &res);
    if (err != 0) {
        free(ctx);
        return LIBBETA_ERR_NETWORK;
    }

    // Create socket based on protocol
    if (params->use_quic) {
        ctx->sock = socket(res->ai_family, SOCK_DGRAM, IPPROTO_UDP);
    } else {
        ctx->sock = socket(res->ai_family, SOCK_STREAM, IPPROTO_TCP);
    }
    
    if (ctx->sock < 0) {
        freeaddrinfo(res);
        free(ctx);
        return LIBBETA_ERR_NETWORK;
    }

    // Set socket options
    int flags = 1;
    if (setsockopt(ctx->sock, SOL_SOCKET, SO_REUSEADDR, &flags, sizeof(flags)) < 0) {
        close(ctx->sock);
        freeaddrinfo(res);
        free(ctx);
        return LIBBETA_ERR_NETWORK;
    }

    // Make socket non-blocking
    flags = fcntl(ctx->sock, F_GETFL, 0);
    fcntl(ctx->sock, F_SETFL, flags | O_NONBLOCK);

    // Store peer address
    memcpy(&ctx->peer_addr, res->ai_addr, res->ai_addrlen);
    ctx->peer_addr_len = res->ai_addrlen;
    
    freeaddrinfo(res);

    if (params->use_quic) {
        // When QUIC is requested but not supported, fail fast
        close(ctx->sock);
        free(ctx);
        return LIBBETA_ERR_UNSUPPORTED;
    } else {
        // For TCP fallback, ensure we're actually using TCP
        int type;
        socklen_t len = sizeof(type);
        if (getsockopt(ctx->sock, SOL_SOCKET, SO_TYPE, &type, &len) < 0 ||
            type != SOCK_STREAM) {
            close(ctx->sock);
            free(ctx);
            return LIBBETA_ERR_NETWORK;
        }
    }

    // Generate encryption keys
    randombytes_buf(ctx->send_key, 32);
    randombytes_buf(ctx->recv_key, 32);

    // TCP fallback delay (200ms-1200ms)
    if (!params->use_quic) {
        // TCP fallback delay (200ms fixed)
        struct timespec delay = {0, 0};
        delay.tv_sec = 0;
        delay.tv_nsec = 200000000;  // Fixed 200ms delay
        while (nanosleep(&delay, &delay) == -1) {
            if (errno != EINTR) {
                close(ctx->sock);
                free(ctx);
                return LIBBETA_ERR_GENERIC;
            }
        }

        // For TCP mode, establish connection first
        if (connect(ctx->sock, res->ai_addr, res->ai_addrlen) < 0) {
            if (errno != EINPROGRESS) {
                close(ctx->sock);
                free(ctx);
                return LIBBETA_ERR_NETWORK;
            }
        }
    }

    // Send initial packet
    uint8_t init_packet[64] = {0};
    randombytes_buf(init_packet, sizeof(init_packet));
    
    // Add magic bytes for protocol detection
    init_packet[0] = 0xBE;
    init_packet[1] = 0x7A;
    
    // Add version
    init_packet[2] = 0x01; // Major
    init_packet[3] = 0x01; // Minor
    
    // Encrypt packet
    uint8_t nonce[12] = {0};
    uint8_t tag[16];
    uint8_t encrypted[80];
    
    if (libbeta_chacha20poly1305_encrypt(ctx->send_key, nonce, NULL, 0,
        init_packet, sizeof(init_packet), encrypted, tag) != 0) {
        close(ctx->sock);
        free(ctx);
        return LIBBETA_ERR_CRYPTO;
    }

    // Combine encrypted data and tag
    memcpy(encrypted + sizeof(init_packet), tag, 16);

    // Send packet
    ssize_t sent = sendto(ctx->sock, encrypted, sizeof(init_packet) + 16, 0,
                         (struct sockaddr*)&ctx->peer_addr, ctx->peer_addr_len);
    
    if (sent < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
        close(ctx->sock);
        free(ctx);
        return LIBBETA_ERR_NETWORK;
    }

    // Set a timeout for socket operations
    struct timeval tv;
    tv.tv_sec = 1;  // 1 second timeout
    tv.tv_usec = 0;
    if (setsockopt(ctx->sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0 ||
        setsockopt(ctx->sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) < 0) {
        close(ctx->sock);
        free(ctx);
        return LIBBETA_ERR_NETWORK;
    }

    // Try to receive response (non-blocking)
    uint8_t recv_buf[1024];
    fd_set readfds;
    FD_ZERO(&readfds);
    FD_SET(ctx->sock, &readfds);

    // Short timeout for response
    tv.tv_sec = 0;
    tv.tv_usec = 100000;  // 100ms

    int ret = select(ctx->sock + 1, &readfds, NULL, NULL, &tv);
    if (ret > 0) {
        ssize_t received = recvfrom(ctx->sock, recv_buf, sizeof(recv_buf), 0,
                                  (struct sockaddr*)&ctx->peer_addr, &ctx->peer_addr_len);
        if (received > 0) {
            // Handle response if needed
        }
    }

    // Clean up
    close(ctx->sock);
    free(ctx);

    return LIBBETA_OK;
}
