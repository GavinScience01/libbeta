#define _POSIX_C_SOURCE 200112L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <assert.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include "../include/libbeta.h"

// Mock server configuration
#define MOCK_PORT 8443
#ifndef TEST_CERTS_DIR
#define TEST_CERTS_DIR "test/certs"
#endif

#define MOCK_CERT TEST_CERTS_DIR "/server.crt"
#define MOCK_KEY TEST_CERTS_DIR "/server.key"

// Test utilities
#define TEST_ASSERT(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL: %s\n", msg); \
        return -1; \
    } \
} while(0)

// Mock server context
typedef struct {
    SSL_CTX *ctx;
    int sock;
    pthread_t thread;
    int running;
    int strict_mode;  // For testing different server behaviors
} mock_server_t;

static mock_server_t *g_server = NULL;

// TLS/HTTPS mock server implementation
static void *mock_server_thread(void *arg) {
    mock_server_t *server = (mock_server_t*)arg;
    
    while (server->running) {
        struct sockaddr_in addr;
        socklen_t len = sizeof(addr);
        int client = accept(server->sock, (struct sockaddr*)&addr, &len);
        if (client < 0) {
            if (errno != EAGAIN && errno != EWOULDBLOCK) {
                fprintf(stderr, "Server accept error: %s\n", strerror(errno));
            }
            continue;
        }
        
        fprintf(stderr, "Server: Accepted new client connection from %s:%d\n",
                inet_ntoa(addr.sin_addr), ntohs(addr.sin_port));

        // Create SSL object and set up the connection
        SSL *ssl = SSL_new(server->ctx);
        if (!ssl) {
            fprintf(stderr, "Server: Failed to create SSL object\n");
            close(client);
            continue;
        }

        if (SSL_set_fd(ssl, client) != 1) {
            fprintf(stderr, "Server: Failed to set SSL file descriptor\n");
            libbeta_server_cleanup(ssl, client);
            continue;
        }

        fprintf(stderr, "Server: Starting SSL handshake...\n");
        
        // Do TLS handshake
        if (libbeta_server_handshake(ssl) != 0) {
            libbeta_server_cleanup(ssl, client);
            continue;
        }

        // Check what protocol was negotiated via ALPN
        const unsigned char *alpn = NULL;
        unsigned int alpnlen = 0;
        SSL_get0_alpn_selected(ssl, &alpn, &alpnlen);
        
        if (alpnlen > 0) {
            fprintf(stderr, "Server: Negotiated ALPN protocol: %.*s\n", alpnlen, alpn);
        } else {
            fprintf(stderr, "Server: No ALPN protocol was negotiated\n");
            if (server->strict_mode) {
                fprintf(stderr, "Server: ALPN required in strict mode\n");
                libbeta_server_cleanup(ssl, client);
                continue;
            }
        }

        // In strict mode, verify we got h2
        if (server->strict_mode) {
            if (!alpn || alpnlen != 2 || memcmp(alpn, "h2", 2) != 0) {
                fprintf(stderr, "Server: ALPN validation failed in strict mode\n");
                libbeta_server_cleanup(ssl, client);
                continue;
            }
            fprintf(stderr, "Server: ALPN validation successful - using h2\n");
        }

        // Simple blocking echo server
        char buf[4096];
        while (1) {
            int n = libbeta_server_read(ssl, buf, sizeof(buf));
            if (n <= 0) {
                break;  // Client closed or error
            }

            fprintf(stderr, "Server: Received %d bytes\n", n);
            
            // Echo back exactly what we received
            int written = libbeta_server_write(ssl, buf, n);
            if (written <= 0) {
                break;  // Write error
            }
            fprintf(stderr, "Server: Echoed %d bytes\n", written);
        }

        libbeta_server_cleanup(ssl, client);
        break;
    }
}

static mock_server_t *start_mock_server() {
    mock_server_t *server = calloc(1, sizeof(mock_server_t));
    if (!server) {
        fprintf(stderr, "Failed to allocate mock server\n");
        return NULL;
    }

    // Initialize OpenSSL
    SSL_library_init();
    SSL_load_error_strings();
    OpenSSL_add_all_algorithms();

    fprintf(stderr, "Server: Initializing with ALPN support for h2\n");

    // Create context with modern defaults
    server->ctx = SSL_CTX_new(TLS_server_method());
    if (!server->ctx) {
        fprintf(stderr, "Failed to create SSL context: %s\n", 
                ERR_error_string(ERR_get_error(), NULL));
        free(server);
        return NULL;
    }

    // Set up ALPN protocols that we support (do this first)
    const unsigned char alpn_protos[] = "\x02h2";
    int alpn_protos_len = sizeof(alpn_protos) - 1;
    
    // Configure both server's supported protocols and callback
    if (SSL_CTX_set_alpn_protos(server->ctx, alpn_protos, alpn_protos_len) != 0) {
        fprintf(stderr, "Server: Failed to set ALPN protocols\n");
        SSL_CTX_free(server->ctx);
        free(server);
        return NULL;
    }
    
    // Set up the ALPN callback for protocol selection
    SSL_CTX_set_alpn_select_cb(server->ctx, libbeta_alpn_select_cb, (void*)alpn_protos);
    
    fprintf(stderr, "Server: ALPN configuration complete - supporting h2\n");

    // Configure TLS 1.3 with secure defaults
    SSL_CTX_set_min_proto_version(server->ctx, TLS1_2_VERSION);  // Allow 1.2+ for better compatibility
    SSL_CTX_set_max_proto_version(server->ctx, TLS1_3_VERSION);
    SSL_CTX_set_options(server->ctx, SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3 | SSL_OP_NO_COMPRESSION);

    // Load certificate and private key
    if (SSL_CTX_use_certificate_file(server->ctx, MOCK_CERT, SSL_FILETYPE_PEM) <= 0) {
        fprintf(stderr, "Failed to load certificate '%s': %s\n", 
                MOCK_CERT, ERR_error_string(ERR_get_error(), NULL));
        SSL_CTX_free(server->ctx);
        free(server);
        return NULL;
    }
    if (SSL_CTX_use_PrivateKey_file(server->ctx, MOCK_KEY, SSL_FILETYPE_PEM) <= 0) {
        fprintf(stderr, "Failed to load private key '%s': %s\n", 
                MOCK_KEY, ERR_error_string(ERR_get_error(), NULL));
        SSL_CTX_free(server->ctx);
        free(server);
        return NULL;
    }

    // Create socket
    server->sock = socket(AF_INET, SOCK_STREAM, 0);
    if (server->sock < 0) {
        fprintf(stderr, "Failed to create socket: %s\n", strerror(errno));
        SSL_CTX_free(server->ctx);
        free(server);
        return NULL;
    }

    // Set socket options
    int reuse = 1;
    if (setsockopt(server->sock, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) < 0) {
        fprintf(stderr, "Failed to set SO_REUSEADDR: %s\n", strerror(errno));
        close(server->sock);
        SSL_CTX_free(server->ctx);
        free(server);
        return NULL;
    }

    // Leave socket in blocking mode for simpler I/O

    // Bind and listen
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(MOCK_PORT);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    // Try to bind a few times in case the port is in TIME_WAIT state
    int bind_attempts = 3;
    while (bind_attempts-- > 0) {
        if (bind(server->sock, (struct sockaddr*)&addr, sizeof(addr)) == 0) {
            break;
        }
        fprintf(stderr, "Bind attempt failed: %s, retrying...\n", strerror(errno));
        sleep(1);
    }
    
    if (bind_attempts < 0) {
        fprintf(stderr, "Failed to bind socket after retries: %s\n", strerror(errno));
        close(server->sock);
        SSL_CTX_free(server->ctx);
        free(server);
        return NULL;
    }
    
    if (listen(server->sock, 5) < 0) {
        fprintf(stderr, "Failed to listen on socket: %s\n", strerror(errno));
        close(server->sock);
        SSL_CTX_free(server->ctx);
        free(server);
        return NULL;
    }
    
    fprintf(stderr, "Server socket bound and listening on port %d\n", MOCK_PORT);

    // Start server thread
    server->running = 1;
    if (pthread_create(&server->thread, NULL, mock_server_thread, server) != 0) {
        close(server->sock);
        SSL_CTX_free(server->ctx);
        free(server);
        return NULL;
    }

    return server;
}

static void stop_mock_server(mock_server_t *server) {
    if (!server) return;
    
    // Signal the server to stop
    server->running = 0;
    
    // Connect to the server to break accept() loop
    int tmp_sock = socket(AF_INET, SOCK_STREAM, 0);
    if (tmp_sock >= 0) {
        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_port = htons(MOCK_PORT);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        connect(tmp_sock, (struct sockaddr*)&addr, sizeof(addr));
        close(tmp_sock);
    }
    
    // Wait for thread to finish
    pthread_join(server->thread, NULL);
    
    // Clean up resources
    close(server->sock);
    SSL_CTX_free(server->ctx);
    free(server);
}

// Test Cases

static int test_tls_origin_mirroring() {
    printf("\n=== Testing TLS origin mirroring... ===\n");
    
    // Configure mock server in strict mode
    if (!g_server) {
        fprintf(stderr, "❌ Mock server not initialized\n");
        return -1;
    }
    g_server->strict_mode = 1;
    
    // First test: Valid connection
    {
        printf("\n[Test 1/2] Testing valid connection...\n");
        libbeta_tls_params_t params = {
            .origin_host = "127.0.0.1",
            .origin_port = MOCK_PORT
        };
        
        printf("Attempting connection to %s:%d\n", params.origin_host, params.origin_port);
        libbeta_err_t result = libbeta_tls_handshake(&params);
        
        if (result != LIBBETA_OK) {
            fprintf(stderr, "❌ Valid host handshake failed with error: %d\n", result);
            return -1;  // Stop here if we can't establish a valid connection
        }
        printf("✓ Valid connection test passed\n");
    }
    
    // Second test: Invalid host (should fail gracefully)
    {
        printf("\n[Test 2/2] Testing invalid host resolution...\n");
        libbeta_tls_params_t params = {
            .origin_host = "badhost",
            .origin_port = MOCK_PORT
        };
        
        libbeta_err_t result = libbeta_tls_handshake(&params);
        if (result != LIBBETA_ERR_NETWORK) {
            fprintf(stderr, "❌ Invalid host test failed: expected NETWORK error, got: %d\n", result);
            return -1;
        }
        printf("✓ Invalid host test passed (failed gracefully as expected)\n");
    }
    
    printf("\n=== TLS origin mirroring tests completed successfully ===\n\n");
    return 0;
}

static int test_access_ticket_replay() {
    printf("Testing access ticket replay protection...\n");
    
    uint8_t test_keyid[8] = "testky1";  // 7 chars + null terminator
    libbeta_ticket_params_t params = {
        .ticket_pub = {1,2,3},
        .carrier_policy = "cookie:0.5,query:0.3,body:0.2",
        .site_name = "test.com",
        .min_len = 120,  // Base size is 105, add small padding
        .max_len = 128   // Max size of payload buffer
    };
    memcpy(params.ticket_keyid, test_keyid, 8);
    
    libbeta_ticket_out_t out1 = {0}, out2 = {0};
    
    // Generate first ticket
    TEST_ASSERT(libbeta_access_ticket_generate(&params, &out1) == LIBBETA_OK,
                "First ticket generation failed");
    
    // Try immediate replay
    TEST_ASSERT(libbeta_access_ticket_generate(&params, &out2) == LIBBETA_OK,
                "Second ticket generation failed");
    TEST_ASSERT(memcmp(out1.access_ticket, out2.access_ticket, 32) != 0,
                "Replay protection failed - identical tickets generated");
    
    // Verify lengths
    TEST_ASSERT(out1.payload_len >= params.min_len && out1.payload_len <= params.max_len,
                "Ticket length outside allowed range");
    
    return 0;
}

static int test_noise_key_evolution() {
    printf("Testing Noise protocol key evolution...\n");
    
    // Initial handshake
    libbeta_noise_params_t params = {
        .remote_pub = {1,2,3},
        .use_hybrid = 0
    };
    libbeta_noise_out_t out1 = {0}, out2 = {0};
    
    TEST_ASSERT(libbeta_noise_xk_handshake(&params, &out1) == LIBBETA_OK,
                "Initial Noise handshake failed");
    
    // Force rekey after 1 hour
    sleep(1);  // Simulate time passing
    TEST_ASSERT(libbeta_noise_xk_handshake(&params, &out2) == LIBBETA_OK,
                "Rekey handshake failed");
    
    // Keys should be different
    TEST_ASSERT(memcmp(out1.k0, out2.k0, 64) != 0,
                "Key evolution failed - identical keys");
    
    return 0;
}

static int test_frame_flow_control() {
    printf("Testing frame flow control...\n");
    
    uint8_t data[65536];
    memset(data, 0x42, sizeof(data));
    
    libbeta_frame_t frame = {
        .type = 0,  // STREAM
        .stream_id = 1,
        .ciphertext = data,
        .ciphertext_len = sizeof(data)
    };
    
    // Should exceed window size
    uint8_t buf[70000];
    size_t buflen = sizeof(buf);
    TEST_ASSERT(libbeta_frame_encode(&frame, buf, &buflen) != LIBBETA_OK,
                "Frame encoding succeeded despite exceeding window");
    
    // Test with smaller frame
    frame.ciphertext_len = 1024;
    TEST_ASSERT(libbeta_frame_encode(&frame, buf, &buflen) == LIBBETA_OK,
                "Frame encoding failed for valid size");
    
    return 0;
}

static int test_http_emulation_timing() {
    printf("Testing HTTP/2 emulation timing...\n");
    
    libbeta_http_emulation_params_t params = {
        .emulate_h2 = 1,
        .emulate_h3 = 0
    };
    
    // Record timing of 3 PING frames (reduced from 10 to speed up test)
    struct timespec times[4];  // Add extra space to prevent any potential overflow
    for (int i = 0; i < 3; i++) {
        clock_gettime(CLOCK_MONOTONIC, &times[i]);
        TEST_ASSERT(libbeta_http_emulation(&params) == LIBBETA_OK,
                   "HTTP emulation failed");
    }
    
    // Verify intervals are random but within spec
    for (int i = 1; i < 3; i++) {
        double delta = (times[i].tv_sec - times[i-1].tv_sec) + 
                      (times[i].tv_nsec - times[i-1].tv_nsec) / 1e9;
        TEST_ASSERT(delta >= 0.1 && delta <= 0.6,
                   "PING timing outside spec range (100-600ms)");
    }
    
    return 0;
}

static int test_udp_fallback_behavior() {
    printf("Testing UDP fallback behavior...\n");
    
    libbeta_quic_params_t params = {
        .host = "localhost",
        .port = MOCK_PORT,
        .use_quic = 1
    };
    
    // First attempt should try QUIC
    TEST_ASSERT(libbeta_udp_quic_fallback(&params) == LIBBETA_ERR_UNSUPPORTED,
                "QUIC fallback didn't return expected error");
    
    // Second attempt should try TCP with delay
    params.use_quic = 0;
    struct timespec start, end;
    clock_gettime(CLOCK_MONOTONIC, &start);
    TEST_ASSERT(libbeta_udp_quic_fallback(&params) == LIBBETA_OK,
                "TCP fallback failed");
    clock_gettime(CLOCK_MONOTONIC, &end);
    
    double delta = (end.tv_sec - start.tv_sec) + 
                  (end.tv_nsec - start.tv_nsec) / 1e9;
    TEST_ASSERT(delta >= 0.2 && delta <= 1.2,
                "TCP fallback timing outside spec range");
    
    return 0;
}

int main() {
    printf("libbeta transport layer compliance test suite\n\n");
    
    // Verify test certificate directory exists
    struct stat st;
    if (stat(TEST_CERTS_DIR, &st) != 0) {
        fprintf(stderr, "Test certificates directory '%s' does not exist\n", TEST_CERTS_DIR);
        return 1;
    }
    
    printf("Using certificates in %s\n", TEST_CERTS_DIR);
    printf("Certificate path: %s\n", MOCK_CERT);
    printf("Private key path: %s\n", MOCK_KEY);
    
    // Start mock server
    printf("Starting mock TLS server on port %d...\n", MOCK_PORT);
    g_server = start_mock_server();
    if (!g_server) {
        fprintf(stderr, "❌ Failed to start mock server\n");
        return 1;
    }

    // Verify server is actually listening
    int verify_sock = socket(AF_INET, SOCK_STREAM, 0);
    if (verify_sock >= 0) {
        struct sockaddr_in addr = {0};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(MOCK_PORT);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        
        // Set short timeout for connect
        struct timeval tv;
        tv.tv_sec = 1;
        tv.tv_usec = 0;
        setsockopt(verify_sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(verify_sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        if (connect(verify_sock, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
            fprintf(stderr, "❌ Server verification failed - not accepting connections: %s\n", strerror(errno));
            close(verify_sock);
            stop_mock_server(g_server);
            return 1;
        }
        close(verify_sock);
    }
    
    printf("✓ Mock server started and verified on port %d\n", MOCK_PORT);
    
    int failed = 0;
    
    printf("\nRunning all transport tests:\n");
    printf("================================\n\n");

    // Keep track if we need to restart the server
    int needs_server_restart = 0;

    // Run all tests with detailed reporting
    printf("1. Testing TLS origin mirroring...\n");
    if (test_tls_origin_mirroring() != 0) {
        printf("❌ FAIL: TLS origin mirroring tests\n");
        failed++;
        needs_server_restart = 1;
    } else {
        printf("✓ PASS: TLS origin mirroring tests\n");
    }

    // Restart server if needed before next test
    if (needs_server_restart) {
        printf("Restarting server due to previous test failure...\n");
        stop_mock_server(g_server);
        g_server = start_mock_server();
        if (!g_server) {
            fprintf(stderr, "❌ Failed to restart mock server\n");
            return 1;
        }
        needs_server_restart = 0;
    }
    
    printf("\n2. Testing access ticket replay protection...\n");
    if (test_access_ticket_replay() != 0) {
        printf("❌ FAIL: Access ticket replay tests\n");
        failed++;
    } else {
        printf("✓ PASS: Access ticket replay tests\n");
    }
    
    printf("\n3. Testing Noise protocol key evolution...\n");
    if (test_noise_key_evolution() != 0) {
        printf("❌ FAIL: Noise protocol key evolution tests\n");
        failed++;
    } else {
        printf("✓ PASS: Noise protocol key evolution tests\n");
    }
    
    printf("\n4. Testing frame flow control...\n");
    if (test_frame_flow_control() != 0) {
        printf("❌ FAIL: Frame flow control tests\n");
        failed++;
    } else {
        printf("✓ PASS: Frame flow control tests\n");
    }
    
    printf("\n5. Testing HTTP emulation timing...\n");
    if (test_http_emulation_timing() != 0) {
        printf("❌ FAIL: HTTP emulation timing tests\n");
        failed++;
    } else {
        printf("✓ PASS: HTTP emulation timing tests\n");
    }
    
    printf("\n6. Testing UDP fallback behavior...\n");
    if (test_udp_fallback_behavior() != 0) {
        printf("❌ FAIL: UDP fallback behavior tests\n");
        failed++;
    } else {
        printf("✓ PASS: UDP fallback behavior tests\n");
    }
    
    // Print test results before cleanup
    if (failed == 0) {
        printf("\nAll transport layer tests passed.\n");
    } else {
        printf("\n%d test groups failed.\n", failed);
    }

    // Clean up server at the very end
    printf("\nStopping mock server...\n");
    stop_mock_server(g_server);
    g_server = NULL;
    
    return (failed == 0) ? 0 : 1;
}
