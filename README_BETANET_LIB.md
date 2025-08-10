# Betanet C Library

This is a C library for writing Betanet-compliant network code, following the Betanet 1.1 specification.

## Features
- Easy-to-use API (see `include/betanet.h`)
- Cryptography, overlay mesh, privacy, naming, payments, and governance (spec-compliant)
- Pluggable transport (TCP/QUIC)
- Privacy modes (strict, balanced, performance)
- Peer discovery and bootstrap

## Usage

1. Include the header:
   ```c
   #include <betanet.h>
   ```
2. Initialize the library:
   ```c
   betanet_global_init();
   betanet_ctx *ctx = betanet_ctx_new();
   ```
3. Connect to Betanet:
   ```c
   betanet_conn_params_t params = { ... };
   betanet_connect(ctx, &params);
   ```
4. Open a stream, send/receive data:
   ```c
   betanet_peerid_t peer = ...;
   betanet_stream *s = betanet_stream_open(ctx, &peer);
   betanet_stream_send(s, buf, len);
   betanet_stream_recv(s, buf, maxlen);
   betanet_stream_close(s);
   ```
5. Cleanup:
   ```c
   betanet_disconnect(ctx);
   betanet_ctx_free(ctx);
   betanet_global_cleanup();
   ```

## Building

- Requires: C99 compiler, libsodium, OpenSSL (for QUIC/TLS), libcbor
- Example:
  ```sh
  gcc -Iinclude -o myapp myapp.c betanet.c -lsodium -lssl -lcbor
  ```

## License
MIT
