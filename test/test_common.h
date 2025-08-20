#ifndef LIBBETA_TEST_COMMON_H
#define LIBBETA_TEST_COMMON_H

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <assert.h>
#include <time.h>
#include "../include/libbeta.h"

// Test reporting macros
#define TEST_START(name) printf("Running %s...\n", name)
#define TEST_END(name) printf("%s: PASS\n", name)
#define TEST_FAIL(name, msg) do { \
    fprintf(stderr, "%s FAILED: %s\n", name, msg); \
    exit(EXIT_FAILURE); \
} while(0)

// Test assertions
#define TEST_ASSERT(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "Assertion failed at %s:%d\n", __FILE__, __LINE__); \
        exit(EXIT_FAILURE); \
    } \
} while(0)

#define TEST_ASSERT_MSG(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "Assertion failed at %s:%d: %s\n", __FILE__, __LINE__, msg); \
        exit(EXIT_FAILURE); \
    } \
} while(0)

// Timing utilities
typedef struct timespec timespec_t;

double timespec_to_ms(const timespec_t *ts);
void timespec_diff(const timespec_t *start, const timespec_t *end, timespec_t *diff);

// Random data generation
static inline void fill_random(uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        buf[i] = (uint8_t)rand();
    }
}

// Memory comparison with timing leak mitigation
static inline int secure_memcmp(const void *a, const void *b, size_t len) {
    const uint8_t *pa = (u_int8_t*)a;
    const uint8_t *pb = (u_int8_t*)b;
    uint8_t diff = 0;
    
    for (size_t i = 0; i < len; i++) {
        diff |= pa[i] ^ pb[i];
    }
    
    return diff;
}

// Test data generation
static inline void generate_test_pattern(uint8_t *buf, size_t len, uint32_t seed) {
    uint32_t v = seed;
    for (size_t i = 0; i < len; i++) {
        buf[i] = (uint8_t)(v & 0xFF);
        v = v * 1103515245 + 12345;
    }
}

#endif // LIBBETA_TEST_COMMON_H
