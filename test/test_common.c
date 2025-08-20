#include "../test/test_common.h"

double timespec_to_ms(const timespec_t *ts) {
    return ts->tv_sec * 1000.0 + ts->tv_nsec / 1000000.0;
}

void timespec_diff(const timespec_t *start, const timespec_t *end, timespec_t *diff) {
    if (end->tv_nsec < start->tv_nsec) {
        diff->tv_sec = end->tv_sec - start->tv_sec - 1;
        diff->tv_nsec = 1000000000L + end->tv_nsec - start->tv_nsec;
    } else {
        diff->tv_sec = end->tv_sec - start->tv_sec;
        diff->tv_nsec = end->tv_nsec - start->tv_nsec;
    }
}
