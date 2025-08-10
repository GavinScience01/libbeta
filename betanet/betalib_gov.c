//betalib_gov.c - governance & versioning
#include "betalib.h"
#include <math.h>

//compute node uptime score
double betalib_uptime_score(uint64_t seconds_uptime) {
    double score = log2(1.0 + (double)seconds_uptime / 86400.0);
    if (score > 16.0) score = 16.0;
    return score;
}

//todo: implement voting power, anti-concentration, quorum, partition check, etc.
