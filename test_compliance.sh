#!/bin/sh
# test_compliance.sh - run libbeta compliance tests
set -e

echo "[libbeta] Building compliance test..."
gcc -D_DEFAULT_SOURCE -I./include -o test_compliance test_compliance.c -L. -lbeta

echo "[libbeta] Running compliance test..."
./test_compliance

