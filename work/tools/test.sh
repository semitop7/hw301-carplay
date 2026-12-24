#!/bin/sh
# Host tests for the HW301 dongle. No firmware image or connected car required.
set -eu
cd "$(dirname "$0")/../.."
out=$(mktemp -d)
trap 'rm -f "$out/dongle"; rmdir "$out"' EXIT
"${CC:-cc}" -std=gnu11 -O1 -Wall -Wextra -Werror -Wno-unused-function ${SANITIZE:-} \
    tests/hw301_dongle_test.c -lpthread -ldl -o "$out/dongle"
"$out/dongle"
