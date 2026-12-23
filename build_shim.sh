#!/bin/bash
# ==============================================================================
# PalAegis Shim Cross-Compilation Script
# Host: Ubuntu 24.04 ARM64 (AArch64)
# Target: x86_64 Linux Shared Library (libpal_aegis_shim.so)
# ==============================================================================
set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUTPUT_SO="$SCRIPT_DIR/libpal_aegis_shim.so"
SOURCE_C="$SCRIPT_DIR/pal_aegis_shim.c"

echo "================================================================"
echo "🔨 [PalAegis] Building libpal_aegis_shim.so for x86_64 Linux..."
echo "================================================================"

if ! command -v x86_64-linux-gnu-gcc &> /dev/null; then
    echo "❌ Error: x86_64-linux-gnu-gcc cross compiler not found!"
    echo "   Please run: sudo apt-get update && sudo apt-get install -y gcc-x86-64-linux-gnu libc6-dev-amd64-cross"
    exit 1
fi

x86_64-linux-gnu-gcc -O2 -fPIC -shared -Wall -Wextra -pthread \
    -o "$OUTPUT_SO" \
    "$SOURCE_C" -lm

echo "✅ Compilation finished successfully!"
echo "----------------------------------------------------------------"
ls -lh "$OUTPUT_SO"
file "$OUTPUT_SO"
echo "----------------------------------------------------------------"
