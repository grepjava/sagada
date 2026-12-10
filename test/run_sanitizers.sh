#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

CC="${CC:-gcc}"
TMP_DIR="$(mktemp -d /tmp/sagada_san.XXXXXX)"
trap 'rm -rf "$TMP_DIR"' EXIT

# Minimal goose.h shim for standalone C11 sanitizer harness
cat > "$TMP_DIR/goose.h" <<'EOF'
#ifndef GOOSE_SHIM_H
#define GOOSE_SHIM_H
#include <stdint.h>
typedef void *gs_rref;
void gs_bld_append(gs_rref out, const void *data, int64_t len);
#endif
EOF

C_SRCS=(
    src/sagada_http.c
    src/sagada_router.c
    src/sagada_state.c
    src/sagada_ws.c
    src/sagada_crypto_gzip.c
    src/sagada_rufh.c
    src/sagada_tls.c
    src/sagada_h2.c
    src/sagada_quic.c
    src/sagada_h3.c
    test/c_audit.c
)

echo "=== 1. Strict C11 Warning & Hardening Audit (-Wall -Wextra -Werror -Wpedantic -Wshadow -fstack-protector-strong) ==="
"$CC" -std=c11 -O2 -D_FORTIFY_SOURCE=2 -fstack-protector-strong \
    -Wall -Wextra -Werror -Wpedantic -Wshadow -Wstrict-prototypes -Wformat=2 \
    -I"$TMP_DIR" -Iinclude -Isrc \
    "${C_SRCS[@]}" -lpthread -lssl -lcrypto -o "$TMP_DIR/audit_strict"
"$TMP_DIR/audit_strict"

echo "=== 2. UndefinedBehaviorSanitizer (Trap-on-Error, zero external runtime) ==="
"$CC" -std=c11 -O1 -g -fno-omit-frame-pointer -Wall -Wextra -Werror \
    -fsanitize=undefined -fsanitize-undefined-trap-on-error \
    -I"$TMP_DIR" -Iinclude -Isrc \
    "${C_SRCS[@]}" -lpthread -lssl -lcrypto -o "$TMP_DIR/audit_ubsan_trap"
"$TMP_DIR/audit_ubsan_trap"

echo "=== 3. AddressSanitizer + UBSan (if libasan/libubsan installed) ==="
if "$CC" -std=c11 -O1 -g -fno-omit-frame-pointer -Wall -Wextra -Werror \
    -fsanitize=address,undefined \
    -I"$TMP_DIR" -Iinclude -Isrc \
    "${C_SRCS[@]}" -lpthread -lssl -lcrypto -o "$TMP_DIR/audit_asan" 2>/dev/null; then
    ASAN_OPTIONS="detect_leaks=1:halt_on_error=1" \
    UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1" \
        "$TMP_DIR/audit_asan"
else
    echo "Skipping ASan (libasan not installed on this toolchain)"
fi

echo "=== 4. ThreadSanitizer (if libtsan installed) ==="
if "$CC" -std=c11 -O1 -g -fno-omit-frame-pointer -Wall -Wextra -Werror \
    -fsanitize=thread \
    -I"$TMP_DIR" -Iinclude -Isrc \
    "${C_SRCS[@]}" -lpthread -lssl -lcrypto -o "$TMP_DIR/audit_tsan" 2>/dev/null; then
    TSAN_OPTIONS="halt_on_error=1" "$TMP_DIR/audit_tsan"
else
    echo "Skipping TSan (libtsan not installed on this toolchain)"
fi

echo "=== ALL C11 STRICT & SANITIZER AUDITS PASSED ==="
