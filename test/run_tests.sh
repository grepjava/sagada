#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [ -z "${GOOSE:-}" ]; then
    if command -v goose >/dev/null 2>&1; then
        GOOSE="$(command -v goose)"
    elif [ -x "$HOME/.local/share/zed/extensions/work/goose/goose-v2026.6/goose" ]; then
        GOOSE="$HOME/.local/share/zed/extensions/work/goose/goose-v2026.6/goose"
    else
        echo "ERROR: goose compiler not found. Set GOOSE=/path/to/goose" >&2
        exit 1
    fi
fi

if [ -z "${GOOSE_STDLIB:-}" ]; then
    CANDIDATE="$(dirname "$GOOSE")/goose-v2026.6-linux-x64/stdlib"
    if [ -d "$CANDIDATE" ]; then
        export GOOSE_STDLIB="$CANDIDATE"
    fi
fi

TESTS=(
    test/test_http_parser.goose
    test/test_router.goose
    test/test_extractors.goose
    test/test_middleware.goose
    test/test_server_http.goose
    test/test_async_handlers.goose
    test/test_websocket.goose
    test/test_static_files.goose
    test/test_bench_soak.goose
    test/test_rufh_uploads.goose
    test/test_phase7_features.goose
    test/test_http2.goose
    test/test_tls.goose
    test/test_http3.goose
    test/test_webtransport.goose
    test/test_observability.goose
    test/test_typed_json.goose
    test/test_ergonomics.goose
)

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/sagada_tests.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "=== Sagada Test Suite (${#TESTS[@]} suites) ==="
echo "Compiler: $GOOSE"

PASSED=0
for t in "${TESTS[@]}"; do
    name="$(basename "$t" .goose)"
    bin="$TMP_DIR/$name"
    printf "[BUILD] %s ... " "$name"
    "$GOOSE" build "$t" -o "$bin" >/dev/null
    printf "ok  [RUN] "
    timeout 30 "$bin"
    PASSED=$((PASSED + 1))
done

echo "=== ALL ${PASSED}/${#TESTS[@]} SAGADA TEST SUITES PASSED ==="
