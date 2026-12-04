#!/bin/sh
# Run the unmodified AWS v4 header-signing vectors against the inbound verifier.
set -eu

export AWS_SIGV4_REVISION=3281f8692e6fd10562c4585a4dded5c16b322698
export AWS_SIGV4_SHA256=e6e12dba74b1675db5523f80fa0be5fb6ca9e5721c950d0a8c0fa1ced5bad571
: "${CONFORMANCE_OUT:?missing conformance output path}"
mkdir -p "$CONFORMANCE_OUT"
CONFORMANCE_OUT=$(cd "$CONFORMANCE_OUT" && pwd)
export CONFORMANCE_OUT
write_verdict() {
    printf '{"suite":"aws-sig-v4-test-suite","status":"%s","armed":true}\n' "$1" \
        > "$CONFORMANCE_OUT/verdict.json"
}
# Publish the failing verdict first, then remove prior evidence artifacts so any failure leaves fail.
write_verdict fail
rm -f "$CONFORMANCE_OUT/report.json" "$CONFORMANCE_OUT/aws-suite.sha256"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
archive="$scratch/aws-c-auth.tar.gz"
curl -fsSL --retry 3 --max-time 120 \
    "https://codeload.github.com/awslabs/aws-c-auth/tar.gz/$AWS_SIGV4_REVISION" -o "$archive"
printf '%s  %s\n' "$AWS_SIGV4_SHA256" "$archive" | sha256sum -c -
suite="aws-c-auth-$AWS_SIGV4_REVISION/tests/aws-signing-test-suite/v4"
tar -xzf "$archive" -C "$scratch" "$suite"
export AWS_SIGV4_VECTORS="$scratch/$suite"

status=fail
if "${BUSBAR_CARGO:-cargo}" test --locked -p busbar-auth-sigv4 --lib \
    inbound::aws_vectors::aws_sigv4_vectors -- --exact --ignored --nocapture &&
    test -s "$CONFORMANCE_OUT/report.json"; then
    status=pass
fi
write_verdict "$status"
test "$status" = pass
