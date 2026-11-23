#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.."
exec cargo run --locked -p busbar-auth-sigv4-plugin --example prepare_e2e
