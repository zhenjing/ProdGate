#!/usr/bin/env bash
# Install ProdGate for development or system-wide use.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

echo "==> Installing ProdGate..."
cd "$SCRIPT_DIR"

pip install -e ".[full]" 2>/dev/null || pip install -e .

echo ""
echo "ProdGate installed."
echo "Usage:"
echo "  prodgate guard -- rails db:migrate"
echo "  prodgate check -- rails db:migrate"
echo "  prodgate scan"
