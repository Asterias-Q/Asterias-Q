#!/bin/bash
# Asterias-Q node setup script for Ubuntu 22.04 / Debian 12
# Run as root on a fresh droplet:
#   curl -sSf https://raw.githubusercontent.com/Asterias-Q/Asterias-Q/main/deploy/setup.sh | bash

set -euo pipefail

BINARY_URL="https://github.com/Asterias-Q/Asterias-Q/releases/latest/download"
DATA_DIR="/var/lib/asterias/data"
SERVICE_FILE="/etc/systemd/system/asterias-node.service"

echo "[1/5] Creating asterias system user..."
id -u asterias &>/dev/null || useradd -r -s /bin/false -d /var/lib/asterias asterias
mkdir -p "$DATA_DIR"
chown -R asterias:asterias /var/lib/asterias

echo "[2/5] Installing Rust (nightly)..."
if ! command -v cargo &>/dev/null; then
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain nightly
    source "$HOME/.cargo/env"
fi
rustup toolchain install nightly
rustup default nightly

echo "[3/5] Building from source..."
if [ ! -d "/opt/asterias-q" ]; then
    git clone https://github.com/Asterias-Q/Asterias-Q.git /opt/asterias-q
fi
cd /opt/asterias-q && git pull
cargo build --release -p asterias-node -p asterias-cli
cp target/release/asterias-node /usr/local/bin/
cp target/release/asterias-cli  /usr/local/bin/

echo "[4/5] Installing systemd service..."
cp /opt/asterias-q/deploy/asterias-node.service "$SERVICE_FILE"

# Optional: inject miner seed if MINER_SEED is set in environment
if [ -n "${MINER_SEED:-}" ]; then
    sed -i "s|--difficulty 16|--difficulty 16 \\\\\n    --miner-seed $MINER_SEED|" "$SERVICE_FILE"
fi

systemctl daemon-reload
systemctl enable asterias-node

echo "[5/5] Starting node..."
systemctl start asterias-node
systemctl status asterias-node

echo ""
echo "Asterias-Q node is running!"
echo "  P2P:  :7000"
echo "  RPC:  http://127.0.0.1:8080"
echo ""
echo "Check logs:   journalctl -fu asterias-node"
echo "Check status: curl http://127.0.0.1:8080/"
