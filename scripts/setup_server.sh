#!/usr/bin/env bash
# setup_server.sh: one-command setup of the always-on Telegram bot on a fresh Debian/Ubuntu server
# (for example a free Google Cloud e2-micro VM). Safe to re-run: it also updates to the latest code.
#
#   1. Upload your .env file to the server's home folder (SSH window -> Upload file).
#   2. Run:  curl -fsSL https://raw.githubusercontent.com/heronanand/scam-checker/main/scripts/setup_server.sh | bash
#
# It adds 1 GB of swap (for 1 GB RAM machines), installs Git and Docker, downloads the code, fixes Windows
# line endings in .env, builds the image and starts the bot with automatic restarts (also after reboots).
set -euo pipefail

REPO_URL="https://github.com/heronanand/scam-checker.git"
APP_DIR="$HOME/scam-checker"
NAME="scam-checker"

step() { printf '\n==> %s\n' "$1"; }

step "Swap (1 GB)"
if ! swapon --show | grep -q '/swapfile'; then
  sudo fallocate -l 1G /swapfile
  sudo chmod 600 /swapfile
  sudo mkswap /swapfile >/dev/null
  sudo swapon /swapfile
  grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab >/dev/null
  echo "added"
else
  echo "already there"
fi

step "Git and Docker"
if ! command -v git >/dev/null; then
  sudo apt-get update -y
  sudo apt-get install -y git
fi
command -v docker >/dev/null || curl -fsSL https://get.docker.com | sudo sh
echo "$(git --version), $(sudo docker --version)"

step "Code"
if [ -d "$APP_DIR/.git" ]; then
  git -C "$APP_DIR" pull --ff-only
else
  git clone "$REPO_URL" "$APP_DIR"
fi

step "Settings (.env)"
if [ -f "$HOME/.env" ]; then
  mv "$HOME/.env" "$APP_DIR/.env"   # a freshly uploaded .env replaces the old one
  echo "using the .env you uploaded"
fi
if [ ! -f "$APP_DIR/.env" ]; then
  echo "No .env found. Upload your .env to the home folder (SSH window -> Upload file) and run this again." >&2
  exit 1
fi
sed -i 's/\r$//' "$APP_DIR/.env"      # Windows line endings would add an invisible character to every value
chmod 600 "$APP_DIR/.env"
grep -q '^TELEGRAM_BOT_TOKEN=.' "$APP_DIR/.env" || { echo "TELEGRAM_BOT_TOKEN is empty in .env" >&2; exit 1; }

step "Build (2-5 minutes the first time)"
sudo docker build -t "$NAME" "$APP_DIR"

step "Start"
sudo docker rm -f "$NAME" >/dev/null 2>&1 || true
sudo docker run -d --name "$NAME" --restart unless-stopped \
  --env-file "$APP_DIR/.env" -v scam-data:/app/data "$NAME" >/dev/null
sleep 15
sudo docker logs --tail 5 "$NAME"

cat <<'EOF'

Done. The bot runs in the background and restarts by itself after crashes and reboots.
  Logs:    sudo docker logs --tail 50 scam-checker
  Update:  run this same command again
  Stop:    sudo docker stop scam-checker
Only one copy may use the bot token: stop the bot on your PC if it is still running.
EOF
