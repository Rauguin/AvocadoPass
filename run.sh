#!/usr/bin/env bash
# Sobe o Password Assessment Web nativamente (Linux/Kali), sem Docker.
set -e
cd "$(dirname "$0")"

PYTHON="${PYTHON:-python3}"

if [ ! -d ".venv" ]; then
  echo "[*] Criando ambiente virtual..."
  "$PYTHON" -m venv .venv
fi
# shellcheck disable=SC1091
source .venv/bin/activate

echo "[*] Instalando dependências..."
pip install --quiet --upgrade pip
pip install --quiet -r requirements.txt

export PA_HOST="${PA_HOST:-127.0.0.1}"
export PA_PORT="${PA_PORT:-5000}"
echo "[+] Acesse: http://${PA_HOST}:${PA_PORT}"
exec python app.py
