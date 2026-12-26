#!/usr/bin/env bash
# Ставит Veil VPN на Umbrel по SSH, без GitHub.
#   ./install.sh                  сервер umbrel.local
#   ./install.sh 192.168.1.50     сервер по IP
# Повторный запуск обновляет приложение, настройки сохраняются.
set -euo pipefail

HOST="${1:-umbrel.local}"
cd "$(dirname "$0")"

# Одно соединение на весь скрипт, чтобы не спрашивать пароль SSH дважды
CONTROL_DIR="$(mktemp -d /tmp/veil.XXXXXX)"
SSH=(ssh -o ControlMaster=auto -o ControlPersist=300 -o "ControlPath=${CONTROL_DIR}/s" "umbrel@${HOST}")
cleanup() { "${SSH[@]}" -O exit 2>/dev/null || true; rm -rf "${CONTROL_DIR}"; }
trap cleanup EXIT

echo "Копирую приложение на ${HOST}. Пароль SSH такой же, как для входа в Umbrel."
COPYFILE_DISABLE=1 tar --exclude .DS_Store --exclude __pycache__ -cf - veil-vpn | "${SSH[@]}" '
  set -eu
  store=$(ls -d "$HOME"/umbrel/app-stores/getumbrel-umbrel-apps-github-* 2>/dev/null | head -n 1)
  [ -n "$store" ] || { echo "Не нашёл магазин приложений umbrelOS в $HOME/umbrel/app-stores" >&2; exit 1; }
  rm -rf "$store/veil-vpn"
  tar -xf - -C "$store"
'

echo "Устанавливаю. Первая сборка занимает несколько минут, может понадобиться пароль ещё раз."
"${SSH[@]}" -t '
  if [ -d "$HOME/umbrel/app-data/veil-vpn" ]; then action=update; else action=install; fi
  sudo umbreld client "apps.$action.mutate" --appId veil-vpn
'
echo "Готово. Откройте Umbrel: на главном экране появился Veil VPN."
