# IP сервера в домашней сети: подставляется в конфиги устройств.
# «ip route get» только читает таблицу маршрутов и ничего не отправляет.
export APP_VEIL_VPN_LAN_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n 1 || true)"
