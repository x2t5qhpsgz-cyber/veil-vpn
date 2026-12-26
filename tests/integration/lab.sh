#!/bin/sh
# Стенд для проверки настоящей сети. Запускать на Linux с Docker (или внутри `colima ssh`), не на рабочем Umbrel.
#   lab.sh up     собрать образ, поднять шлюз, «VPN-сервер» и «устройство»
#   lab.sh down   убрать всё
# LAB=2 — вторая независимая копия, можно запускать одновременно с первой.
# NO_KERNEL_WG=1 — изобразить ядро без WireGuard (должен сработать wireguard-go).
# Само приложение запускается из его docker-compose.yml, как это делает umbrelOS.
set -eu
LAB=${LAB:-1}
ROOT=/tmp/veil-lab-$LAB
GATEWAY=veil-gateway-$LAB
HERE=$(cd "$(dirname "$0")" && pwd)
APP=$(cd "$HERE/../../veil-vpn" && pwd)
export APP_DATA_DIR=$ROOT/app APP_PASSWORD=lab-password DEVICE_DOMAIN_NAME=umbrel.local APP_VEIL_VPN_LAN_IP=10.99.$LAB.1

compose() {
  docker compose --project-name veil-lab-$LAB --file $ROOT/common.yml --file "$APP_DATA_DIR/docker-compose.yml" \
    --file $ROOT/names.yml "$@"
}

down() {
  docker rm -f lab-exit-$LAB lab-device-$LAB lab-sniff-$LAB >/dev/null 2>&1 || true
  [ -f $ROOT/names.yml ] && compose down >/dev/null 2>&1 || true
  docker network rm lab_main_$LAB lab_home_$LAB >/dev/null 2>&1 || true
  docker run --rm -v /tmp:/t alpine:3.23.8 rm -rf "/t/veil-lab-$LAB"
}

up() {
  down
  mkdir -p "$APP_DATA_DIR"
  cp -R "$APP/." "$APP_DATA_DIR/"
  # umbrelOS убирает app_proxy из запускаемого файла и задаёт имена контейнеров
  python3 - "$APP_DATA_DIR/docker-compose.yml" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
open(sys.argv[1], "w").write(re.sub(r"  app_proxy:\n(    .*\n)+\n?", "", text))
PY
  printf 'networks:\n  default:\n    external: true\n    name: lab_main_%s\n' "$LAB" > $ROOT/common.yml
  printf 'services:\n  gateway:\n    container_name: %s\n    ports: !override ["10.99.%s.1:51877:51877/udp"]\n' "$GATEWAY" "$LAB" > $ROOT/names.yml
  docker network create --subnet "10.2$LAB.0.0/16" "lab_main_$LAB" >/dev/null
  docker network create --subnet "10.99.$LAB.0/24" --gateway "10.99.$LAB.1" "lab_home_$LAB" >/dev/null
  compose up --detach --build
  if [ "${NO_KERNEL_WG:-}" ]; then
    docker exec "$GATEWAY" sh -c 'mv /sbin/ip /sbin/ip.real && printf "%s\n" "#!/bin/sh" "case \"\$*\" in *type\ wireguard*) echo Unknown device type >&2; exit 2;; esac" "exec /sbin/ip.real \"\$@\"" > /sbin/ip && chmod +x /sbin/ip'
    docker restart -t 5 "$GATEWAY" >/dev/null
  fi
  docker build -q -t veil-lab -f "$HERE/Dockerfile" "$HERE"
  docker run -d --name "lab-exit-$LAB" --network "lab_main_$LAB" --cap-add NET_ADMIN --sysctl net.ipv4.ip_forward=1 veil-lab sleep infinity >/dev/null
  docker run -d --name "lab-device-$LAB" --network "lab_home_$LAB" --cap-add NET_ADMIN veil-lab sleep infinity >/dev/null
  docker run -d --name "lab-sniff-$LAB" --network "container:$GATEWAY" --cap-add NET_ADMIN --cap-add NET_RAW veil-lab sleep infinity >/dev/null
}

"$1"
