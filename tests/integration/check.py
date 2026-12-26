"""Проверки на стенде lab.sh: [LAB=2] python3 check.py wg | tor | bridges

Весь трафик на внешнем интерфейсе шлюза записывается. Утечка — любой
исходящий пакет, который не относится к туннелю, подключению устройств или веб-интерфейсу.
"""

import json
import os
import subprocess
import sys
import time

LAB = os.environ.get("LAB", "1")
GATEWAY, EXIT, DEVICE, SNIFF = (f"{name}-{LAB}" for name in ("veil-gateway", "lab-exit", "lab-device", "lab-sniff"))
# Быстрый отказ важен: браузер сразу переходит с QUIC на обычное соединение
UDP_PROBE = """
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3); s.connect(("1.1.1.1", 443))
try:
    s.send(b"x"); s.recv(100); print("answer")
except socket.timeout: print("timeout")
except OSError: print("refused")
"""
failures = []


def sh(container, command, stdin=None, check=True, timeout=60):
    result = subprocess.run(
        ["docker", "exec", "-i", container, "sh", "-c", command], input=stdin, capture_output=True, text=True, timeout=timeout
    )
    if check and result.returncode:
        raise RuntimeError(f"{container}: {command}\n{result.stderr}")
    return result.stdout


def report(name, ok, note=""):
    print(("OK    " if ok else "СБОЙ  ") + name + (f"  [{note}]" if note else ""), flush=True)
    if not ok:
        failures.append(name)


def api(method, path, body=None, raw=False):
    out = sh(
        EXIT,
        f"curl -sS -m 40 -b /tmp/jar -c /tmp/jar -H 'X-Veil: 1' -X {method} --data-binary @- http://{GATEWAY}:8080{path}",
        stdin=json.dumps(body or {}),
    )
    return out if raw else json.loads(out)


def wait_phase(phase, limit):
    started = time.time()
    while time.time() - started < limit:
        try:
            view = api("GET", "/api/state")
            if view.get("phase") == phase:
                return round(time.time() - started, 1)
        except (RuntimeError, ValueError):
            pass
        time.sleep(0.5)
    print("      состояние:", api("GET", "/api/state", raw=True))
    return None


def fetch(url, limit=8):
    return sh(DEVICE, f"curl -sS -m {limit} {url} 2>&1", check=False, timeout=limit + 15)


def device_online(limit=8):
    return "ip=" in fetch("https://1.1.1.1/cdn-cgi/trace", limit)


def capture_start():
    sh(SNIFF, "pkill tcpdump; rm -f /tmp/cap; true")
    subprocess.run(["docker", "exec", "-d", SNIFF, "tcpdump", "-U", "-n", "-i", "eth0", "-w", "/tmp/cap", "ip or ip6"], check=True)
    time.sleep(1)


def capture_leaks(allowed):
    time.sleep(1)
    sh(SNIFF, "pkill tcpdump; sleep 0.3; true")
    mac = sh(GATEWAY, "cat /sys/class/net/eth0/address").strip()
    base = f"not ether src {mac} or udp port 51877 or tcp port 8080"
    total = sh(SNIFF, "tcpdump -n -r /tmp/cap 2>/dev/null | wc -l").strip()
    leaks = sh(SNIFF, f"tcpdump -n -r /tmp/cap 'not ({base} or {allowed})' 2>/dev/null").splitlines()
    return leaks, total


def no_leaks(name, allowed):
    leaks, total = capture_leaks(allowed)
    report(name, not leaks and int(total) > 0, leaks[0][:140] if leaks else f"пакетов: {total}")


def setup_device():
    for client in api("GET", "/api/state")["clients"]:
        api("DELETE", f"/api/clients/{client['id']}")
    client_id = api("POST", "/api/clients", {"name": "Стенд", "allow_lan": False})["id"]
    conf = api("GET", f"/api/clients/{client_id}/config", raw=True)
    fields = dict(line.split(" = ", 1) for line in conf.splitlines() if " = " in line)
    plain = "\n".join(line for line in conf.splitlines() if not line.startswith(("Address", "DNS")))
    host = fields["Endpoint"].split(":")[0]
    sh(
        DEVICE,
        "ip link del wg0 2>/dev/null; ip link add wg0 type wireguard && wg setconf wg0 /dev/stdin"
        f" && ip addr add {fields['Address'].split(',')[0]} dev wg0 && ip link set wg0 mtu 1420 up"
        f" && ip route replace {host}/32 dev eth0 && ip route replace default dev wg0"
        f" && echo nameserver {fields['DNS']} > /etc/resolv.conf",
        stdin=plain + "\n",
    )
    return client_id


def setup_exit():
    """Свой «VPN-сервис»: WireGuard, NAT и DNS внутри туннеля."""
    keys = [sh(EXIT, "wg genkey").strip() for _ in range(2)]
    server_pub, client_pub = (sh(EXIT, "wg pubkey", stdin=key).strip() for key in keys)
    conf = f"[Interface]\nPrivateKey = {keys[0]}\nListenPort = 51820\n[Peer]\nPublicKey = {client_pub}\nAllowedIPs = 10.64.1.2/32\n"
    sh(EXIT, "pkill dnsmasq; ip link del wg9 2>/dev/null; ip link add wg9 type wireguard && wg setconf wg9 /dev/stdin"
             " && ip addr add 10.64.0.1/16 dev wg9 && ip link set wg9 up && (iptables -t nat -C POSTROUTING -o eth0 -j MASQUERADE 2>/dev/null || iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE)"
             " && rm -f /tmp/dns.log && dnsmasq --listen-address=10.64.0.1 --bind-interfaces --log-queries --log-facility=/tmp/dns.log", stdin=conf)
    return (f"[Interface]\nPrivateKey = {keys[1]}\nAddress = 10.64.1.2/32\nDNS = 10.64.0.1\nPostUp = touch /tmp/pwned\n"
            f"[Peer]\nPublicKey = {server_pub}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = {EXIT}:51820\n")


def check_wg():
    exit_ip = sh(EXIT, "ip -4 -o addr show eth0").split()[3].split("/")[0]
    tunnel = f"(host {exit_ip} and udp port 51820)"
    conf = setup_exit()
    api("POST", "/api/mode", {"mode": "off"})
    client_id = setup_device()
    report("QR-код создаётся", "<svg" in api("GET", f"/api/clients/{client_id}/qr", raw=True))

    capture_start()
    report("без выхода интернет закрыт", not device_online(4))
    no_leaks("без выхода: утечек нет", "host 192.0.2.1")

    capture_start()
    report("конфиг принят", api("POST", "/api/upstream", {"config": conf}).get("ok") is True)
    took = wait_phase("protected", 20)
    report("туннель поднялся", took is not None, f"{took} c")
    report("устройство в интернете", device_online())
    before = sh(EXIT, "wg show wg9 transfer")
    page = fetch("https://example.com/")
    report("сайт по имени открывается", "Example Domain" in page, page[:80] if "Example" not in page else "")
    report("трафик прошёл через VPN-сервер", sh(EXIT, "wg show wg9 transfer") != before)
    sh(DEVICE, "dig +time=3 +tries=1 @8.8.8.8 leak-test.example.org; dig +tcp +time=3 +tries=1 @9.9.9.9 leak-tcp.example.org", check=False)
    log = sh(EXIT, "cat /tmp/dns.log")
    report("чужой DNS перехвачен (UDP и TCP)", "leak-test.example.org" in log and "leak-tcp.example.org" in log)
    size = sh(DEVICE, "curl -sS -m 25 -o /dev/null -w '%{size_download}' 'https://speed.cloudflare.com/__down?bytes=5000000'", check=False)
    report("большая загрузка (MTU)", size == "5000000", size)
    answer = api("POST", "/api/check")
    report("проверка внешнего IP", "ip" in answer, "" if "ip" in answer else str(answer))
    report("PostUp из конфига не выполнен", "pwned" not in sh(GATEWAY, "ls /tmp"))
    no_leaks("в работе: утечек нет", tunnel)

    capture_start()
    sh(EXIT, "ip link set wg9 down")
    report("сервер упал: интернет закрыт", not device_online(4))
    sh(GATEWAY, "ip link delete wg1")
    report("туннель удалён: интернет закрыт", not device_online(4))
    sh(DEVICE, "ping -c 2 -W 1 1.1.1.1; dig +time=1 +tries=1 @8.8.8.8 example.net", check=False)
    no_leaks("при обрыве: утечек нет", tunnel)

    sh(EXIT, "ip link set wg9 up")
    api("POST", "/api/mode", {"mode": "wg"})
    report("восстановление", wait_phase("protected", 30) is not None and device_online())

    capture_start()
    subprocess.run(["docker", "restart", "-t", "8", GATEWAY], check=True, capture_output=True)
    took = wait_phase("protected", 30)
    report("после перезапуска всё поднялось само", took is not None, f"{took} c")

    api("DELETE", f"/api/clients/{client_id}")
    report("удалённое устройство отключено", not device_online(4))


def check_tor():
    uid = sh(GATEWAY, "id -u tor").strip()
    setup_device()
    capture_start()
    api("POST", "/api/mode", {"mode": "tor"})
    took = wait_phase("protected", 90)
    report("Tor подключился", took is not None, f"{took} c")
    answer = fetch("https://check.torproject.org/api/ip", 40)
    report("устройство выходит через Tor", '"IsTor":true' in answer, answer[:100])
    report("проверка внешнего IP", "ip" in api("POST", "/api/check"))
    udp = sh(DEVICE, f"python3 -c '{UDP_PROBE}'").strip()
    report("UDP сразу отклоняется", udp == "refused", udp)
    leaks, total = capture_leaks("host 192.0.2.1")
    relays = {line.split(" > ")[1].split(": ")[0] for line in leaks if " > " in line}
    bad = [line for line in leaks if " UDP" in line or "ICMP" in line or ".53:" in line or "1.1.1.1" in line]
    report("наружу только TCP к узлам Tor", bool(relays) and not bad, bad[0][:140] if bad else f"узлов: {len(relays)}, uid {uid}")

    capture_start()
    sh(GATEWAY, "pkill -9 tor")
    report("Tor упал: интернет закрыт", not device_online(4))
    leaks, _ = capture_leaks("host 192.0.2.1")
    report("при падении Tor: утечек нет", not [line for line in leaks if "1.1.1.1" in line or " UDP" in line])
    report("Tor перезапущен сам", wait_phase("protected", 60) is not None)


def check_bridges():
    """Мост ведёт на адрес из документации: соединения не будет, но видно, что в обход моста Tor не идёт."""
    bridge = "obfs4 192.0.2.3:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=" + "A" * 70 + " iat-mode=0"
    api("POST", "/api/mode", {"mode": "off"})
    capture_start()
    api("POST", "/api/bridges", {"bridges": bridge})
    api("POST", "/api/mode", {"mode": "tor"})
    time.sleep(10)
    report("lyrebird запущен", "lyrebird" in sh(GATEWAY, "ps"))
    leaks, _ = capture_leaks("host 192.0.2.1")
    outside = [line for line in leaks if "192.0.2.3.443" not in line]
    report("соединения только с мостом", bool(leaks) and not outside, outside[0][:140] if outside else f"пакетов: {len(leaks)}")
    report("состояние «подключаюсь»", api("GET", "/api/state")["phase"] == "connecting")
    api("POST", "/api/bridges", {"bridges": ""})


def main():
    login = api("POST", "/api/login", {"password": "lab-password"})
    report("вход", login.get("ok") is True)
    {"wg": check_wg, "tor": check_tor, "bridges": check_bridges}[sys.argv[1]]()
    print("ИТОГ:", f"сбоев {len(failures)}" if failures else "всё прошло")
    sys.exit(bool(failures))


main()
