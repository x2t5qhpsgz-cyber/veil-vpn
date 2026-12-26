"""Чистая логика: разбор конфигов и генерация правил. Ничего не запускает."""

import base64
import binascii
import ipaddress
import re

LISTEN_PORT = 51877  # UDP, сюда подключаются устройства
WEB_PORT = 8080
TOR_TRANS_PORT = 9040
TOR_DNS_PORT = 5353
TOR_SOCKS_PORT = 9050

SERVER_NET = ipaddress.ip_network("10.86.0.0/24")
SERVER_IP = "10.86.0.1"
CLIENT_V6_PREFIX = "fd86:7e11::"
FALLBACK_DNS = "9.9.9.9"  # запрос всё равно идёт внутри туннеля

HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9_]([A-Za-z0-9_-]{0,62})(\.[A-Za-z0-9_-]{1,63})*\.?$")
AMNEZIA_KEYS = {"jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5"}


class ConfigError(ValueError):
    """Ошибка во вводе пользователя; текст показывается в интерфейсе."""


def is_ipv4(value):
    try:
        ipaddress.IPv4Address(value)
        return True
    except ValueError:
        return False


def check_key(value, label):
    try:
        if len(base64.b64decode(value, validate=True)) == 32:
            return value
    except (binascii.Error, ValueError):
        pass
    raise ConfigError(f"{label}: это не похоже на ключ WireGuard.")


def check_host(value):
    value = (value or "").strip()
    if re.fullmatch(r"[0-9.]+", value):
        if is_ipv4(value):
            return value
    elif HOST_RE.match(value):
        return value
    raise ConfigError("Адрес должен быть IPv4-адресом или именем, без http:// и порта.")


def parse_upstream(text):
    """Разбирает .conf от VPN-сервиса или своего сервера.

    Берутся только известные поля. PostUp/PreUp и подобные команды из чужого
    файла намеренно не читаются и никогда не выполняются.
    """
    if len(text) > 20000:
        raise ConfigError("Файл слишком большой для конфига WireGuard.")
    interface, peers, section = {}, [], None
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip().lstrip("\ufeff")
        if not line:
            continue
        if line.lower() == "[interface]":
            section = interface
            continue
        if line.lower() == "[peer]":
            section = {}
            peers.append(section)
            continue
        if "=" not in line or section is None:
            raise ConfigError("Это не конфиг WireGuard: нужен файл с разделами [Interface] и [Peer].")
        key, value = (part.strip() for part in line.split("=", 1))
        key = key.lower()
        # Address, DNS и AllowedIPs могут повторяться
        section[key] = f"{section[key]},{value}" if key in section else value

    if AMNEZIA_KEYS & interface.keys():
        raise ConfigError("Это конфиг AmneziaWG. Поддерживается только обычный WireGuard.")
    if not interface or not peers:
        raise ConfigError("Это не конфиг WireGuard: нужен файл с разделами [Interface] и [Peer].")
    if len(peers) != 1:
        raise ConfigError("В конфиге должен быть ровно один раздел [Peer].")
    peer = peers[0]

    addresses = []
    for item in split_list(interface.get("address", "")):
        try:
            address = ipaddress.ip_interface(item)
        except ValueError:
            raise ConfigError(f"Address: не удалось разобрать «{item[:60]}».")
        if address.version == 4:
            if address.ip in SERVER_NET:
                raise ConfigError(f"Address {address.ip} пересекается с внутренней сетью приложения {SERVER_NET}.")
            addresses.append(str(address.ip))
    if not addresses:
        raise ConfigError("В разделе [Interface] нет IPv4-адреса (Address).")

    host, _, port = peer.get("endpoint", "").rpartition(":")
    if host.startswith("["):
        raise ConfigError("Endpoint с IPv6-адресом не поддерживается, нужен IPv4 или имя.")
    if not host or not port.isdecimal() or not 0 < int(port) < 65536:
        raise ConfigError("В разделе [Peer] нет правильного Endpoint вида сервер:порт.")

    allowed = []
    for item in split_list(peer.get("allowedips", "")):
        try:
            allowed.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            raise ConfigError(f"AllowedIPs: не удалось разобрать «{item[:60]}».")
    v4 = ipaddress.collapse_addresses(n for n in allowed if n.version == 4)
    if ipaddress.ip_network("0.0.0.0/0") not in list(v4):
        raise ConfigError("Этот сервер принимает не весь трафик: в AllowedIPs нужен 0.0.0.0/0.")

    mtu = interface.get("mtu", "1420")
    if not mtu.isdecimal() or not 1280 <= int(mtu) <= 1500:
        raise ConfigError("MTU должен быть числом от 1280 до 1500.")

    dns = [item for item in split_list(interface.get("dns", "")) if is_ipv4(item)]
    return {
        "private_key": check_key(interface.get("privatekey", ""), "PrivateKey"),
        "address": addresses[0],
        "dns": dns[0] if dns else FALLBACK_DNS,
        "mtu": int(mtu),
        "public_key": check_key(peer.get("publickey", ""), "PublicKey"),
        "preshared_key": check_key(peer["presharedkey"], "PresharedKey") if peer.get("presharedkey") else "",
        "host": check_host(host),
        "port": int(port),
    }


def split_list(value):
    return [item.strip() for item in value.split(",") if item.strip()]


def parse_bridges(text):
    bridges = []
    for raw in text.splitlines():
        line = " ".join(raw.split())
        if line.lower().startswith("bridge "):
            line = line[7:]
        if not line:
            continue
        if not re.fullmatch(
            r"((obfs4|webtunnel) )?(\d{1,3}(\.\d{1,3}){3}|\[[0-9A-Fa-f:]+\]):\d{1,5} [0-9A-Fa-f]{40}( [\w-]+=[!-~]+)*", line
        ):
            raise ConfigError(f"Не похоже на мост obfs4 или webtunnel: «{line[:60]}».")
        bridges.append(line)
    if len(bridges) > 20:
        raise ConfigError("Слишком много мостов, хватит двух-трёх.")
    return bridges


def bridges_need_dns(bridges):
    return any(bridge.startswith("webtunnel ") for bridge in bridges)


def render_server_conf(private_key, clients):
    lines = ["[Interface]", f"PrivateKey = {private_key}", f"ListenPort = {LISTEN_PORT}"]
    for client in clients:
        lines += [
            "",
            "[Peer]",
            f"PublicKey = {client['public_key']}",
            f"PresharedKey = {client['preshared_key']}",
            f"AllowedIPs = {client_ip(client)}/32, {client_ip6(client)}/128",
        ]
    return "\n".join(lines) + "\n"


def render_upstream_conf(upstream, endpoint_ip):
    lines = [
        "[Interface]",
        f"PrivateKey = {upstream['private_key']}",
        "",
        "[Peer]",
        f"PublicKey = {upstream['public_key']}",
    ]
    if upstream["preshared_key"]:
        lines.append(f"PresharedKey = {upstream['preshared_key']}")
    lines += [
        "AllowedIPs = 0.0.0.0/0",
        f"Endpoint = {endpoint_ip}:{upstream['port']}",
        "PersistentKeepalive = 25",
    ]
    return "\n".join(lines) + "\n"


def client_ip(client):
    return str(SERVER_NET.network_address + client["index"])


def client_ip6(client):
    return f"{CLIENT_V6_PREFIX}{client['index']:x}"


def next_client_index(clients):
    used = {client["index"] for client in clients}
    for index in range(2, 255):
        if index not in used:
            return index
    raise ConfigError("Достигнут предел: 253 устройства.")


def client_allowed_ips(allow_lan):
    """Какой трафик устройство отправляет в туннель.

    IPv6 тоже заворачивается, хотя наружу шлюз его не выпускает: иначе устройство
    ходило бы по IPv6 напрямую, в обход VPN.
    """
    if not allow_lan:
        return ["0.0.0.0/0", "::/0"]
    networks = [ipaddress.ip_network("0.0.0.0/0")]
    for local in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/3"):
        local = ipaddress.ip_network(local)
        networks = [
            part
            for network in networks
            for part in (network.address_exclude(local) if local.subnet_of(network) else [network])
        ]
    return [str(n) for n in sorted(networks)] + [f"{SERVER_IP}/32", "2000::/3"]


def render_client_conf(client, server_public_key, endpoint_host):
    return "\n".join(
        [
            "[Interface]",
            f"PrivateKey = {client['private_key']}",
            f"Address = {client_ip(client)}/32, {client_ip6(client)}/128",
            f"DNS = {SERVER_IP}",
            "",
            "[Peer]",
            f"PublicKey = {server_public_key}",
            f"PresharedKey = {client['preshared_key']}",
            f"AllowedIPs = {', '.join(client_allowed_ips(client['allow_lan']))}",
            f"Endpoint = {endpoint_host}:{LISTEN_PORT}",
            "PersistentKeepalive = 25",
            "",
        ]
    )


def render_torrc(bridges, lyrebird_path):
    lines = [
        "User tor",
        "DataDirectory /data/tor",
        "ClientOnly 1",
        "AvoidDiskWrites 1",
        "Log notice stdout",
        f"SocksPort 127.0.0.1:{TOR_SOCKS_PORT}",
        f"TransPort {SERVER_IP}:{TOR_TRANS_PORT}",
        f"DNSPort {SERVER_IP}:{TOR_DNS_PORT}",
        "AutomapHostsOnResolve 1",
        # Не из 10/8: иначе .onion не попадёт в туннель у устройств с доступом к домашней сети
        "VirtualAddrNetworkIPv4 198.18.0.0/15",
    ]
    if bridges:
        lines += ["UseBridges 1", f"ClientTransportPlugin obfs4,webtunnel exec {lyrebird_path}"]
        lines += [f"Bridge {bridge}" for bridge in bridges]
    return "\n".join(lines) + "\n"


def render_firewall(mode, *, endpoint=None, dns=None, tor_uid=None, allow_dns=False):
    """Правила nftables. Все три цепочки фильтра по умолчанию отбрасывают пакеты.

    Пересылки wg0 -> eth0 нет ни в одном режиме, поэтому трафик устройств не может
    уйти к провайдеру напрямую, даже если туннель упал.

    Заменяется только своя таблица: в этом же пространстве имён живут правила
    встроенного DNS Docker.
    """
    inp, fwd, out, pre, post, early = [], [], [], [], [], []
    if allow_dns:  # узнать IP VPN-сервера или моста по имени
        out += ['oifname "eth0" udp dport 53 accept', 'oifname "eth0" tcp dport 53 accept']
    if mode == "wg":
        fwd += [
            'tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu',
            'iifname "wg0" oifname "wg1" accept',
            'iifname "wg1" oifname "wg0" ct state established,related accept',
        ]
        out.append(f'oifname "eth0" ip daddr {endpoint[0]} udp dport {endpoint[1]} accept')
        pre += [f'iifname "wg0" {proto} dport 53 dnat ip to {dns}' for proto in ("udp", "tcp")]
        post.append('oifname "wg1" masquerade')
    elif mode == "tor":
        inp += [
            f'iifname "wg0" tcp dport {{ {TOR_TRANS_PORT}, {TOR_DNS_PORT} }} accept',
            f'iifname "wg0" udp dport {TOR_DNS_PORT} accept',
        ]
        out.append(f'oifname "eth0" meta skuid {tor_uid} meta l4proto tcp accept')
        pre += [
            f'iifname "wg0" udp dport 53 redirect to :{TOR_DNS_PORT}',
            f'iifname "wg0" tcp dport 53 redirect to :{TOR_DNS_PORT}',
            f'iifname "wg0" ip daddr != {SERVER_IP} meta l4proto tcp redirect to :{TOR_TRANS_PORT}',
        ]
        # Tor не передаёт UDP. Явный отказ, чтобы браузер сразу перешёл с QUIC на TCP, а не ждал.
        early.append(f'iifname "wg0" ip daddr != {SERVER_IP} meta l4proto udp reject with icmp port-unreachable')
    elif mode != "off":
        raise ValueError(mode)

    def chain(name, header, rules):
        return "\n".join([f"  chain {name} {{", f"    {header}", *(f"    {rule}" for rule in rules), "  }"])

    base_in = [
        'iifname "lo" accept',
        "ct state established,related accept",
        f'iifname "eth0" udp dport {LISTEN_PORT} accept',
        f'iifname "eth0" tcp dport {WEB_PORT} accept',
        f'iifname "wg0" ip daddr {SERVER_IP} icmp type echo-request accept',
    ]
    base_out = [
        'oifname { "lo", "wg0", "wg1" } accept',
        "ct state established,related accept",
        f'oifname "eth0" udp sport {LISTEN_PORT} accept',
        # Явно, а не через conntrack: таблица соединений сбрасывается при смене режима
        f'oifname "eth0" tcp sport {WEB_PORT} accept',
    ]
    chains = [
        chain("input", "type filter hook input priority 0; policy drop;", base_in + inp),
        chain("forward", "type filter hook forward priority 0; policy drop;", fwd),
        chain("output", "type filter hook output priority 0; policy drop;", base_out + out),
        chain("prerouting", "type nat hook prerouting priority -100; policy accept;", pre),
        # Сразу после подмены адреса DNS и до выбора маршрута
        chain("early", "type filter hook prerouting priority -50; policy accept;", early),
        chain("postrouting", "type nat hook postrouting priority 100; policy accept;", post),
    ]
    body = "\n".join(chains)
    # Объявить, удалить и создать заново одной транзакцией: момента без правил не бывает
    return f"table inet veil\ndelete table inet veil\ntable inet veil {{\n{body}\n}}\n"
