"""Применяет настройки к сети контейнера: WireGuard, маршруты, nftables, Tor."""

import json
import logging
import os
import pwd
import re
import shutil
import socket
import subprocess
import threading
import time

import core

log = logging.getLogger("veil")

TABLE = "51"
HANDSHAKE_FRESH = 180  # WireGuard обновляет рукопожатие каждые ~2 минуты


def run(*args, stdin=None, check=True, timeout=20):
    result = subprocess.run(args, input=stdin, capture_output=True, text=True, timeout=timeout)
    if check and result.returncode:
        raise RuntimeError(f"{args[0]} {args[1] if len(args) > 1 else ''}: {result.stderr.strip()[:300]}")
    return result.stdout


def generate_keys():
    private = run("wg", "genkey").strip()
    return private, run("wg", "pubkey", stdin=private).strip()


def generate_psk():
    return run("wg", "genpsk").strip()


def qr_svg(text):
    return run("qrencode", "-t", "SVG", "-l", "L", "-m", "3", "-o", "-", stdin=text)


class Engine:
    def __init__(self, get_state):
        self._get_state = get_state  # возвращает копию настроек
        self._lock = threading.RLock()
        self._clients_lock = threading.Lock()  # отдельно: добавление устройства не ждёт смены режима
        self._wake = threading.Event()
        self._stopping = False
        self._tor = None
        self._tor_progress = 0
        self._tor_note = ""
        self._applied_at = 0.0
        self._error = ""
        self._busy = True

    # --- жизненный цикл -------------------------------------------------

    def start(self):
        # Сначала запрещающие правила, потом всё остальное
        self._firewall("off")
        self._ensure_link("wg0")
        run("ip", "address", "replace", f"{core.SERVER_IP}/{core.SERVER_NET.prefixlen}", "dev", "wg0")
        self.sync_clients()
        run("ip", "link", "set", "wg0", "up")
        # Пакеты устройств смотрят только в таблицу 51. Без туннеля там «недоступно».
        run("ip", "route", "replace", "unreachable", "default", "metric", "4096", "table", TABLE)
        self._rule("100", "iif", "wg0")
        threading.Thread(target=self._loop, daemon=True).start()

    def stop(self):
        self._stopping = True
        self._wake.set()
        with self._lock:
            self._stop_tor()

    def request_apply(self):
        self._busy = True
        self._error = ""
        self._wake.set()

    def _loop(self):
        self._wake.set()
        while not self._stopping:
            requested = self._wake.wait(timeout=10)
            self._wake.clear()
            if self._stopping:
                return
            try:
                if requested or self._needs_recovery():
                    self._apply()
            except Exception:
                log.exception("Сбой цикла управления")

    def _needs_recovery(self):
        mode = self._get_state()["mode"]
        age = time.monotonic() - self._applied_at
        if mode == "off":
            return False
        if self._error:
            return age > 30
        if mode == "tor":
            return self._tor is None or self._tor.poll() is not None
        # Сервер за именем мог сменить IP
        handshake = self._handshake_age()
        return age > 90 and (handshake is None or handshake > HANDSHAKE_FRESH)

    # --- применение настроек --------------------------------------------

    def _apply(self):
        with self._lock:
            state = self._get_state()
            mode = state["mode"]
            self._busy = True
            self._applied_at = time.monotonic()
            try:
                self._firewall("off")
                self._teardown_exit()
                if mode == "wg":
                    self._start_wg(state["upstream"])
                elif mode == "tor":
                    self._start_tor(state["bridges"])
                # Старые соединения помнят прежний выход
                run("conntrack", "-F", check=False)
                self._error = ""
                log.info("Применён режим: %s", mode)
            except Exception as error:
                self._error = str(error)
                log.error("Режим %s не применён: %s", mode, error)
                self._firewall("off")
                self._teardown_exit()
            finally:
                self._applied_at = time.monotonic()
                self._busy = False

    def _teardown_exit(self):
        self._stop_tor()
        run("ip", "link", "delete", "wg1", check=False)
        run("ip", "rule", "delete", "priority", "101", check=False)

    def _start_wg(self, upstream):
        if not upstream:
            raise RuntimeError("Не загружен конфиг VPN-сервера.")
        by_name = not core.is_ipv4(upstream["host"])
        address = upstream["host"]
        if by_name:
            self._firewall("off", allow_dns=True)
            try:
                address = socket.getaddrinfo(upstream["host"], None, socket.AF_INET, socket.SOCK_DGRAM)[0][4][0]
            except OSError:
                raise RuntimeError(f"Не удалось найти IP-адрес сервера {upstream['host']}.")
        # До поднятия wg1: иначе первое рукопожатие будет отброшено и повторится только через 5 секунд
        self._firewall("wg", endpoint=(address, upstream["port"]), dns=upstream["dns"], allow_dns=by_name)
        self._ensure_link("wg1")
        run("wg", "setconf", "wg1", "/dev/stdin", stdin=core.render_upstream_conf(upstream, address))
        run("ip", "address", "replace", f"{upstream['address']}/32", "dev", "wg1")
        run("ip", "link", "set", "wg1", "mtu", str(upstream["mtu"]), "up")
        run("ip", "route", "replace", "default", "dev", "wg1", "table", TABLE)
        self._rule("101", "from", upstream["address"])

    def _start_tor(self, bridges):
        lyrebird = shutil.which("lyrebird")
        if bridges and not lyrebird:
            raise RuntimeError("В образе нет lyrebird, мосты не будут работать.")
        user = pwd.getpwnam("tor")
        os.makedirs("/data/tor", mode=0o700, exist_ok=True)
        run("chown", "-R", f"{user.pw_uid}:{user.pw_gid}", "/data/tor")
        with open("/run/torrc", "w") as file:
            file.write(core.render_torrc(bridges, lyrebird))
        self._firewall("tor", tor_uid=user.pw_uid, allow_dns=core.bridges_need_dns(bridges))
        self._tor_progress, self._tor_note = 0, ""
        self._tor = subprocess.Popen(
            ["tor", "-f", "/run/torrc"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace"
        )
        threading.Thread(target=self._read_tor, args=(self._tor,), daemon=True).start()

    def _read_tor(self, process):
        for line in process.stdout:
            line = line.strip()
            log.info("tor: %s", line)
            if process is not self._tor:
                continue
            match = re.search(r"Bootstrapped (\d+)%", line)
            if match:
                self._tor_progress = int(match.group(1))
            elif ("[warn]" in line or "[err]" in line) and "non-loopback" not in line:
                self._tor_note = line.split("] ", 1)[-1][:200]

    def _stop_tor(self):
        process, self._tor = self._tor, None
        if process and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()

    def _firewall(self, mode, **options):
        run("nft", "-f", "-", stdin=core.render_firewall(mode, **options))

    def _rule(self, priority, *selector):
        run("ip", "rule", "delete", "priority", priority, check=False)
        run("ip", "rule", "add", *selector, "lookup", TABLE, "priority", priority)

    def _ensure_link(self, name):
        if os.path.exists(f"/sys/class/net/{name}"):
            return
        try:
            run("ip", "link", "add", name, "type", "wireguard")
        except RuntimeError as error:
            log.warning("Нет WireGuard в ядре (%s), использую wireguard-go", error)
            run("wireguard-go", name)

    def sync_clients(self):
        with self._clients_lock:
            state = self._get_state()
            conf = core.render_server_conf(state["server"]["private_key"], state["clients"])
            run("wg", "syncconf", "wg0", "/dev/stdin", stdin=conf)

    # --- состояние ------------------------------------------------------

    @staticmethod
    def _peers(interface):
        peers = {}
        for line in run("wg", "show", interface, "dump", check=False).splitlines()[1:]:
            fields = line.split("\t")
            seen = int(fields[4])
            peers[fields[0]] = {
                "age": max(0, int(time.time()) - seen) if seen else None,
                "received": int(fields[5]),
                "sent": int(fields[6]),
            }
        return peers

    def _handshake_age(self):
        return next((peer["age"] for peer in self._peers("wg1").values()), None)

    def status(self):
        mode = self._get_state()["mode"]
        clients = self._peers("wg0")
        if mode == "off":
            phase, detail = "off", ""
        elif self._error:
            phase, detail = "error", self._error
        elif self._busy:
            phase, detail = "connecting", ""
        elif mode == "tor":
            phase = "protected" if self._tor_progress == 100 else "connecting"
            detail = "" if phase == "protected" else f"{self._tor_progress}%"
            if phase == "connecting" and self._tor_note and time.monotonic() - self._applied_at > 60:
                detail = f"{detail}. Tor сообщает: {self._tor_note}"
        else:
            age = self._handshake_age()
            phase = "protected" if age is not None and age < HANDSHAKE_FRESH else "connecting"
            detail = ""
            if phase == "connecting" and time.monotonic() - self._applied_at > 20:
                detail = "Сервер не отвечает. Проверьте конфиг; провайдер также может блокировать WireGuard."
        return {"phase": phase, "detail": detail, "clients": clients}

    def check_exit(self):
        """Спрашивает внешний IP через сам туннель, никогда не напрямую."""
        state = self._get_state()
        base = ["curl", "-fsS", "--max-time", "25"]
        try:
            if state["mode"] == "tor":
                socks = f"127.0.0.1:{core.TOR_SOCKS_PORT}"
                answer = run(*base, "--socks5-hostname", socks, "https://check.torproject.org/api/ip", timeout=30)
                return {"ip": json.loads(answer)["IP"], "country": ""}
            if state["mode"] == "wg" and state["upstream"]:
                source = state["upstream"]["address"]
                answer = run(*base, "--interface", source, "https://1.1.1.1/cdn-cgi/trace", timeout=30)
                fields = dict(line.split("=", 1) for line in answer.splitlines() if "=" in line)
                return {"ip": fields["ip"], "country": fields.get("loc", "")}
        except (RuntimeError, subprocess.TimeoutExpired, ValueError, KeyError) as error:
            log.warning("Проверка выхода: %s", error)
            raise core.ConfigError("Через туннель нет ответа. Подождите минуту и попробуйте ещё раз.")
        raise core.ConfigError("Сначала включите выход.")
