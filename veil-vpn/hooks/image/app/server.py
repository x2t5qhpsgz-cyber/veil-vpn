"""Веб-интерфейс и API. Настройки хранятся в /data/state.json."""

import copy
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import signal
import threading
import time
from http.cookies import CookieError, SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import core
import engine as system

log = logging.getLogger("veil")
HERE = os.path.dirname(os.path.abspath(__file__))
COOKIE = "veil_session"
COOKIE_AGE = 180 * 24 * 3600


class Store:
    def __init__(self, path):
        self._path = path
        self._lock = threading.RLock()
        if os.path.exists(path):
            with open(path) as file:
                self._data = json.load(file)
        else:
            private, public = system.generate_keys()
            self._data = {
                "server": {"private_key": private, "public_key": public},
                "session_secret": secrets.token_hex(32),
                "endpoint_host": "",
                "mode": "off",
                "upstream": None,
                "bridges": [],
                "clients": [],
            }
            self._save(self._data)

    def get(self):
        with self._lock:
            return copy.deepcopy(self._data)

    def update(self, change):
        """change(data) правит копию; при ошибке на диске и в памяти всё остаётся как было."""
        with self._lock:
            data = copy.deepcopy(self._data)
            result = change(data)
            self._save(data)
            self._data = data
            return result

    def _save(self, data):
        temp = f"{self._path}.tmp"
        with open(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as file:
            json.dump(data, file, ensure_ascii=False, indent=2)
            file.flush()
            os.fsync(file.fileno())
        os.replace(temp, self._path)


class App:
    def __init__(self, store, engine, password, default_host):
        self.store = store
        self.engine = engine
        self.default_host = default_host
        self._password = password
        self._login_lock = threading.Lock()

    # --- вход -----------------------------------------------------------

    def _token(self):
        # Зависит и от пароля: после его смены старые сеансы перестают действовать
        key = self.store.get()["session_secret"] + self._password
        return hmac.new(key.encode(), b"session", hashlib.sha256).hexdigest()

    def login(self, password):
        with self._login_lock:  # по одной попытке за раз
            if hmac.compare_digest(password.encode(), self._password.encode()):
                return self._token()
            time.sleep(1)
        raise core.ConfigError("Неверный пароль.")

    def is_logged_in(self, token):
        return hmac.compare_digest(token.encode(), self._token().encode())

    # --- данные для интерфейса ------------------------------------------

    def endpoint_host(self, state):
        return state["endpoint_host"] or self.default_host

    def view(self):
        state, status = self.store.get(), self.engine.status()
        upstream = state["upstream"]
        return {
            "mode": state["mode"],
            "phase": status["phase"],
            "detail": status["detail"],
            "endpoint_host": self.endpoint_host(state),
            "port": core.LISTEN_PORT,
            # Ключи наружу не отдаём
            "upstream": {"host": upstream["host"], "port": upstream["port"]} if upstream else None,
            "bridges": state["bridges"],
            "clients": [
                {
                    "id": client["id"],
                    "name": client["name"],
                    "allow_lan": client["allow_lan"],
                    **status["clients"].get(client["public_key"], {"age": None, "received": 0, "sent": 0}),
                }
                for client in state["clients"]
            ],
        }

    # --- действия -------------------------------------------------------

    def set_mode(self, body):
        mode = body.get("mode")
        if mode not in ("off", "tor", "wg"):
            raise core.ConfigError("Неизвестный режим.")

        def change(data):
            if mode == "wg" and not data["upstream"]:
                raise core.ConfigError("Сначала загрузите конфиг VPN-сервера.")
            data["mode"] = mode

        self.store.update(change)
        self.engine.request_apply()

    def set_upstream(self, body):
        upstream = core.parse_upstream(text_field(body, "config"))
        self.store.update(lambda data: data.update(upstream=upstream, mode="wg"))
        self.engine.request_apply()

    def delete_upstream(self):
        def change(data):
            data["upstream"] = None
            if data["mode"] == "wg":
                data["mode"] = "off"
            return data["mode"]

        if self.store.update(change) == "off":
            self.engine.request_apply()

    def set_bridges(self, body):
        bridges = core.parse_bridges(text_field(body, "bridges"))

        def change(data):
            data["bridges"] = bridges
            return data["mode"]

        if self.store.update(change) == "tor":
            self.engine.request_apply()

    def set_settings(self, body):
        host = core.check_host(text_field(body, "endpoint_host"))
        self.store.update(lambda data: data.update(endpoint_host=host))

    def add_client(self, body):
        name = " ".join(text_field(body, "name").split())
        if not 1 <= len(name) <= 40:
            raise core.ConfigError("Введите название устройства, до 40 символов.")
        private, public = system.generate_keys()
        client = {
            "id": secrets.token_hex(8),
            "name": name,
            "private_key": private,
            "public_key": public,
            "preshared_key": system.generate_psk(),
            "allow_lan": bool(body.get("allow_lan")),
        }

        def change(data):
            client["index"] = core.next_client_index(data["clients"])
            data["clients"].append(client)

        self.store.update(change)
        self.engine.sync_clients()
        return {"id": client["id"]}

    def delete_client(self, client_id):
        self.find_client(client_id)
        self.store.update(lambda data: data.update(clients=[c for c in data["clients"] if c["id"] != client_id]))
        self.engine.sync_clients()

    def find_client(self, client_id):
        for client in self.store.get()["clients"]:
            if client["id"] == client_id:
                return client
        raise core.ConfigError("Такого устройства уже нет.")

    def client_conf(self, client_id):
        client, state = self.find_client(client_id), self.store.get()
        return client, core.render_client_conf(client, state["server"]["public_key"], self.endpoint_host(state))


def text_field(body, name):
    value = body.get(name)
    if not isinstance(value, str):
        raise core.ConfigError(f"Нет поля {name}.")
    return value


def make_handler(app):
    with open(os.path.join(HERE, "index.html"), "rb") as file:
        page = file.read()

    class Handler(BaseHTTPRequestHandler):
        server_version = "Veil"
        sys_version = ""
        timeout = 60

        def log_message(self, *args):
            pass  # не храним, кто и когда открывал интерфейс

        def reply(self, code, body=b"", content_type="application/json; charset=utf-8", headers=()):
            if not isinstance(body, bytes):
                body = body.encode() if isinstance(body, str) else json.dumps(body, ensure_ascii=False).encode()
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
                "connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'",
            )
            for name, value in headers:
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)

        def session_ok(self):
            try:
                cookie = SimpleCookie(self.headers.get("Cookie", "")).get(COOKIE)
            except CookieError:
                return False
            return bool(cookie) and app.is_logged_in(cookie.value)

        def read_body(self):
            length = self.headers.get("Content-Length", "0")
            if not length.isdecimal() or int(length) > 65536:
                raise core.ConfigError("Слишком большой запрос.")
            try:
                body = json.loads(self.rfile.read(int(length)) or b"{}")
            except ValueError:
                raise core.ConfigError("Некорректный запрос.")
            if not isinstance(body, dict):
                raise core.ConfigError("Некорректный запрос.")
            return body

        def handle_request(self):
            try:
                self.route(self.command, self.path.split("?", 1)[0])
            except core.ConfigError as error:
                self.reply(400, {"error": str(error)})
            except (BrokenPipeError, ConnectionResetError):
                pass
            except Exception:
                log.exception("%s %s", self.command, self.path)
                self.reply(500, {"error": "Внутренняя ошибка. Подробности в журнале приложения."})

        do_GET = do_POST = do_DELETE = handle_request

        def route(self, method, path):
            if method == "GET" and path == "/":
                return self.reply(200, page, "text/html; charset=utf-8")
            if method == "GET" and path == "/healthz":
                return self.reply(200, {"ok": True})
            # Чужая страница не может добавить этот заголовок без разрешения CORS
            if method != "GET" and self.headers.get("X-Veil") != "1":
                return self.reply(403, {"error": "Запрос отклонён."})
            if method == "POST" and path == "/api/login":
                token = app.login(text_field(self.read_body(), "password"))
                cookie = f"{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict; Max-Age={COOKIE_AGE}"
                return self.reply(200, {"ok": True}, headers=[("Set-Cookie", cookie)])
            if not self.session_ok():
                return self.reply(401, {"error": "Нужно войти."})

            if method == "GET" and path == "/api/state":
                return self.reply(200, app.view())
            client = re.fullmatch(r"/api/clients/([0-9a-f]{16})(/config|/qr)?", path)
            if client:
                client_id, kind = client.groups()
                if method == "DELETE" and not kind:
                    app.delete_client(client_id)
                    return self.reply(200, {"ok": True})
                if method == "GET" and kind == "/config":
                    found, conf = app.client_conf(client_id)
                    disposition = f'attachment; filename="veil-{found["index"]}.conf"'
                    return self.reply(200, conf, "application/octet-stream", [("Content-Disposition", disposition)])
                if method == "GET" and kind == "/qr":
                    return self.reply(200, system.qr_svg(app.client_conf(client_id)[1]), "image/svg+xml")
            if method == "DELETE" and path == "/api/upstream":
                app.delete_upstream()
                return self.reply(200, {"ok": True})
            if method == "POST":
                action = {
                    "/api/mode": app.set_mode,
                    "/api/upstream": app.set_upstream,
                    "/api/bridges": app.set_bridges,
                    "/api/settings": app.set_settings,
                    "/api/clients": app.add_client,
                    "/api/check": lambda body: app.engine.check_exit(),
                }.get(path)
                if action:
                    return self.reply(200, action(self.read_body()) or {"ok": True})
            self.reply(404, {"error": "Не найдено."})

    return Handler


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    password = os.environ.get("VEIL_PASSWORD", "")
    if not password:
        raise SystemExit("VEIL_PASSWORD не задан")
    store = Store("/data/state.json")
    engine = system.Engine(store.get)
    engine.start()
    default_host = os.environ.get("VEIL_LAN_IP") or os.environ.get("VEIL_DEVICE_NAME") or "umbrel.local"
    httpd = ThreadingHTTPServer(("0.0.0.0", core.WEB_PORT), make_handler(App(store, engine, password, default_host)))
    httpd.daemon_threads = True

    def shutdown(*_):
        threading.Thread(target=httpd.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    log.info("Veil запущен")
    httpd.serve_forever()
    engine.stop()


if __name__ == "__main__":
    main()
