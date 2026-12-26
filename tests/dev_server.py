"""Интерфейс без настоящей сети, чтобы смотреть его на любом компьютере.

python3 tests/dev_server.py  ->  http://localhost:8099, пароль dev
"""

import base64
import os
import sys
import tempfile
import time
from http.server import ThreadingHTTPServer

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../veil-vpn/hooks/image/app"))
import engine  # noqa: E402
import server  # noqa: E402


def key():
    return base64.b64encode(os.urandom(32)).decode()


class FakeEngine:
    def __init__(self, get_state):
        self.get_state, self.since = get_state, time.time()

    def request_apply(self):
        self.since = time.time()

    def sync_clients(self):
        pass

    def check_exit(self):
        return {"ip": "203.0.113.7", "country": "NL"}

    def status(self):
        state, passed = self.get_state(), time.time() - self.since
        clients = {c["public_key"]: {"age": 12, "received": 52428800, "sent": 734003} for c in state["clients"][:1]}
        if state["mode"] == "off":
            return {"phase": "off", "detail": "", "clients": clients}
        if passed < 4:
            return {"phase": "connecting", "detail": f"{int(passed * 25)}%" if state["mode"] == "tor" else "", "clients": clients}
        return {"phase": "protected", "detail": "", "clients": clients}


engine.generate_keys = lambda: (key(), key())
engine.generate_psk = key
engine.qr_svg = lambda text: '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><path d="M1 1h3v3H1zM6 1h3v3H6zM1 6h3v3H1z"/></svg>'

if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        store = server.Store(os.path.join(folder, "state.json"))
        app = server.App(store, FakeEngine(store.get), "dev", "umbrel.local")
        ThreadingHTTPServer(("127.0.0.1", 8099), server.make_handler(app)).serve_forever()
