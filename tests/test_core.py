"""Запуск: python3 -m unittest discover tests"""

import base64
import ipaddress
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../veil-vpn/hooks/image/app"))
sys.dont_write_bytecode = True
import core  # noqa: E402

KEY = base64.b64encode(b"k" * 32).decode()
CONF = f"""\ufeff[Interface]
PrivateKey = {KEY}   # комментарий
Address = 10.64.1.2/32, fc00::2/128
DNS = 10.64.0.1, corp.example
PostUp = rm -rf /

[Peer]
PublicKey = {KEY}
AllowedIPs = 0.0.0.0/0
AllowedIPs = ::/0
Endpoint = nl1.example.com:51820
"""


def chain(rules, name):
    return re.search(rf"chain {name} \{{(.*?)\n  \}}", rules, re.S).group(1)


FIREWALLS = {
    "off": core.render_firewall("off"),
    "wg": core.render_firewall("wg", endpoint=("203.0.113.5", 51820), dns="10.64.0.1"),
    "tor": core.render_firewall("tor", tor_uid=100),
}


class Upstream(unittest.TestCase):
    def test_typical(self):
        up = core.parse_upstream(CONF)
        self.assertEqual((up["host"], up["port"], up["address"], up["dns"]), ("nl1.example.com", 51820, "10.64.1.2", "10.64.0.1"))
        self.assertNotIn("rm -rf", core.render_upstream_conf(up, "203.0.113.5"))

    def test_split_default_route(self):
        core.parse_upstream(CONF.replace("0.0.0.0/0", "0.0.0.0/1, 128.0.0.0/1"))

    def test_rejected(self):
        bad = {
            "пусто": "",
            "мусор": "hello",
            "amnezia": CONF.replace("DNS", "Jc = 4\nDNS"),
            "не весь трафик": CONF.replace("0.0.0.0/0", "10.0.0.0/8"),
            "ipv6 endpoint": CONF.replace("nl1.example.com", "[2001:db8::1]"),
            "порт": CONF.replace("51820", "99999"),
            "инъекция": CONF.replace("nl1.example.com", "x; accept"),
            "ключ": CONF.replace(KEY, "abc"),
            "наша сеть": CONF.replace("10.64.1.2", "10.86.0.9"),
            "два peer": CONF + "[Peer]\nPublicKey = x\n",
            "mtu": CONF.replace("DNS", "MTU = ²\nDNS"),
        }
        for name, text in bad.items():
            with self.subTest(name), self.assertRaises(core.ConfigError):
                core.parse_upstream(text)


class Firewall(unittest.TestCase):
    def test_default_drop_everywhere(self):
        for mode, rules in FIREWALLS.items():
            for name in ("input", "forward", "output"):
                with self.subTest(mode=mode, chain=name):
                    self.assertIn("policy drop;", chain(rules, name))

    def test_devices_never_forwarded_to_provider(self):
        for mode, rules in FIREWALLS.items():
            with self.subTest(mode):
                self.assertNotIn("eth0", chain(rules, "forward"))
                self.assertNotIn("eth0", chain(rules, "postrouting"))

    def test_forward_is_empty_without_wg_exit(self):
        for mode in ("off", "tor"):
            self.assertNotIn("accept", chain(FIREWALLS[mode], "forward"))

    def test_dns_captured(self):
        for proto in ("udp", "tcp"):
            self.assertIn(f"{proto} dport 53 dnat ip to 10.64.0.1", chain(FIREWALLS["wg"], "prerouting"))
            self.assertIn(f"{proto} dport 53 redirect to :5353", chain(FIREWALLS["tor"], "prerouting"))

    def test_tor_rejects_udp_at_once(self):
        self.assertIn("udp reject", chain(FIREWALLS["tor"], "early"))
        self.assertNotIn("reject", chain(FIREWALLS["wg"], "early"))

    def test_provider_dns_closed_unless_needed(self):
        for rules in FIREWALLS.values():
            self.assertNotIn("dport 53", chain(rules, "output"))

    def test_only_own_table_replaced(self):
        for rules in FIREWALLS.values():
            self.assertNotIn("flush ruleset", rules)


class Clients(unittest.TestCase):
    client = {"index": 2, "private_key": KEY, "preshared_key": KEY, "public_key": KEY, "allow_lan": True}

    def test_lan_mode_covers_exactly_the_internet(self):
        nets = [ipaddress.ip_network(n) for n in core.client_allowed_ips(True) if ":" not in n]
        inside = lambda ip: any(ipaddress.ip_address(ip) in n for n in nets)
        for ip in ("1.1.1.1", "9.255.255.255", "11.0.0.1", "172.15.0.1", "172.32.0.1", "192.167.1.1", "198.18.0.1", "223.255.255.255", core.SERVER_IP):
            self.assertTrue(inside(ip), ip)
        for ip in ("192.168.1.50", "10.0.0.5", "172.16.0.1", "169.254.1.1", "224.0.0.251"):
            self.assertFalse(inside(ip), ip)

    def test_ipv6_never_bypasses(self):
        self.assertIn("::/0", core.client_allowed_ips(False))
        self.assertIn("2000::/3", core.client_allowed_ips(True))

    def test_index_reused_and_limited(self):
        self.assertEqual(core.next_client_index([{"index": 2}, {"index": 4}]), 3)
        with self.assertRaises(core.ConfigError):
            core.next_client_index([{"index": i} for i in range(2, 255)])


class Bridges(unittest.TestCase):
    good = "obfs4 192.0.2.3:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=abc/+x iat-mode=0"

    def test_parse(self):
        self.assertEqual(core.parse_bridges(f"Bridge {self.good}\n\n"), [self.good])
        self.assertIn(f"Bridge {self.good}\n", core.render_torrc([self.good], "/usr/bin/lyrebird"))

    def test_rejects_other_text(self):
        for text in ("ControlPort 9051", "exec /bin/sh", self.good + " x"):
            with self.assertRaises(core.ConfigError):
                core.parse_bridges(text)


if __name__ == "__main__":
    unittest.main()
