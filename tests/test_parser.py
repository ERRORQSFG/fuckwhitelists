import json
import os
import signal
import subprocess
import sys
import time
from unittest import mock

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import parser  # noqa: E402


VLESS_REALITY = ("vless://3f2a9c1b-uuid@example.com:443?security=reality&sni=gosuslugi.ru"
                 "&fp=chrome&pbk=pubkey123&sid=abc123&type=tcp&flow=xtls-rprx-vision#Old")
TROJAN = "trojan://pass123@example.org:8443?sni=esia.gosuslugi.ru#TrojanNode"


class TestParseNodeUri:
    def test_valid_vless_reality(self):
        node = parser.parse_node_uri(VLESS_REALITY)
        assert node is not None
        assert node.scheme == "vless"
        assert node.hostname == "example.com"
        assert node.port == 443
        assert node.username == "3f2a9c1b-uuid"
        assert node.query["security"] == "reality"
        assert node.query["pbk"] == "pubkey123"
        assert node.query["flow"] == "xtls-rprx-vision"

    def test_valid_trojan(self):
        node = parser.parse_node_uri(TROJAN)
        assert node is not None
        assert node.scheme == "trojan"
        assert node.hostname == "example.org"
        assert node.port == 8443
        assert node.username == "pass123"

    def test_missing_hostname(self):
        assert parser.parse_node_uri("vless:///443?sni=x") is None
        assert parser.parse_node_uri("vless://:443@?sni=x") is None

    def test_missing_username(self):
        assert parser.parse_node_uri("vless://example.com:443?sni=x") is None

    def test_non_vless_scheme(self):
        assert parser.parse_node_uri("ss://base64@example.com:443#x") is None
        assert parser.parse_node_uri("https://example.com") is None

    def test_amp_unescaping(self):
        node = parser.parse_node_uri(
            "vless://id@example.com:443?security=reality&amp;sni=a.b#c")
        assert node is not None
        assert node.query["security"] == "reality"
        assert node.query["sni"] == "a.b"

    def test_empty_input(self):
        assert parser.parse_node_uri("") is None
        assert parser.parse_node_uri(None) is None


class TestParseUriToXrayOutbound:
    def test_vless_reality_outbound(self):
        out = parser.parse_uri_to_xray_outbound(VLESS_REALITY)
        assert out["protocol"] == "vless"
        vnext = out["settings"]["vnext"][0]
        assert vnext["address"] == "example.com"
        assert vnext["port"] == 443
        assert vnext["users"][0]["id"] == "3f2a9c1b-uuid"
        stream = out["streamSettings"]
        assert stream["security"] == "reality"
        assert stream["realitySettings"]["serverName"] == "gosuslugi.ru"
        assert stream["realitySettings"]["publicKey"] == "pubkey123"

    def test_trojan_outbound(self):
        out = parser.parse_uri_to_xray_outbound(TROJAN)
        assert out["protocol"] == "trojan"
        server = out["settings"]["servers"][0]
        assert server["address"] == "example.org"
        assert server["port"] == 8443
        assert server["password"] == "pass123"

    def test_invalid_returns_none(self):
        assert parser.parse_uri_to_xray_outbound("ss://x@h:1") is None
        assert parser.parse_uri_to_xray_outbound("vless://h:1") is None


class TestSniLabel:
    ALLOWED = {"gosuslugi.ru": "Gosuslugi", "esia.gosuslugi.ru": "Gosuslugi Authorization"}

    def test_exact(self):
        assert parser.sni_label("gosuslugi.ru", self.ALLOWED) == "Gosuslugi"
        assert parser.sni_label("esia.gosuslugi.ru", self.ALLOWED) == "Gosuslugi Authorization"

    def test_suffix(self):
        assert parser.sni_label("pos.gosuslugi.ru", self.ALLOWED) == "Gosuslugi"
        assert parser.sni_label("a.b.gosuslugi.ru", self.ALLOWED) == "Gosuslugi"

    def test_no_match_other(self):
        assert parser.sni_label("example.com", self.ALLOWED) == "Other"
        assert parser.sni_label("", self.ALLOWED) == "Other"


class TestSortResults:
    def test_sorted_by_node_name(self):
        results = [
            "vless://id@h1:443?x=1#Zeta",
            "vless://id@h2:443?x=1#alpha",
            "vless://id@h3:443?x=1#Мидл",
        ]
        sorted_results = parser.sort_results(results)
        names = [r.split("#")[-1] for r in sorted_results]
        assert names == sorted(names)
        assert sorted_results == sorted(results, key=lambda u: (u.split("#")[-1], u))

    def test_stable_and_deterministic(self):
        results = ["vless://id@a:1#Same", "vless://id@b:2#Same"]
        assert parser.sort_results(results) == parser.sort_results(list(reversed(results)))

    def test_empty(self):
        assert parser.sort_results([]) == []


class TestGenerateHtml:
    def test_contains_count_and_url(self):
        html = parser.generate_html(["vless://id@h:443#n1", "vless://id@h:443#n2"])
        assert "Серверов в подписке: 2" in html
        assert "https://raw.githubusercontent.com/ERRORQSFG/fuckwhitelists/main/result.txt" in html

    def test_custom_url(self):
        html = parser.generate_html([], sub_url="https://example.com/result.txt")
        assert "Серверов в подписке: 0" in html
        assert "https://example.com/result.txt" in html


class TestStopProcess:
    def test_terminates_long_running_process(self):
        proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        assert proc.poll() is None
        parser.stop_process(proc)
        assert proc.poll() is not None

    def test_kill_fallback_when_terminate_ignored(self):
        # Процесс, игнорирующий SIGTERM: должен быть добит через kill()
        proc = subprocess.Popen(
            [sys.executable, "-c",
             "import signal, time\n"
             "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
             "time.sleep(60)"])
        assert proc.poll() is None
        parser.stop_process(proc)
        assert proc.poll() is not None

    def test_none_is_noop(self):
        parser.stop_process(None)


class TestCheckWorkerCleanup:
    def test_check_worker_returns_none_when_tcp_precheck_fails(self, monkeypatch):
        # Хост резолвится, TCP не открывается — до xray дело не доходит
        monkeypatch.setattr(parser.socket, "gethostbyname", mock.Mock(return_value="127.0.0.1"))
        monkeypatch.setattr(parser.socket, "create_connection",
                            mock.Mock(side_effect=OSError("refused")))
        assert parser.check_worker("vless://id@127.0.0.1:443?sni=x#n", "src", "lbl") is None

    def test_temp_config_removed_when_socks_never_opens(self, monkeypatch):
        watched = []

        proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])

        def fake_popen(cmd, **kwargs):
            watched.append(cmd[2])
            return proc

        monkeypatch.setattr(parser.subprocess, "Popen", fake_popen)
        # Pre-check TCP должен пройти, иначе до xray не дойдём
        monkeypatch.setattr(parser.socket, "gethostbyname", mock.Mock(return_value="127.0.0.1"))
        monkeypatch.setattr(parser.socket, "create_connection", mock.MagicMock())
        # wait_for_socks вернёт False — процесс будет остановлен, конфиг удалён в finally
        monkeypatch.setattr(parser, "wait_for_socks", mock.Mock(return_value=False))
        monkeypatch.setattr(parser, "allocate_local_port", mock.Mock(return_value=45678))

        result = parser.check_worker(
            "vless://id@127.0.0.1:443?sni=x#n", "src", "lbl")
        assert result is None
        parser.stop_process(proc)
        assert os.path.exists(watched[0]) is False, "temp config must be removed"

    def test_run_xray_test_cleans_up_when_request_fails(self, monkeypatch):
        proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
        watched = []

        def fake_popen(cmd, **kwargs):
            watched.append(cmd[2])
            return proc

        monkeypatch.setattr(parser.subprocess, "Popen", fake_popen)
        monkeypatch.setattr(parser, "wait_for_socks", mock.Mock(return_value=True))
        monkeypatch.setattr(parser, "allocate_local_port", mock.Mock(return_value=45679))
        monkeypatch.setattr(parser.reqs, "get",
                            mock.Mock(side_effect=parser.reqs.RequestException("boom")))

        node = parser.parse_node_uri("vless://id@127.0.0.1:443?sni=x#n")
        result = parser.run_xray_test(node, "src", "lbl", "127.0.0.1")
        assert result is None
        parser.stop_process(proc)
        assert os.path.exists(watched[0]) is False, "temp config must be removed"
