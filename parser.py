"""FWL subscription parser: собирает vless/trojan ссылки из subs.txt,
проверяет их через локальный xray и публикует result.txt + index.html.
"""

import json
import logging
import os
import random
import re
import socket
import subprocess
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Optional
from urllib.parse import parse_qs, unquote, urlparse, urlunparse

import requests as reqs
import urllib3

log = logging.getLogger(__name__)

# Настройки для GitHub (замени на свои)
GH_USER = "ERRORQSFG"
GH_REPO = "fuckwhitelists"

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

XRAY_PATH = "./xray"
XRAY_DOWNLOAD_URL = "https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-64.zip"
TEST_URL = "http://clients3.google.com/generate_204"
TIMEOUT_CHECK = 5
THREADS = 50
TCP_TIMEOUT = 0.8
XRAY_START_ATTEMPTS = 3
SOCKS_WAIT_TIMEOUT = 3.0
SOCKS_POLL_INTERVAL = 0.1

NODE_URI_RE = re.compile(r'(?:vless|trojan)://[^\s#\"\'<>^]+(?:#[^\s\"\'<>]*)?')


def ensure_xray():
    if os.path.exists(XRAY_PATH):
        return
    log.info("📥 Скачиваю Xray для Linux...")
    r = reqs.get(XRAY_DOWNLOAD_URL, timeout=15)
    r.raise_for_status()
    with open("xray.zip", "wb") as f:
        f.write(r.content)
    with zipfile.ZipFile("xray.zip", "r") as zip_ref:
        zip_ref.extract("xray", path=".")
    os.chmod(XRAY_PATH, 0o755)
    os.remove("xray.zip")


class GeoLookup:
    """Кэширует geo-lookup по IP. При rate limit (429) или ошибке возвращает
    ('UN', флаг) и предупреждает о лимите один раз за запуск, а не на каждый узел."""

    def __init__(self):
        self._cache = {}
        self._rate_limit_logged = False

    def reset(self):
        self._cache.clear()
        self._rate_limit_logged = False

    def lookup(self, ip):
        if ip in self._cache:
            return self._cache[ip]
        result = ("UN", "🏳️")
        try:
            r = reqs.get(f"https://ipapi.co/{ip}/json/", timeout=3)
            if r.status_code == 429:
                if not self._rate_limit_logged:
                    log.warning("🌐 Geo API rate limit (429) — узлы без кэша получат метку UN")
                    self._rate_limit_logged = True
            else:
                r.raise_for_status()
                code = str(r.json().get("country_code") or "UN").upper()
                result = (code, "".join(chr(127397 + ord(c)) for c in code))
        except (reqs.RequestException, ValueError, OSError) as e:
            log.debug("Geo lookup не удался для %s: %s", ip, e)
        self._cache[ip] = result
        return result


GEO = GeoLookup()


@dataclass(frozen=True)
class ParsedNode:
    scheme: str
    hostname: str
    port: int
    username: str
    query: dict
    uri: str  # почищенная ссылка: без &amp; и мусора после кавычек/слешей

    @property
    def sni(self) -> str:
        return (self.query.get("sni") or self.hostname).lower()


def parse_node_uri(raw_uri) -> Optional[ParsedNode]:
    """Единая точка разбора ссылки узла: чистка мусора, валидация схемы,
    hostname и username. Возвращает None для всего, что не годится в тест."""
    if not raw_uri:
        return None
    cleaned = raw_uri.strip().split("\\")[0].split('"')[0].split("'")[0]
    if "&amp;" in cleaned:
        cleaned = cleaned.replace("&amp;", "&")
    try:
        parsed = urlparse(cleaned)
        scheme = parsed.scheme.lower()
        if scheme not in ("vless", "trojan"):
            return None
        if not parsed.hostname or not parsed.username:
            return None
        port = int(parsed.port or 443)
        query = {k: unquote(v[0]) for k, v in parse_qs(parsed.query).items()}
    except ValueError:
        return None
    return ParsedNode(scheme=scheme, hostname=parsed.hostname, port=port,
                      username=parsed.username, query=query, uri=cleaned)


def build_xray_outbound(node: ParsedNode) -> dict:
    query = node.query
    stream = {"network": query.get("type", "tcp"), "security": query.get("security", "none")}
    if node.scheme == "vless":
        settings = {"vnext": [{"address": node.hostname, "port": node.port,
                               "users": [{"id": node.username, "encryption": "none",
                                          "flow": query.get("flow", "")}]}]}
    else:  # trojan
        settings = {"servers": [{"address": node.hostname, "port": node.port,
                                 "password": node.username}]}
    if stream["security"] == "reality":
        stream["realitySettings"] = {"show": False, "fingerprint": query.get("fp", "chrome"),
                                     "serverName": query.get("sni", ""),
                                     "publicKey": query.get("pbk", ""),
                                     "shortId": query.get("sid", ""), "spiderX": ""}
    return {"protocol": node.scheme, "settings": settings, "streamSettings": stream}


def parse_uri_to_xray_outbound(uri) -> Optional[dict]:
    node = parse_node_uri(uri)
    return build_xray_outbound(node) if node else None


def load_sni_whitelist(path="whitelist/sni.txt"):
    allowed = {}
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                if ":" in line:
                    k, v = line.strip().split(":", 1)
                    allowed[k.strip().lower()] = v.strip()
    return allowed


def sni_label(sni, allowed_snis):
    # Точное совпадение, затем суффикс; всё остальное помечаем Other, но НЕ удаляем
    label = allowed_snis.get(sni) or next(
        (v for k, v in allowed_snis.items() if sni.endswith(k)), None)
    return label or "Other"


def allocate_local_port():
    # ОС сама выдаёт свободный порт: биндим на :0, закрываем и отдаём xray
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_for_socks(port, timeout=SOCKS_WAIT_TIMEOUT, interval=SOCKS_POLL_INTERVAL):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=interval):
                return True
        except OSError:
            time.sleep(interval)
    return False


def stop_process(process):
    if process is None:
        return
    process.terminate()
    try:
        process.wait(timeout=3)
    except subprocess.SubprocessError:
        process.kill()
        try:
            process.wait(timeout=3)
        except subprocess.SubprocessError:
            log.error("🧟 Не удалось завершить процесс xray (pid=%s)", process.pid)


def write_xray_config(config_name, outbound, port):
    with open(config_name, "w") as f:
        json.dump({"log": {"loglevel": "none"},
                   "inbounds": [{"port": port, "protocol": "socks"}],
                   "outbounds": [outbound]}, f)


def cleanup_xray(process, config_name):
    stop_process(process)
    try:
        os.remove(config_name)
    except OSError as e:
        log.debug("Не удалось удалить временный конфиг %s: %s", config_name, e)


def run_xray_test(node: ParsedNode, source_name, sni_label_str, entry_ip):
    config_name = f"temp_{random.getrandbits(32)}.json"
    process = None
    try:
        for _ in range(XRAY_START_ATTEMPTS):
            l_port = allocate_local_port()
            write_xray_config(config_name, build_xray_outbound(node), l_port)
            try:
                process = subprocess.Popen([XRAY_PATH, "-c", config_name],
                                           stdout=subprocess.DEVNULL,
                                           stderr=subprocess.DEVNULL)
            except OSError as e:
                log.error("🚫 Не удалось запустить xray: %s", e)
                return None
            if wait_for_socks(l_port):
                break
            log.warning("🔁 xray не открыл SOCKS на порту %d — пробую другой порт", l_port)
            stop_process(process)
            process = None
        else:
            log.warning("🚫 xray не запустился после %d попыток", XRAY_START_ATTEMPTS)
            return None

        proxies = {"http": f"socks5h://127.0.0.1:{l_port}",
                   "https": f"socks5h://127.0.0.1:{l_port}"}
        try:
            r = reqs.get(TEST_URL, proxies=proxies, timeout=TIMEOUT_CHECK)
            if r.status_code not in (200, 204):
                return None
            e_code, e_flag = GEO.lookup(entry_ip)
            exit_ip = reqs.get("https://api.ipify.org", proxies=proxies, timeout=3).text
            ex_code, ex_flag = GEO.lookup(exit_ip)
        except reqs.RequestException as e:
            log.debug("Проверка узла %s не прошла: %s", node.hostname, e)
            return None

        geo_str = f"{e_flag} {e_code}-{ex_flag} {ex_code}" if e_code != ex_code else f"{ex_flag} {ex_code}"
        new_name = f"FWL • {geo_str} • {sni_label_str} • {source_name}"
        p = urlparse(node.uri)
        return urlunparse(list(p)[:5] + [new_name])
    finally:
        cleanup_xray(process, config_name)


def check_worker(raw_config, source_name, sni_label_str):
    node = parse_node_uri(raw_config)
    if node is None:
        return None
    try:
        entry_ip = socket.gethostbyname(node.hostname)
    except (socket.gaierror, OSError):
        entry_ip = node.hostname
    try:
        with socket.create_connection((entry_ip, node.port), timeout=TCP_TIMEOUT):
            pass
    except OSError as e:
        log.debug("TCP pre-check не прошёл для %s: %s", node.hostname, e)
        return None
    return run_xray_test(node, source_name, sni_label_str, entry_ip)


def node_name(result_uri):
    return urlparse(result_uri).fragment


def sort_results(results):
    # Детерминированный порядок вывода: по итоговому имени узла, при равенстве — по ссылке
    return sorted(results, key=lambda uri: (node_name(uri), uri))


def generate_html(results, sub_url=None):
    if sub_url is None:
        sub_url = f"https://raw.githubusercontent.com/{GH_USER}/{GH_REPO}/main/result.txt"
    return f"""
<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>VLESS Subs</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <style>
        body {{ background: #0f172a; color: white; min-height: 100vh; display: flex; align-items: center; justify-content: center; font-family: sans-serif; }}
        .glass {{ background: rgba(255, 255, 255, 0.05); backdrop-filter: blur(10px); border: 1px solid rgba(255, 255, 255, 0.1); border-radius: 24px; }}
    </style>
</head>
<body>
    <div class="glass p-8 m-4 max-w-lg w-full shadow-2xl">
        <h1 class="text-2xl font-bold mb-2">FuckWhiteLists</h1>
        <h1 class="text-2xl font-bold mb-2">Просьба использовать подписку ТОЛЬКО при ограничениях интернета (при белых списках)!</h1>
        <p class="text-blue-400 text-sm mb-6">Серверов в подписке: {len(results)}</p>
        <div class="bg-black/30 p-4 rounded-xl border border-white/5 mb-6">
            <p class="text-gray-400 text-xs uppercase mb-2">URL подписки</p>
            <div class="truncate font-mono text-blue-300 text-xs mb-4" id="sub-url">{sub_url}</div>
            <button onclick="copyToClipboard()" class="w-full bg-blue-600 hover:bg-blue-500 py-3 rounded-xl font-bold transition-all active:scale-95">Скопировать ссылку</button>
        </div>
        <div id="toast" class="fixed bottom-10 left-1/2 -translate-x-1/2 px-6 py-3 rounded-2xl opacity-0 transition-opacity duration-300 pointer-events-none text-white shadow-2xl"></div>
    </div>
    <script>
        function showToast(msg, isError = false) {{
            const toast = document.getElementById('toast');
            toast.innerText = msg;
            toast.style.background = isError ? '#ef4444' : '#22c55e';
            toast.classList.add('opacity-100');
            setTimeout(() => {{ toast.classList.remove('opacity-100'); }}, 3000);
        }}
        async function copyToClipboard() {{
            const url = "{sub_url}";
            try {{
                await navigator.clipboard.writeText(url);
                showToast("✅ Скопировано!");
            }} catch (err) {{
                const isTG = /Telegram/i.test(navigator.userAgent);
                if (isTG) {{
                    showToast("❌ Браузер Telegram блокирует копирование. Открой в Chrome/Safari", true);
                }} else {{
                    showToast("❌ Ошибка копирования", true);
                }}
            }}
        }}
    </script>
</body>
</html>
"""


def fetch_all_raw():
    all_raw = []
    if not os.path.exists("subs.txt"):
        return all_raw
    with open("subs.txt", "r", encoding="utf-8") as f:
        sources = []
        for line in f:
            if "|" in line:
                parts = line.strip().split("|")
                sources.append((parts[0], parts[1]))

    for link, name in sources:
        try:
            r = reqs.get(link.strip(), timeout=15, verify=False)
            if r.status_code == 200:
                found = re.findall(NODE_URI_RE, r.text)
                all_raw.extend((node, name) for node in found)
        except reqs.RequestException as e:
            log.error("❌ Ошибка загрузки %s: %s", name, e)
    return all_raw


def build_tasks(all_raw, allowed_snis):
    tasks = []
    seen = set()
    for raw, s_name in all_raw:
        node = parse_node_uri(raw)
        if node is None or node.uri in seen:
            continue
        seen.add(node.uri)
        tasks.append((node.uri, s_name, sni_label(node.sni, allowed_snis)))
    return tasks


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    ensure_xray()
    allowed_snis = load_sni_whitelist()
    GEO.reset()

    log.info("📥 Сбор данных...")
    all_raw = fetch_all_raw()

    log.info("🔎 Найдено %d сырых ссылок. Фильтрация...", len(all_raw))
    tasks = build_tasks(all_raw, allowed_snis)

    log.info("🚀 В тестер уходит: %d нод", len(tasks))
    if not tasks:
        log.warning("‼️ ВНИМАНИЕ: Список задач пуст. Проверь форматы в subs.txt или доступ к ссылкам.")

    results = []
    with ThreadPoolExecutor(max_workers=THREADS) as ex:
        futures = [ex.submit(check_worker, *t) for t in tasks]
        for f in as_completed(futures):
            res = f.result()
            if res:
                results.append(res)
                log.info("✅ Годно: %s", node_name(res))

    results = sort_results(results)
    output = "\n".join(results)
    # result.txt — канонический вывод; sub.txt пишем с тем же содержимым для старых пользователей
    for path in ("result.txt", "sub.txt"):
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(output)

    with open("index.html", "w", encoding="utf-8", newline="\n") as f:
        f.write(generate_html(results))
    log.info("🎉 Все готово!")


if __name__ == "__main__":
    main()
