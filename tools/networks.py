"""Regenerate the bundled directory from netsplit.de, caching snapshots in target/."""
from html import unescape
import json
from pathlib import Path
import re
import time
from urllib.parse import quote
from urllib.error import HTTPError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / "target" / "netsplit"
SOURCE = "https://netsplit.de/"
# The crawler's connection list omits these network-published TLS ports.
EXTRA_TLS = {
    "Chatzona": "ircs://irc.chatzona.org:6697",  # https://www.chatzona.org/chat/irc/
    "DALnet": "ircs://irc.dal.net:6697",  # https://docs.dal.net/docs/newbie.html
    "EsperNet": "ircs://irc.esper.net:6697",  # https://www.esper.net/
    "EuropNet": "ircs://irc.europnet.org:6697",  # https://www.europnet.org/en/menu-irc-en.html
    "GameSurge": "ircs://irc.gamesurge.net:6697",  # https://gsweb.gamesurge.net/servers/
    "IRCHighWay": "ircs://irc.irchighway.net:6697",  # https://irchighway.net/forum/Help-and-Support/523-can-t-connect-ssl-handshake-timed-out
    "KampungChat": "ircs://irc.kampungchat.org:6697",  # https://www.kampungchat.org/faq/connect/
    "Rizon": "ircs://irc.rizon.net:6697",  # https://rizon.net/info/access
    "Snoonet": "ircs://irc.snoonet.org:6697",  # https://snoonet.org/ircservers/
    "synIRC": "ircs://irc.synirc.net:6697",  # https://www.synirc.net/chat
    "VirtuaLife": "ircs://irc.virtualife.com.br:6697",  # https://virtualife.com.br/
}
last_request = 0


def fetch(path):
    global last_request
    cached = CACHE / (quote(path, safe="") + ".html")
    if cached.is_file():
        return cached.read_text(encoding="utf8")
    # Match the site's published crawl delay, including between retries.
    time.sleep(max(0, 10.1 - (time.monotonic() - last_request)))
    last_request = time.monotonic()
    print("Fetching", path, flush=True)
    req = Request(SOURCE + path, headers={"User-Agent": "rustik/0.1 IRC client directory generator"})
    with urlopen(req, timeout=30) as response:
        html = response.read().decode("utf8")
    if "</html>" not in html.lower():
        raise ValueError("Incomplete response for " + path)
    cached.write_text(html, encoding="utf8")
    return html


def endpoints(html):
    table = html.split("server names used to connect</h2>", 1)[-1].split("</table>", 1)[0]
    entries = []
    for row in re.findall(r"<tr>(.*?)</tr>", table, re.S):
        fields = [unescape(re.sub("<[^>]+>", "", cell)).strip()
                  for cell in re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)]
        if len(fields) != 4:
            continue
        host, port, ssl, main = fields
        if ssl not in ("on", "off") or not port.isdecimal() or not 0 < int(port) <= 65535:
            continue
        if not re.fullmatch(r"[A-Za-z0-9.-]+", host):
            continue
        scheme = "ircs" if ssl == "on" else "irc"
        entries.append((ssl != "on", main != "yes", f"{scheme}://{host}:{port}"))
    return list(dict.fromkeys(url for _, _, url in sorted(entries)))


def main():
    CACHE.mkdir(parents=True, exist_ok=True)
    directory = fetch("networks/")
    active = {unescape(name) for name in re.findall(
        r'class="(?:competitor|maverick)" href="/networks/[^"]+/"[^>]*>([^<]+)</a>', directory)}
    ranked = [unescape(name) for name in re.findall(
        r'href="/networks/[^"]+/" title="[^"]+ IRC Network">([^<]+)</a>', fetch("networks/top100.php"))]
    names = [name for name in ranked if name in active]
    if len(names) < 40 or "Libera.Chat" not in names:
        raise ValueError("Check netsplit.de directory format")
    networks = {}
    for name in names:
        try:
            urls = endpoints(fetch("servers/?net=" + quote(name, safe="")))
        except HTTPError as error:
            if error.code != 404:
                raise
            print("Missing listing for", name)
            continue
        if not urls:
            print("No endpoints for", name)
            continue
        if name in EXTRA_TLS and EXTRA_TLS[name] not in urls:
            urls.insert(0, EXTRA_TLS[name])
        networks[name] = urls
        if len(networks) == 40:
            break
    if len(networks) < 40 or "Libera.Chat" not in networks:
        raise ValueError("Incomplete directory")
    (ROOT / "servers.json").write_text(
        json.dumps(networks, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf8")


if __name__ == "__main__":
    main()
