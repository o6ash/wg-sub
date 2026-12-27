"""Build and publish a ranked egress pool (WireGuard/AmneziaWG + v2get links).

Pipeline (run hourly by wgsub-pool.timer):
  1. collect  - WireGuard topic configs (Telethon) + v2get active configs
  2. probe    - for each candidate: spin sing-box with one outbound + SOCKS5
                inbound, curl a test URL through it, reject if the exit IP is
                the server's own IP or the request fails
  3. rank     - lowest latency first; keep the survivors
  4. publish  - pool.txt (ordered wireguard:// links), pool.json (state),
                pool_meta.json (for the router), git push to o6ash/wg-sub
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import re
import socket
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit, unquote, parse_qsl

from wgsub.parse import Profile, parse_blob

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
STATE_FILE = DATA / "pool.json"
OUT_PLAIN = ROOT / "pool.txt"
OUT_B64 = ROOT / "pool_base64.txt"
OUT_META = ROOT / "pool_meta.json"
OUT_JSON = ROOT / "pool.json"
TEST_URL = "http://api.ipify.org"
TEST_TIMEOUT = 6.0
SERVER_IP_URLS = ("https://api.ipify.org",)

# Cloudflare WARP / proxy egress ranges — a WG config that exits here is just
# WARP again, so those go to the bottom of the pool.
CF_NETS = (
    "104.16.0.0/12", "172.64.0.0/13", "162.159.0.0/16",
    "188.114.96.0/20", "2606:4700::/32",
)

DEFAULT_ENV = "/home/ubuntu/projects/v2get/.env"
WG_GROUP = "v2raycollectorgroup"
WG_TOPIC = 318336          # WireGuard topic id in v2raycollectorgroup
WG_LIMIT = 80              # read at most this many messages in the topic
WG_SINCE_DAYS = 3          # new configs in the topic, last N days
SINGBOX_BIN = "sing-box"
MAX_CANDIDATES = 40
MAX_LINKS = 220            # v2ray links to probe (v2get active pool is ~200)
POOL_KEEP = 16             # how many tested-good configs to publish


@dataclass
class Candidate:
    kind: str                       # wireguard | vless | vmess | trojan | ss
    raw: str                        # original link/URI
    label: str = ""
    source: str = ""
    profile: Profile | None = None  # wireguard only
    key: str = ""


@dataclass
class Result:
    candidate: Candidate
    ok: bool = False
    latency_ms: float = 0.0
    exit_ip: str = ""
    error: str = ""


def is_cloudflare_exit(ip: str) -> bool:
    """True when the exit IP belongs to Cloudflare (i.e. WARP-like egress)."""
    import ipaddress

    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for net in CF_NETS:
        try:
            if addr in ipaddress.ip_network(net):
                return True
        except ValueError:
            continue
    return False


def rank_key(r: "Result") -> tuple:
    """v2ray links first, Cloudflare/WARP exits last, then by latency."""
    v2 = r.candidate.kind != "wireguard"
    cf = is_cloudflare_exit(r.exit_ip)
    return (0 if v2 else 1, 1 if cf else 0, r.latency_ms)


# ---------------------------------------------------------------- utilities


def load_env(path: str = DEFAULT_ENV) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in Path(path).read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def server_ip() -> str:
    """The machine's own public IPv4 (what we must never exit as)."""
    for url in SERVER_IP_URLS:
        try:
            r = subprocess.run(
                ["curl", "-s", "-m", "5", url],
                capture_output=True, text=True, timeout=8,
            )
            ip = r.stdout.strip()
            if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", ip):
                return ip
        except Exception:
            continue
    return ""


def fingerprint(c: Candidate) -> str:
    if c.profile is not None:
        return "wg:" + c.profile.identity()
    return "link:" + hashlib.sha1(c.raw.encode()).hexdigest()[:20]


# ---------------------------------------------------------------- collect


def collect_wg(env: dict[str, str]) -> list[Candidate]:
    """WireGuard/AmneziaWG configs from the Telegram topic (recent only)."""
    import datetime as dt
    from telethon import TelegramClient
    from telethon.sessions import StringSession

    async def _run():
        client = TelegramClient(
            StringSession(env["TELEGRAM_SESSION"]),
            int(env["TELEGRAM_API_ID"]),
            env["TELEGRAM_API_HASH"],
        )
        await client.connect()
        out: list[Candidate] = []
        seen: set[str] = set()
        since = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=WG_SINCE_DAYS)
        try:
            entity = await client.get_entity(WG_GROUP)
            async for msg in client.iter_messages(entity, reply_to=WG_TOPIC, limit=WG_LIMIT):
                if msg.date and msg.date < since:
                    break
                blobs: list[tuple[str, str]] = []
                if msg.message:
                    blobs.append((msg.message, ""))
                if msg.file and msg.file.name:
                    suffix = Path(msg.file.name).suffix.lower()
                    if suffix in {".conf", ".txt", ".ini"}:
                        try:
                            data = await client.download_media(msg, bytes)
                        except Exception:
                            data = None
                        if data:
                            blobs.append((data.decode("utf-8", "replace"), Path(msg.file.name).stem))
                for text, fallback in blobs:
                    for prof in parse_blob(text, fallback):
                        key = prof.identity()
                        if key in seen:
                            continue
                        seen.add(key)
                        out.append(Candidate(kind="wireguard", raw=prof.uri(),
                                             label=prof.name, source="wg-topic",
                                             profile=prof))
            return out
        finally:
            await client.disconnect()

    return asyncio.run(_run())


def collect_v2get(env: dict[str, str]) -> list[Candidate]:
    """Links from v2get's active pool (the freshest tested ones)."""
    out: list[Candidate] = []
    database = Path(env.get("DATA_DIR", "/home/ubuntu/projects/v2get/data")) / "v2get.db"
    if not database.exists():
        return out
    import sqlite3

    con = sqlite3.connect(f"file:{database}?mode=ro", uri=True)
    try:
        rows = con.execute(
            "select protocol, raw, name, source_channel from configs "
            "where active=1 order by last_seen desc limit 200"
        ).fetchall()
    except Exception:
        rows = []
    finally:
        con.close()
    for proto, raw, name, src in rows:
        if not raw or not raw.startswith(("vless://", "vmess://", "trojan://", "ss://", "hysteria2://", "tuic://")):
            continue
        out.append(Candidate(kind=proto, raw=raw, label=name or "", source=src or "v2get"))
    return out


# ---------------------------------------------------------------- sing-box outbound


def link_to_outbound(raw: str, tag: str) -> dict | None:
    """Convert a vless/vmess/trojan/ss URI to a sing-box outbound dict."""
    try:
        u = urlsplit(raw)
        scheme = u.scheme.lower()
        q = dict(parse_qsl(u.query, keep_blank_values=True))
        host = u.hostname or ""
        port = u.port or 0
        if not host or not port:
            return None

        if scheme == "vless":
            ob = {
                "type": "vless", "tag": tag, "server": host, "server_port": port,
                "uuid": unquote(u.username or ""), "packet_encoding": "xudp",
            }
            if q.get("flow"):
                ob["flow"] = q["flow"]
            tls = {}
            snihost = q.get("sni") or q.get("host") or ""
            if q.get("security") in ("tls", "reality"):
                tls["enabled"] = True
                if snihost:
                    tls["server_name"] = snihost
                fp = q.get("fp") or ("chrome" if q.get("security") == "reality" else "")
                if fp:
                    tls["utls"] = {"enabled": True, "fingerprint": fp}
                if q.get("alpn"):
                    tls["alpn"] = q["alpn"].split(",")
                if q.get("security") == "reality" or q.get("pbk"):
                    tls["reality"] = {"enabled": True, "public_key": q.get("pbk", ""), "short_id": q.get("sid", "")}
            if tls:
                ob["tls"] = tls
            if q.get("type") == "ws":
                tr = {"type": "ws", "path": q.get("path", "/")}
                if q.get("host") or snihost:
                    tr["headers"] = {"Host": q.get("host") or snihost}
                ob["transport"] = tr
            elif q.get("type") == "grpc":
                ob["transport"] = {"type": "grpc", "service_name": q.get("serviceName", "")}
            elif q.get("type") in ("http", "h2"):
                ob["transport"] = {"type": "http", "path": q.get("path", "/"), "host": [q.get("host", "")]}
            return ob

        if scheme == "trojan":
            ob = {
                "type": "trojan", "tag": tag, "server": host, "server_port": port,
                "password": unquote(u.username or ""),
            }
            if q.get("sni"):
                ob.setdefault("tls", {})["enabled"] = True
                ob["tls"]["server_name"] = q["sni"]
            if q.get("alpn"):
                ob.setdefault("tls", {})["alpn"] = q["alpn"].split(",")
            if q.get("fp"):
                ob.setdefault("tls", {}).setdefault("utls", {}).update({"enabled": True, "fingerprint": q["fp"]})
            ob.setdefault("tls", {})["enabled"] = True
            if q.get("type") == "ws":
                ob["transport"] = {"type": "ws", "path": q.get("path", "/"), "headers": {"Host": q.get("host", "")}}
            elif q.get("type") == "grpc":
                ob["transport"] = {"type": "grpc", "service_name": q.get("serviceName", "")}
            return ob

        if scheme == "vmess":
            # vmess:// is base64 JSON
            body = raw.split("://", 1)[1].split("#", 1)[0]
            try:
                pad = body + "=" * (-len(body) % 4)
                cfg = json.loads(base64.b64decode(pad).decode("utf-8"))
            except Exception:
                return None
            ob = {
                "type": "vmess", "tag": tag,
                "server": str(cfg.get("add", "")), "server_port": int(cfg.get("port", 0) or 0),
                "uuid": cfg.get("id", ""), "alter_id": int(cfg.get("aid", 0) or 0),
                "security": cfg.get("scy", "auto") or "auto",
            }
            if not ob["server"] or not ob["server_port"] or not ob["uuid"]:
                return None
            if str(cfg.get("tls", "")) in ("tls", "reality"):
                ob["tls"] = {"enabled": True, "server_name": cfg.get("sni", cfg.get("add", ""))}
            if str(cfg.get("net", "")) == "ws":
                ob["transport"] = {"type": "ws", "path": cfg.get("path", "/"), "headers": {"Host": cfg.get("host", "")}}
            elif str(cfg.get("net", "")) == "grpc":
                ob["transport"] = {"type": "grpc", "service_name": cfg.get("path", "")}
            return ob

        if scheme == "ss":
            method, _, password = (u.password or "").partition(":")
            method = unquote(u.username or "") or method
            if not password and not u.password:
                # format ss://base64(method:password)@host:port
                b = u.netloc.split("@")[0]
                try:
                    pad = b + "=" * (-len(b) % 4)
                    dec = base64.b64decode(pad).decode()
                    method, _, password = dec.partition(":")
                except Exception:
                    return None
            else:
                password = unquote(u.password or "")
            if not method or not password:
                return None
            return {"type": "shadowsocks", "tag": tag, "server": host, "server_port": port,
                    "method": method, "password": password}
    except Exception:
        return None
    return None


def wg_to_outbound(prof: Profile, tag: str) -> dict | None:
    """sing-box 1.14+ schema: type wireguard, address, peers[]."""
    p = prof.params
    try:
        peer_pub = p.get("publickey", "")
        if not peer_pub:
            return None
        peer: dict = {
            "address": prof.host,
            "port": prof.port,
            "public_key": peer_pub,
            "allowed_ips": ["0.0.0.0/0", "::/0"],
        }
        if p.get("presharedkey"):
            peer["pre_shared_key"] = p["presharedkey"]
        if p.get("keepalive"):
            peer["persistent_keepalive_interval"] = int(p["keepalive"])
        if p.get("reserved"):
            peer["reserved"] = [int(x) for x in p["reserved"].split(",") if x.strip()]
        ob: dict = {
            "type": "wireguard", "tag": tag,
            "address": [a for a in p.get("address", "").split(",") if a] or ["172.16.0.2/32"],
            "private_key": prof.private,
            "peers": [peer],
        }
        if p.get("mtu"):
            ob["mtu"] = int(p["mtu"])
        # AmneziaWG obfuscation: no schema support in sing-box 1.14 (jc/h1..h4
        # were removed), so leave them out rather than fail validation.
        return ob
    except Exception:
        return None


def candidate_outbound(c: Candidate, tag: str) -> dict | None:
    if c.kind == "wireguard" and c.profile is not None:
        return wg_to_outbound(c.profile, tag)
    return link_to_outbound(c.raw, tag)


# ---------------------------------------------------------------- probe


def probe_one(c: Candidate, base_port: int, own_ip: str) -> Result:
    """Run sing-box with ONE outbound + SOCKS inbound and measure real egress."""
    res = Result(candidate=c)
    ob = candidate_outbound(c, "probe")
    if ob is None:
        res.error = "unsupported"
        return res
    if ob.get("type") == "wireguard":
        cfg = {
            "log": {"level": "error", "timestamp": False},
            "inbounds": [{"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": base_port}],
            "endpoints": [ob],
            "route": {"final": "probe"},
        }
    else:
        cfg = {
            "log": {"level": "error", "timestamp": False},
            "inbounds": [{"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": base_port}],
            "outbounds": [ob, {"type": "direct", "tag": "direct"}],
            "route": {"final": "probe"},
        }
    with tempfile.TemporaryDirectory(prefix="wgpool_") as td:
        cfg_path = Path(td) / "cfg.json"
        cfg_path.write_text(json.dumps(cfg))
        proc = subprocess.Popen(
            [SINGBOX_BIN, "run", "-c", str(cfg_path)],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        try:
            # wait for the SOCKS port
            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    break
                with socket.socket() as s:
                    s.settimeout(0.25)
                    if s.connect_ex(("127.0.0.1", base_port)) == 0:
                        break
                time.sleep(0.1)
            t0 = time.monotonic()
            cp = subprocess.run(
                ["curl", "-s", "-m", str(TEST_TIMEOUT),
                 "--socks5-hostname", f"127.0.0.1:{base_port}", TEST_URL],
                capture_output=True, text=True, timeout=TEST_TIMEOUT + 3,
            )
            res.latency_ms = (time.monotonic() - t0) * 1000.0
            ip = cp.stdout.strip()
            if cp.returncode == 0 and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", ip):
                if own_ip and ip == own_ip:
                    res.error = "exit is server ip"
                else:
                    res.ok = True
                    res.exit_ip = ip
            else:
                res.error = f"curl rc={cp.returncode} {ip[:40]}"
        except subprocess.TimeoutExpired:
            res.error = "timeout"
        except Exception as e:
            res.error = f"err {e}"
        finally:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
    return res


def probe_all(candidates: list[Candidate], concurrency: int = 8) -> list[Result]:
    """Probe candidates in parallel with isolated ports."""
    own_ip = server_ip()
    results: list[Result] = []
    port = 29100
    sem = asyncio.Semaphore(concurrency)

    async def worker(c: Candidate, p: int) -> Result:
        async with sem:
            return await asyncio.to_thread(probe_one, c, p, own_ip)

    async def run() -> list[Result]:
        tasks = []
        nonlocal port
        for c in candidates:
            tasks.append(asyncio.create_task(worker(c, port)))
            port += 1
        return await asyncio.gather(*tasks)

    return asyncio.run(run())


# ---------------------------------------------------------------- publish


def publish(results: list[Result], extra: dict | None = None) -> dict:
    """Write pool files and git-push them to o6ash/wg-sub."""
    good = [r for r in results if r.ok]
    good.sort(key=rank_key)
    v2 = [r for r in good if r.candidate.kind != "wireguard"][:POOL_KEEP]
    # WireGuard (mostly Cloudflare/WARP exits) is a tail fallback only: added
    # when the v2ray side is thin, never displacing a working v2ray entry.
    wg = [r for r in good if r.candidate.kind == "wireguard"][:max(0, POOL_KEEP - len(v2))]
    good = v2 + wg if len(v2) >= 4 else (v2 + wg)[:POOL_KEEP]
    all_lines = [r.candidate.raw for r in good]

    DATA.mkdir(exist_ok=True)
    payload = {
        "updated": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "count": len(good),
        "results": [
            {
                "kind": r.candidate.kind,
                "latency_ms": round(r.latency_ms, 1),
                "exit_ip": r.exit_ip,
                "raw": r.candidate.raw,
                "label": r.candidate.label,
            }
            for r in good
        ],
        **(extra or {}),
    }
    OUT_JSON.write_text(json.dumps(payload, indent=1, ensure_ascii=False) + "\n")
    OUT_PLAIN.write_text("".join(line + "\n" for line in all_lines))
    OUT_B64.write_text(base64.b64encode(OUT_PLAIN.read_bytes()).decode("ascii") + "\n")
    # meta for the router: only sing-box-compatible entries + their typed kinds
    OUT_META.write_text(json.dumps({
        "updated": payload["updated"],
        "items": [
            {"kind": r.candidate.kind, "raw": r.candidate.raw,
             "latency_ms": round(r.latency_ms, 1), "exit_ip": r.exit_ip}
            for r in good
        ],
    }, indent=1, ensure_ascii=False) + "\n")
    return payload


def git_push() -> str:
    """Commit and push pool files; returns short status."""
    tok = None
    for env_path in (DEFAULT_ENV, str(ROOT / ".env")):
        if Path(env_path).exists():
            e = load_env(env_path)
            if e.get("GITHUB_TOKEN"):
                tok = e["GITHUB_TOKEN"]
                break
    if not tok:
        return "no token"
    subprocess.run(["git", "-C", str(ROOT), "config", "user.name", "wg-pool"], capture_output=True)
    subprocess.run(["git", "-C", str(ROOT), "config", "user.email", "o6ash@users.noreply.github.com"], capture_output=True)
    subprocess.run(["git", "-C", str(ROOT), "add", "-A"], capture_output=True, text=True)
    diff = subprocess.run(["git", "-C", str(ROOT), "diff", "--cached", "--quiet"], capture_output=True)
    if diff.returncode == 0:
        return "no change"
    subprocess.run(["git", "-C", str(ROOT), "commit", "-q", "-m",
                    "chore: refresh egress pool"], capture_output=True, text=True)
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    helper = '!f(){ echo username=x-access-token; echo password=$GIT_PUSH_TOKEN; };f'
    r = subprocess.run(
        ["git", "-C", str(ROOT), "-c", f"credential.helper={helper}", "push", "origin", "HEAD:main"],
        capture_output=True, text=True, env=dict(env, GIT_PUSH_TOKEN=tok),
    )
    return "pushed" if r.returncode == 0 else f"push failed: {r.stderr[-200:]}"
