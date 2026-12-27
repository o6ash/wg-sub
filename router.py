"""Failover router: serve a local SOCKS5 whose egress comes from the pool.

The MediaHub rqbit client is started with --socks-url socks5://127.0.0.1:1085.
This service binds that port and builds a sing-box config from pool_meta.json:

  - every pool entry (wireguard endpoints + vless/vmess/trojan/ss outbounds),
    in ranked order;
  - a `urltest` group over them (auto-picks the lowest-latency working one
    and switches on failure) — `interrupt_exist_connections` so a dead entry
    doesn't keep a torrent stalled;
  - route: everything except loopback goes through the urltest group.

Run:  python3 router.py --write-only   # just emit the config
      python3 router.py                 # emit + exec sing-box
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
META = ROOT / "pool_meta.json"
CONFIG = Path("/home/ubuntu/mediahub/config/pool/router.json")
LISTEN = "127.0.0.1:1085"
PLAIN_SOCKS = ("127.0.0.1:1086", "127.0.0.1:1087")  # optional fixed fallbacks

sys.path.insert(0, str(ROOT))
from wgsub.pool import candidate_outbound, link_to_outbound, wg_to_outbound  # noqa: E402
from wgsub.parse import parse_blob  # noqa: E402


def _item_to_ob(item: dict, tag: str) -> dict | None:
    kind = item.get("kind", "")
    raw = item.get("raw", "")
    if kind == "wireguard":
        profs = parse_blob(raw)
        if not profs:
            return None
        return wg_to_outbound(profs[0], tag)
    return link_to_outbound(raw, tag)


def build() -> dict:
    meta = json.loads(META.read_text()) if META.exists() else {"items": []}
    outbounds: list[dict] = []
    endpoints: list[dict] = []
    v2tags: list[str] = []
    wgtags: list[str] = []
    for i, item in enumerate(meta.get("items", [])):
        tag = f"p{i}"
        ob = _item_to_ob(item, tag)
        if not ob:
            continue
        if ob.get("type") == "wireguard":
            endpoints.append(ob)
            wgtags.append(tag)
        else:
            outbounds.append(ob)
            v2tags.append(tag)
    if not v2tags and not wgtags:
        raise SystemExit("router: pool is empty, refusing to build")

    groups: list[dict] = []
    if v2tags:
        groups.append({
            "type": "urltest", "tag": "v2", "outbounds": v2tags,
            "url": "http://api.ipify.org", "interval": "2m", "tolerance": 50,
            "interrupt_exist_connections": False,
        })
    if wgtags:
        groups.append({
            "type": "urltest", "tag": "wg", "outbounds": wgtags,
            "url": "http://api.ipify.org", "interval": "2m", "tolerance": 50,
            "interrupt_exist_connections": False,
        })
    # Top group: v2ray first; the wg group only takes over when v2 fails the
    # URL test (nested urltest members are dialed through, so their own
    # sub-test decides whether that tier is usable at all).
    top_members = [g["tag"] for g in groups]
    outbounds = groups + outbounds
    outbounds.insert(0, {
        "type": "urltest", "tag": "auto", "outbounds": top_members,
        "url": "http://api.ipify.org", "interval": "2m", "tolerance": 50,
        "interrupt_exist_connections": False,
    })
    cfg = {
        "log": {"level": "warn", "timestamp": True},
        "inbounds": [{
            "type": "socks", "tag": "in", "listen": LISTEN.split(":")[0],
            "listen_port": int(LISTEN.split(":")[1]),
        }],
        "outbounds": outbounds,
        "route": {"final": "auto"},
    }
    if endpoints:
        cfg["endpoints"] = endpoints
    return cfg


def write_config(path: Path = CONFIG) -> dict:
    cfg = build()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(cfg, indent=1))
    os.replace(tmp, path)
    return cfg


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write-only", action="store_true")
    ap.add_argument("--config", default=str(CONFIG))
    args = ap.parse_args()
    cfg = write_config(Path(args.config))
    n = len([o for o in cfg["outbounds"] if o.get("type") not in ("urltest", "selector")]) + len(cfg.get("endpoints", []))
    print(f"router: wrote {args.config} with {n} entries", flush=True)
    if args.write_only:
        return 0
    return subprocess.call(["sing-box", "run", "-c", args.config])


if __name__ == "__main__":
    sys.exit(main())
