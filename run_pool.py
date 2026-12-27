#!/usr/bin/env python3
"""Hourly runner: collect -> probe -> rank -> publish the egress pool.

Usage:
  python3 run_pool.py            # full run
  python3 run_pool.py --dry-run  # collect + probe, no publish
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from wgsub.pool import (  # noqa: E402
    Candidate, MAX_CANDIDATES, POOL_KEEP, collect_v2get, collect_wg,
    fingerprint, git_push, load_env, probe_all, publish, server_ip,
)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--no-wg", action="store_true")
    ap.add_argument("--no-v2get", action="store_true")
    args = ap.parse_args()

    env = load_env()
    cands: list[Candidate] = []
    errors: list[str] = []
    if not args.no_wg:
        try:
            cands += collect_wg(env)
        except Exception as e:
            errors.append(f"wg collect: {e}")
    if not args.no_v2get:
        try:
            cands += collect_v2get(env)
        except Exception as e:
            errors.append(f"v2get collect: {e}")

    # dedupe by fingerprint
    seen: set[str] = set()
    uniq: list[Candidate] = []
    for c in cands:
        k = fingerprint(c)
        if k in seen:
            continue
        seen.add(k)
        c.key = k
        uniq.append(c)

    print(f"collected: {len(cands)} -> {len(uniq)} unique "
          f"(wg={sum(1 for c in uniq if c.kind=='wireguard')}, "
          f"links={sum(1 for c in uniq if c.kind!='wireguard')})", flush=True)
    if errors:
        print("errors:", errors, flush=True)
    if not uniq:
        print("nothing to probe")
        return 1

    # probe: wireguard first (smaller, fastest), then links; cap total
    wg = [c for c in uniq if c.kind == "wireguard"][:MAX_CANDIDATES]
    links = [c for c in uniq if c.kind != "wireguard"][:MAX_CANDIDATES]
    batch = wg + links
    t0 = time.monotonic()
    results = probe_all(batch)
    dt = time.monotonic() - t0
    good = [r for r in results if r.ok]
    print(f"probed {len(batch)} in {dt:.1f}s: {len(good)} good, {len(batch)-len(good)} failed",
          flush=True)
    for r in sorted(good, key=lambda r: r.latency_ms)[:15]:
        print(f"  OK {r.latency_ms:7.0f}ms {r.candidate.kind:9s} {r.candidate.label[:34]:34s} "
              f"-> {r.exit_ip}", flush=True)
    fails: dict[str, int] = {}
    for r in results:
        if not r.ok:
            fails[r.error.split(" rc=")[0]] = fails.get(r.error.split(" rc=")[0], 0) + 1
    if fails:
        print("fail reasons:", dict(sorted(fails.items(), key=lambda kv: -kv[1])[:6]), flush=True)

    if args.dry_run:
        print(json.dumps({"good": len(good),
                          "top": [{"kind": r.candidate.kind, "ms": round(r.latency_ms),
                                   "ip": r.exit_ip} for r in sorted(good, key=lambda x: x.latency_ms)[:5]]}))
        return 0

    own = server_ip()
    payload = publish(results, {"server_ip": own, "errors": errors})
    payload["git"] = git_push()
    print(f"published {payload['count']} entries -> {payload['git']}", flush=True)
    return 0 if payload["count"] else 2


if __name__ == "__main__":
    sys.exit(main())
