#!/usr/bin/env python3
"""Deep dive: decode the tunnel, device timelines, provider lead, DGA days."""
from __future__ import annotations

import base64
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

KIT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(KIT / "starter"))
sys.path.insert(0, str(KIT / "scripts"))
import dnshunt  # noqa: E402
from hunt import load_clean, load_known, IST, KNOWN  # noqa: E402

UTC = timezone.utc
IST = timezone(timedelta(hours=5, minutes=30))


def ist(ts):
    return ts.astimezone(IST)


def show(title):
    print(f"\n===== {title} =====")


def tunnel_decode(clean):
    show("H3 DEEP DIVE: decode tunnel from HQ-SRV-RPT01 -> cloudsync-backup.example")
    q = sorted([r for r in clean if r["host"] == "HQ-SRV-RPT01"
                and r["rdom"] == "cloudsync-backup.example"], key=lambda r: r["ts"])
    print(f"  queries: {len(q)}, TXT: {sum(1 for r in q if r['qtype'] == 'TXT')}, "
          f"window: {ist(q[0]['ts'])} -> {ist(q[-1]['ts'])}")
    print("  sample records:")
    for r in q[:3]:
        print(f"    {ist(r['ts']):%Y-%m-%d %H:%M:%S} {r['qtype']} {r['rcode']} {r['qname'][:90]} "
              f"answers={r['answers'][:1]} resp_len={r['resp_len']}")

    # sub-label = everything before cloudsync-backup.example
    payloads = []
    seqs = Counter()
    for r in q:
        name = r["qname"]
        if name.endswith("cloudsync-backup.example"):
            label = name[: -len("cloudsync-backup.example")].rstrip(".")
        else:
            label = name
        payloads.append((r["ts"], label, r))
        seqs[label[:1]] += 1

    print(f"\n  first label character distribution (likely sequence/index chars): "
          f"{dict(list(seqs.most_common(8)))}")

    # try: first char = sequence index, rest = base32 payload
    rest = "".join(l[1:] for _, l, _ in payloads if len(l) > 1)
    print(f"  payload chars concatenated: {len(rest)}")
    for pad in ("", "="):
        try:
            raw = base64.b32decode(rest + pad, casefold=True)
            print(f"  base32 decode OK: {len(raw)} bytes")
            break
        except Exception as e:
            if pad == "=":
                print(f"  base32 decode failed: {e}")
    else:
        raw = None
    if raw:
        printable = sum(1 for b in raw if 32 <= b < 127 or b in (9, 10, 13))
        print(f"  printable bytes: {printable}/{len(raw)} ({printable / len(raw):.0%})")
        head = raw[:120]
        print(f"  first 120 bytes: {head!r}")
        lines = raw.decode("utf-8", errors="replace").splitlines()
        print(f"  rows: {len(lines)}")
        print(f"  first 3 lines (max allowed): {lines[:3]}")
        # column guess
        if len(lines) > 2:
            print(f"  line length distribution: min={min(len(l) for l in lines if l)} "
                  f"max={max(len(l) for l in lines if l)}")


def ctr02_timeline(clean):
    show("TIMELINE: BGM-CTR-02 (Belagavi counter PC)")
    q = sorted([r for r in clean if r["host"] == "BGM-CTR-02"], key=lambda r: r["ts"])
    print(f"  total queries: {len(q)}; first: {ist(q[0]['ts'])}, last: {ist(q[-1]['ts'])}")
    per_day = Counter(r["ts"].astimezone(IST).date() for r in q)
    print("  queries per day:", dict(sorted(per_day.items())))
    doms = Counter(r["rdom"] for r in q)
    print("  top domains:", doms.most_common(8))
    # first/last for the beacon + odd domains
    for dom in ("cdn-mirror-sync.example", "ghatpaht-refunds.example", "quickfile-share.example",
                "jobs-bazar.example"):
        hits = [r for r in q if r["rdom"] == dom]
        if hits:
            print(f"  {dom}: {len(hits)} queries, {ist(hits[0]['ts'])} -> {ist(hits[-1]['ts'])}, "
                  f"qtypes={Counter(r['qtype'] for r in hits)}")
            if len(hits) <= 4:
                for r in hits:
                    print(f"      {ist(r['ts']):%Y-%m-%d %H:%M:%S} {r['qname']} "
                          f"{r['qtype']} {r['rcode']} answers={r['answers']}")
    # gaps in beacon across the restart
    beacon = [r["ts"] for r in q if r["rdom"] == "cdn-mirror-sync.example"]
    beacon.sort()
    around = [b for b in beacon if datetime(2026, 11, 19, 18, 0, tzinfo=UTC)
              < b < datetime(2026, 11, 19, 21, 0, tzinfo=UTC)]
    print("  beacon gaps 23:30-02:30 IST across the 20 Nov 06:10 restart:")
    prev = None
    for b in around:
        t = ist(b)
        gap = (b - prev).total_seconds() if prev else 0
        prev = b
        print(f"      {t:%d %b %H:%M:%S}  (+{gap:.0f}s)")
    # client IPs used by this device (lease change)
    ips = sorted(set(r["client"] for r in q))
    print(f"  client IPs seen: {ips}")


def acc07_timeline(clean):
    show("TIMELINE: HQ-LT-ACC07 (DGA)")
    q = sorted([r for r in clean if r["host"] == "HQ-LT-ACC07"], key=lambda r: r["ts"])
    print(f"  total queries: {len(q)}; first {ist(q[0]['ts'])}, last {ist(q[-1]['ts'])}")
    # NXDOMAIN burst windows per day
    nx = [r for r in q if r["rcode"] == "NXDOMAIN"]
    print(f"  NXDOMAIN: {len(nx)}")
    per_day = defaultdict(list)
    for r in nx:
        per_day[r["ts"].astimezone(IST).date()].append(r)
    for d, rows in sorted(per_day.items()):
        rows.sort(key=lambda r: r["ts"])
        names = set(r["qname"] for r in rows)
        resolved = sorted(set(r["rdom"] for r in q
                              if r["ts"].astimezone(IST).date() == d
                              and r["rcode"] == "NOERROR"
                              and dnshunt.shannon_entropy(r["qname"].split(".")[0]) > 3.0
                              and r["rdom"] not in ("fastcdn.example",)))
        print(f"  {d}: {len(rows)} NX ({len(names)} distinct), {ist(rows[0]['ts']):%H:%M} -> "
              f"{ist(rows[-1]['ts']):%H:%M}; resolved random domains: {resolved}")
    # overall resolved random domains with counts
    res = Counter(r["rdom"] for r in q if r["rcode"] == "NOERROR"
                  and dnshunt.shannon_entropy(r["qname"].split(".")[0]) > 3.0
                  and r["rdom"] not in ("fastcdn.example",))
    print("  all resolved random-looking domains:", res.most_common())
    # who else touched those domains?
    for dom in res:
        others = Counter(r["host"] for r in clean if r["rdom"] == dom)
        print(f"  {dom}: devices={dict(others)}")


def rpt01_detail(clean):
    show("DETAIL: HQ-SRV-RPT01 activity")
    q = sorted([r for r in clean if r["host"] == "HQ-SRV-RPT01"], key=lambda r: r["ts"])
    print(f"  total queries: {len(q)}")
    doms = Counter(r["rdom"] for r in q)
    print("  domains:", doms.most_common(10))
    tun = [r for r in q if r["rdom"] == "cloudsync-backup.example"]
    per_day = Counter(r["ts"].astimezone(IST).date() for r in tun)
    print("  tunnel queries per day:", dict(sorted(per_day.items())))
    print(f"  tunnel window: {ist(tun[0]['ts'])} -> {ist(tun[-1]['ts'])}")
    # what is this server? type
    print("  resp_len stats for TXT:", Counter(r["resp_len"] for r in tun).most_common(5))


def provider_lead(clean):
    show("PROVIDER LEAD: HQ unknown domains on 19 Nov")
    hq = [r for r in clean if r["ts"].astimezone(IST).date() == datetime(2026, 11, 19).date()
          and r["client"].startswith("10.10.")
          and r["rdom"] not in KNOWN]
    per_dom = defaultdict(Counter)
    for r in hq:
        per_dom[r["rdom"]][r["host"]] += 1
    for dom, devs in sorted(per_dom.items(), key=lambda kv: -sum(kv[1].values()))[:15]:
        print(f"  {dom:30s} total={sum(devs.values()):4d}  {dict(devs.most_common(4))}")
    # ghatbatmya everywhere
    show("ghatbatmya.example (look-alike of ghatpath.example)")
    hits = [r for r in clean if r["rdom"] == "ghatbatmya.example"]
    devs = Counter(r["host"] for r in hits)
    print(f"  {len(hits)} queries, {len(devs)} devices, window {ist(min(r['ts'] for r in hits))} -> "
          f"{ist(max(r['ts'] for r in hits))}")
    print("  devices:", devs.most_common(10))
    print("  rcodes:", Counter(r["rcode"] for r in hits))


def kiosk_check(clean):
    show("SANITY: kiosk heartbeat + change log")
    for host in ("KLP-KSK-01", "PUN-KSK-01"):
        hits = [r for r in clean if r["host"] == host and r["qname"].startswith("api.ghatpath")]
        times = sorted(r["ts"] for r in hits)
        gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:]) if 0 < (b - a).total_seconds() < 400]
        if gaps:
            print(f"  {host}: {len(hits)} heartbeats, median gap {sorted(gaps)[len(gaps)//2]:.0f}s, "
                  f"first {ist(times[0]):%d %b %H:%M}")


if __name__ == "__main__":
    load_known()
    data, _ = load_clean()
    stages = sys.argv[1:] or ["tunnel", "ctr02", "acc07", "rpt01", "lead", "kiosk"]
    fn = {"tunnel": tunnel_decode, "ctr02": ctr02_timeline, "acc07": acc07_timeline,
          "rpt01": rpt01_detail, "lead": provider_lead, "kiosk": kiosk_check}
    for s in stages:
        fn[s](data)
