#!/usr/bin/env python3
"""Threat hunt — Ghatpath Coach Lines DNS logs, 16-22 Nov 2026 (fictional).

Builds one clean table from both resolver logs, attributes every query to a
hostname, then tests hypotheses H1-H4 from HUNT-BRIEF.md.

    python3 scripts/hunt.py            # full hunt, prints every stage
    python3 scripts/hunt.py <stage>    # run one stage: profile h1 h2 h3 h4
"""
from __future__ import annotations

import gzip
import statistics
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

KIT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(KIT / "starter"))
import dnshunt  # noqa: E402

UTC = timezone.utc
IST = timezone(timedelta(hours=5, minutes=30))
WIN_START_IST = datetime(2026, 11, 16, 0, 0, 0, tzinfo=IST)
WIN_END_IST = datetime(2026, 11, 22, 23, 59, 59, tzinfo=IST)

KNOWN = set()
KNOWN_BEHAVIOUR = {}


def load_known():
    import csv
    with open(KIT / "network/known_services.csv", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            KNOWN.add(r["domain"].strip())
            KNOWN_BEHAVIOUR[r["domain"].strip()] = r["expected_behaviour"]


def load_clean():
    """Both logs -> clean records with hostname; returns (records, stats dict).

    Exact duplicate raw lines are removed before parsing (brief: query_count
    counts queries 'after removing exact duplicate log lines').
    """
    stats = {"hq_raw": 0, "hq_dup": 0, "hq_damaged": 0, "depot_raw": 0, "depot_dup": 0,
             "depot_damaged": 0, "out_of_window": 0, "no_hostname": 0}
    records = []

    # ---- HQ (JSONL, UTC) ----
    raw_lines = []
    with gzip.open(KIT / "logs/dns-hq.jsonl.gz", "rt", encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if line.strip():
                stats["hq_raw"] += 1
                raw_lines.append(line)
    seen = set()
    unique_lines = []
    for line in raw_lines:
        if line in seen:
            stats["hq_dup"] += 1
        else:
            seen.add(line)
            unique_lines.append(line)
    for line in unique_lines:
        rec = dnshunt.parse_hq_line(line)
        if rec is None:
            stats["hq_damaged"] += 1
        else:
            records.append(rec)

    # ---- depots (key=value, IST timestamps) ----
    raw_lines = []
    with gzip.open(KIT / "logs/dns-depots.log.gz", "rt", encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if line.strip():
                stats["depot_raw"] += 1
                raw_lines.append(line)
    seen = set()
    unique_lines = []
    for line in raw_lines:
        if line in seen:
            stats["depot_dup"] += 1
        else:
            seen.add(line)
            unique_lines.append(line)
    for line in unique_lines:
        rec = dnshunt.parse_depot_line(line)
        if rec is None:
            stats["depot_damaged"] += 1
        else:
            records.append(rec)

    # ---- window filter, normalise, hostname ----
    leases = dnshunt.Leases(KIT / "network/dhcp_leases.csv", KIT / "network/assets.csv")
    clean = []
    for r in records:
        if not (WIN_START_IST <= r["ts"].astimezone(IST) <= WIN_END_IST):
            stats["out_of_window"] += 1
            continue
        r["qname"] = dnshunt.normalise_qname(r["qname"])
        r["rdom"] = dnshunt.registered_domain(r["qname"])
        host = leases.host_at(r["client"], r["ts"])
        if host is None:
            stats["no_hostname"] += 1
            continue
        r["host"] = host
        clean.append(r)
    clean.sort(key=lambda r: r["ts"])
    return clean, stats


# ---------------------------------------------------------------- profiling
def profile(clean, stats):
    print("== CLEAN TABLE ==")
    for k, v in stats.items():
        print(f"  {k}: {v}")
    print(f"  records kept: {len(clean)}")
    print(f"  devices seen: {len(set(r['host'] for r in clean))}")
    print(f"  distinct qnames: {len(set(r['qname'] for r in clean))}")

    print("\n== volume per registered domain ==")
    by_dom = Counter(r["rdom"] for r in clean)
    for dom, n in by_dom.most_common():
        flag = "KNOWN" if dom in KNOWN else "** UNKNOWN **"
        print(f"  {n:7d}  {dom:28s} {flag}")

    print("\n== unknown-domain traffic by device ==")
    unk = defaultdict(Counter)
    for r in clean:
        if r["rdom"] not in KNOWN:
            unk[r["rdom"]][r["host"]] += 1
    for dom in sorted(unk, key=lambda d: -sum(unk[d].values())):
        devs = unk[dom]
        tot = sum(devs.values())
        top = ", ".join(f"{h}={n}" for h, n in devs.most_common(8))
        print(f"  {dom}  total={tot}  devices={len(devs)}")
        print(f"      {top}")

    print("\n== TXT / NXDOMAIN volumes ==")
    print(f"  TXT queries: {sum(1 for r in clean if r['qtype'] == 'TXT')}")
    print(f"  NXDOMAIN: {sum(1 for r in clean if r['rcode'] == 'NXDOMAIN')}")
    nx = Counter(r["host"] for r in clean if r["rcode"] == "NXDOMAIN")
    print("  top NXDOMAIN devices:", nx.most_common(8))

    print("\n== queries by device_type (assets) ==")
    import csv
    dtype = {}
    with open(KIT / "network/assets.csv", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            dtype[r["hostname"]] = r["device_type"]
    per_type = Counter()
    for r in clean:
        per_type[dtype.get(r["host"], "?")] += 1
    for t, n in per_type.most_common():
        print(f"  {n:7d}  {t}")


# ---------------------------------------------------------------- H1 beaconing
def h1(clean):
    print("== H1 BEACONING: regular gaps to one domain ==")
    pairs = defaultdict(list)
    for r in clean:
        pairs[(r["host"], r["rdom"])].append(r["ts"])
    rows = []
    for (host, dom), times in pairs.items():
        if len(times) < 20:
            continue
        times.sort()
        gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:])]
        med = statistics.median(gaps)
        span_h = (times[-1] - times[0]).total_seconds() / 3600
        # regularity: share of gaps within 20% of the median
        near = sum(1 for g in gaps if abs(g - med) <= 0.2 * med) / len(gaps)
        night = sum(1 for t in times if not (7 <= t.astimezone(IST).hour < 22))
        rows.append((host, dom, len(times), med, near, span_h, night,
                     times[0].astimezone(IST), times[-1].astimezone(IST)))
    rows.sort(key=lambda x: -x[4] * x[2])
    print(f"  {'device':14s} {'domain':26s} {'count':>6s} {'med_gap':>9s} {'regular':>7s} "
          f"{'hours':>6s} {'night':>5s}  first/last IST")
    for host, dom, n, med, near, span, night, t0, t1 in rows[:25]:
        flag = "" if dom in KNOWN else " ** UNKNOWN **"
        print(f"  {host:14s} {dom:26s} {n:6d} {med:9.1f} {near:7.0%} {span:6.1f} {night:5d}  "
              f"{t0:%d %b %H:%M}-{t1:%d %b %H:%M}{flag}")


# ---------------------------------------------------------------- H2 DGA
def h2(clean):
    print("== H2 DGA: bursts of distinct NXDOMAIN names ==")
    # per device per 10-min bucket: distinct NXDOMAIN names
    buckets = defaultdict(set)
    tot_nx = Counter()
    for r in clean:
        if r["rcode"] == "NXDOMAIN":
            b = int(r["ts"].timestamp() // 600)
            buckets[(r["host"], b)].add(r["qname"])
            tot_nx[r["host"]] += 1
    print("  devices by NXDOMAIN count:", tot_nx.most_common(10))
    top = sorted(((n, d, names) for (d, b), names in [(k, v) for k, v in buckets.items()]
                  for n in [len(names)]), reverse=True)
    print("\n  top device/10-min buckets by distinct NXDOMAIN names:")
    for n, d, names in top[:12]:
        names = sorted(names)
        ents = [dnshunt.shannon_entropy(x.split('.')[0]) for x in names]
        first = min(names)
        print(f"  {d:16s} {n:4d} names, max-entropy {max(ents):.2f}, e.g. {names[0]} .. {names[-1]}")

    # what resolves inside/around the bursts?
    print("\n  NOERROR names from the same devices at the same times (registered domains):")
    nx_hosts = set(h for (h, b) in buckets if len(buckets[(h, b)]) >= 10)
    hits = Counter()
    for r in clean:
        if r["host"] in nx_hosts and r["rcode"] == "NOERROR":
            hits[(r["host"], r["rdom"])] += 1
    for (h, dom), n in hits.most_common(15):
        flag = "" if dom in KNOWN else " ** UNKNOWN **"
        print(f"  {h:16s} {dom:26s} {n:5d}{flag}")


# ---------------------------------------------------------------- H3 tunnelling
def h3(clean):
    print("== H3 TUNNELLING: long labels / TXT / many subnames ==")
    per = defaultdict(lambda: {"n": 0, "txt": 0, "uniq": set(), "maxlen": 0, "ent": 0.0})
    for r in clean:
        k = (r["host"], r["rdom"])
        p = per[k]
        p["n"] += 1
        if r["qtype"] == "TXT":
            p["txt"] += 1
        p["uniq"].add(r["qname"])
        for label in r["qname"].split("."):
            p["maxlen"] = max(p["maxlen"], len(label))
    rows = []
    for (host, dom), p in per.items():
        if p["n"] < 20:
            continue
        rows.append((host, dom, p["n"], p["txt"], len(p["uniq"]), p["maxlen"],
                     max((dnshunt.shannon_entropy(x.split(".")[0]) for x in p["uniq"]), default=0)))
    rows.sort(key=lambda x: -x[4])
    print(f"  {'device':16s} {'domain':26s} {'count':>6s} {'TXT':>5s} {'uniq':>6s} {'maxlbl':>6s} {'maxent':>6s}")
    for host, dom, n, txt, u, ml, ent in rows[:20]:
        flag = "" if dom in KNOWN else " ** UNKNOWN **"
        print(f"  {host:16s} {dom:26s} {n:6d} {txt:5d} {u:6d} {ml:6d} {ent:6.2f}{flag}")

    # raw label lengths histogram for the top tunnelling candidates
    print("\n  longest individual labels seen (device, domain, label):")
    seen_long = []
    for r in clean:
        for label in r["qname"].split("."):
            if len(label) >= 40:
                seen_long.append((len(label), r["host"], r["rdom"], label))
    seen_long.sort(reverse=True)
    shown = set()
    for L, host, dom, label in seen_long[:400]:
        key = (host, dom)
        if key in shown:
            continue
        shown.add(key)
        print(f"  len={L:3d}  {host:16s} {dom:26s}  {label[:60]}")
        if len(shown) >= 12:
            break


# ---------------------------------------------------------------- H4 rare domains
def h4(clean):
    print("== H4 RARE DOMAINS: domains only one device asked for ==")
    doms = defaultdict(Counter)
    for r in clean:
        doms[r["rdom"]][r["host"]] += 1
    print(f"  {'domain':28s} {'queries':>7s} {'devices':>7s}  the device(s)")
    for dom, devs in sorted(doms.items(), key=lambda kv: len(kv[1])):
        if len(devs) <= 2 and dom not in KNOWN:
            tot = sum(devs.values())
            who = ", ".join(f"{h}={n}" for h, n in devs.most_common(3))
            print(f"  {dom:28s} {tot:7d} {len(devs):7d}  {who}")
    # look-alikes of company/vendor names among all domains
    print("\n  look-alike check (edit distance to known domains <= 2):")
    for dom in doms:
        for kd in KNOWN:
            if dom != kd and _lev(dom, kd) <= 2:
                devs = doms[dom]
                who = ", ".join(f"{h}={n}" for h, n in devs.most_common(3))
                print(f"  {dom:28s} ~ {kd:24s} total={sum(devs.values())} devices={len(devs)}  {who}")


def _lev(a, b):
    if abs(len(a) - len(b)) > 2:
        return 99
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


STAGES = {"profile": profile, "h1": h1, "h2": h2, "h3": h3, "h4": h4}

if __name__ == "__main__":
    load_known()
    data, st = load_clean()
    stages = sys.argv[1:] or ["profile", "h1", "h2", "h3", "h4"]
    for s in stages:
        STAGES[s](data, st) if s == "profile" else STAGES[s](data)
        print()
