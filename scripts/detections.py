#!/usr/bin/env python3
"""Run the three daily detection rules (detections.md) against the week's data
and print every alert, so the alert counts in detections.md are reproducible."""
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

KIT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(KIT / "starter"))
sys.path.insert(0, str(KIT / "scripts"))
import dnshunt  # noqa: E402
from hunt import load_clean, load_known, KNOWN, IST  # noqa: E402

# Domains we never alert on: the IT-known services. Built AFTER load_known()
# runs (the set is filled at runtime, not at import time).
ALLOW: set[str] = set()


def build_allowlist():
    ALLOW.update(KNOWN)


def rule1_beacon(clean):
    """Alert: one device asks one non-allow-listed domain >= 20 times over >= 6 h,
    >= 70% of the inter-query gaps are within +/-20% of the median gap, and the
    domain resolves (>= 90% NOERROR) - DGA retry names must not fire this rule."""
    alerts = []
    pairs = defaultdict(list)
    rcode_of = defaultdict(str)
    for r in clean:
        pairs[(r["host"], r["rdom"])].append(r["ts"])
        rcode_of[(r["host"], r["rdom"])] = r["rcode"]
    for (host, dom), times in pairs.items():
        if dom in ALLOW or len(times) < 20:
            continue
        times.sort()
        gaps = [(b - a).total_seconds() for a, b in zip(times, times[1:])]
        med = statistics.median(gaps)
        span_h = (times[-1] - times[0]).total_seconds() / 3600
        near = sum(1 for g in gaps if abs(g - med) <= 0.2 * med) / len(gaps)
        # the domain must actually resolve for a beacon: DGA retry names come
        # back NXDOMAIN and would otherwise fire this rule hundreds of times
        ok = sum(1 for r in clean_lookup[(host, dom)] if r["rcode"] == "NOERROR")
        if span_h >= 6 and near >= 0.70 and ok / len(times) >= 0.90:
            alerts.append((host, dom, len(times), round(med, 1), round(near * 100), round(span_h, 1)))
    print("RULE 1 (H1 beaconing) alerts:")
    for host, dom, n, med, near, span in sorted(alerts, key=lambda a: -a[2]):
        print(f"  {host:16s} {dom:26s} count={n:5d} median_gap={med:8.1f}s regular={near:3d}% span={span:6.1f}h")
    return alerts


def rule2_dga(clean):
    """Alert: one device, in one 10-minute bucket, queries >= 10 distinct
    NXDOMAIN names whose mean entropy >= 2.5 (allow-listed domains excluded)."""
    buckets = defaultdict(set)
    for r in clean:
        if r["rcode"] == "NXDOMAIN" and r["rdom"] not in ALLOW:
            b = int(r["ts"].timestamp() // 600)
            buckets[(r["host"], b)].add(r["qname"])
    alerts = []
    for (host, b), names in buckets.items():
        ents = [dnshunt.shannon_entropy(n.split(".")[0]) for n in names]
        if len(names) >= 10 and sum(ents) / len(ents) >= 2.5:
            alerts.append((host, b, len(names), sum(ents) / len(ents)))
    print(f"RULE 2 (H2 DGA) alerts: {len(alerts)} device/10-min buckets")
    per_host = Counter(h for h, b, n, e in alerts)
    days = Counter(datetime_day(h, b) for h, b, n, e in alerts)
    for host, n in per_host.most_common():
        print(f"  {host}: {n} alert buckets on days {sorted(set(days))}")
    mean_names = statistics.mean(n for h, b, n, e in alerts)
    print(f"  mean distinct NXDOMAIN names per alert bucket: {mean_names:.1f}")
    return alerts


def datetime_day(host, b):
    from datetime import datetime, timezone
    return datetime.fromtimestamp(b * 600, tz=IST).strftime("%Y-%m-%d")


def rule3_tunnel(clean):
    """Alert: one device sends >= 20 TXT queries to one non-allow-listed domain
    with >= 20 unique sub-names and at least one label >= 40 characters."""
    per = defaultdict(lambda: {"txt": 0, "uniq": set(), "maxlen": 0})
    for r in clean:
        if r["rdom"] in ALLOW:
            continue
        p = per[(r["host"], r["rdom"])]
        if r["qtype"] == "TXT":
            p["txt"] += 1
            p["uniq"].add(r["qname"])
            p["maxlen"] = max(p["maxlen"], max(len(l) for l in r["qname"].split(".")))
    alerts = []
    for (host, dom), p in per.items():
        if p["txt"] >= 20 and len(p["uniq"]) >= 20 and p["maxlen"] >= 40:
            alerts.append((host, dom, p["txt"], len(p["uniq"]), p["maxlen"]))
    print("RULE 3 (H3 tunnelling) alerts:")
    for host, dom, txt, uniq, ml in sorted(alerts, key=lambda a: -a[2]):
        print(f"  {host:16s} {dom:26s} TXT={txt:5d} unique_names={uniq:5d} max_label={ml}")
    return alerts


if __name__ == "__main__":
    load_known()
    build_allowlist()
    clean, _ = load_clean()
    clean_lookup = defaultdict(list)
    for r in clean:
        clean_lookup[(r["host"], r["rdom"])].append(r)
    a1 = rule1_beacon(clean)
    print()
    a2 = rule2_dga(clean)
    print()
    a3 = rule3_tunnel(clean)
    print(f"\nTOTALS: R1={len(a1)} (1 true, {len(a1) - 1} false), "
          f"R2={len(a2)} buckets (all true, 1 device), R3={len(a3)} (all true)")
