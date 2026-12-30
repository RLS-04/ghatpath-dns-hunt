# Daily detection rules — Ghatpath DNS hunt (16–22 Nov 2026)

Three rules, one per behaviour hypothesis, that IT can run every day on both resolver logs.
Reference implementation: `scripts/detections.py` (standard library). All thresholds were chosen
from this week's data and re-run against the full week — the alert counts below are the real
output. Times are IST; the depot log is converted to IST on parse, the HQ log from UTC.

**Allow-list (all three rules):** the 17 domains in `network/known_services.csv`, plus
`gcl.internal`. When a change log entry approves a new domain (as CHG-2026-118 did for
`api.sahyapay.example`), it must be added to the allow-list the same day.

---

## Rule 1 — Beaconing (H1)

**Logic in plain words:** group queries by device + registered domain. If one device asks one
non-allow-listed domain at least 20 times over at least 6 hours, at least 70% of the gaps between
queries fall within ±20% of the median gap, **and the domain actually resolves (≥90% NOERROR
answers)**, alert. The NOERROR condition matters: DGA malware retries each generated name on a
fixed schedule too, and without it this rule fired 104 extra times on HQ-LT-ACC07's retry
schedules.

**Thresholds:** `count ≥ 20`, `span ≥ 6 h`, `regularity ≥ 0.70`, `noerror_ratio ≥ 0.90`.

**Pseudo-code** (full code: `rule1_beacon()` in `scripts/detections.py`):

```python
for (host, domain), times in queries_by_host_and_domain:
    if domain in ALLOWLIST or len(times) < 20: continue
    gaps = diffs(sorted(times))
    med = median(gaps); span_h = hours(times[-1] - times[0])
    regular = share(g within 0.2*median of med for g in gaps)
    noerror = share(queries with rcode NOERROR)
    if span_h >= 6 and regular >= 0.70 and noerror >= 0.90:
        alert(host, domain, med)
```

**Alerts on this week's data (run 16–22 Nov):**

| Device | Domain | Count | Median gap | Verdict |
| --- | --- | --- | --- | --- |
| BGM-CTR-02 | cdn-mirror-sync.example | 1562 | 297.1 s | **True — confirmed beacon (H-01)** |
| HQ-LT-ACC07 | vxecauqwrzert.example | 27 | 1197.5 s | Same compromised device — the DGA's resolving C2 (H-08), corroborates Rule 2 |
| HQ-LT-ACC07 | bzd4oepvbncride.example | 25 | 1200.2 s | Same compromised device — the DGA's resolving C2 (H-07), corroborates Rule 2 |

**Alerts: 3 · on 2 devices · 0 alerts on healthy devices.** The two ACC07 alerts are not false
alarms — they are the same compromise already caught by Rule 2 — but they duplicate it. If the
volume is too noisy for daily use, add "the device has no Rule-2 alert in the same window" as a
suppression, or deduplicate per device per day. The kiosk 5-minute heartbeat, printer wpad
look-ups, CCTV check-ins and backup checks do **not** fire because their domains are allow-listed.

---

## Rule 2 — Domain generation (H2)

**Logic in plain words:** per device and 10-minute bucket, count **distinct** NXDOMAIN names from
non-allow-listed domains. Alert if a bucket holds ≥10 distinct names whose mean label entropy is
≥2.5 bits/char. One fixed NXDOMAIN name repeated (printers) never trips it; a burst of
machine-generated names does.

**Thresholds:** `distinct_nx_names ≥ 10` per 10-min bucket, `mean_entropy ≥ 2.5`.

**Pseudo-code** (`rule2_dga()` in `scripts/detections.py`):

```python
for (host, bucket10min), names in nx_names_by_host_and_bucket:
    if all(n.domain in ALLOWLIST for n in names): continue
    ent = mean(entropy(label(n)) for n in names)
    if len(names) >= 10 and ent >= 2.5:
        alert(host, bucket10min, len(names), ent)
```

**Alerts on this week's data:** **65 device/10-minute buckets, all on HQ-LT-ACC07**, on
2026-11-19, 11-20 and 11-21 (mean 25.1 distinct names per alerted bucket, max 32). True
positives — this is the DGA infection (H-07…H-09). **False alarms: 0.** The 672 NXDOMAIN queries
per printer never alert because each bucket contains only one distinct name (`wpad.gcl.internal`).
One-off user typos (`jobsbtamya360.example`, `hotetlools.example`) are 1–2 names per bucket and
never alert either.

---

## Rule 3 — DNS tunnelling (H3)

**Logic in plain words:** group TXT queries by device + registered domain. Alert if a device
sends ≥20 TXT queries to one non-allow-listed domain with ≥20 unique sub-names and at least one
label ≥40 characters. The 40-character cut is the key: the antivirus vendor's hash labels are
exactly 32 characters, so known reputation look-ups pass; the tunnel's labels were 52–56.

**Thresholds:** `txt_count ≥ 20`, `unique_subnames ≥ 20`, `max_label_len ≥ 40`.

**Pseudo-code** (`rule3_tunnel()` in `scripts/detections.py`):

```python
for (host, domain), stats in txt_stats_by_host_and_domain:
    if domain in ALLOWLIST: continue
    if stats.txt >= 20 and stats.unique_names >= 20 and stats.max_label >= 40:
        alert(host, domain, stats)
```

**Alerts on this week's data:** **1 alert — HQ-SRV-RPT01 → cloudsync-backup.example**
(TXT=1062, unique names=1040, max label=56). True positive — the exfiltration tunnel (H-10).
**False alarms: 0.** avshield TXT hash look-ups (10,326 queries week-wide) stay under the label
limit and under 20 per hour per device; fastcdn image labels are 8 characters.

---

## What the rules do not catch (known gaps)

- Rule 1 misses slow beacons whose gaps are jittered more than ±20%, and anything whose domain
  gets allow-listed by mistake — keep the allow-list short.
- Rule 2 misses DGAs that spread bursts thinner than 10 names per 10 minutes; a per-day variant
  (≥50 distinct NXDOMAIN names per device per day) would catch it at the cost of more tuning.
- Rule 3 needs the answers log: this week's tunnel only worked because TXT queries were logged.
  Log TXT answers at both resolvers, and alert on unusually large TXT *responses* too.
- None of the rules see encrypted DNS (DoH/DoT) — block external DoH endpoints at the firewall,
  otherwise every rule here can be bypassed by the browser.
