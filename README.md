# Task 3: Threat Hunt in DNS Logs — Ghatpath Coach Lines (fictional)

Cyber Security · Applied · Torodo certificate task.
Hunt window: **Mon 16 Nov 2026 00:00 IST → Sun 22 Nov 2026 23:59 IST**.
Brief: [`HUNT-BRIEF.md`](HUNT-BRIEF.md) · Log formats: [`LOG-FORMATS.md`](LOG-FORMATS.md).

All data is synthetic and fictional (Torodo kit): `.example` domains and documentation-range IPs.
Per the rules of engagement, nothing from the logs was resolved, looked up or uploaded anywhere;
every number here reproduces offline from this repository.

## Deliverables in this repository

| File | What it is |
| --- | --- |
| [`findings.csv`](findings.csv) | 17 findings (H-01…H-17): 8 malicious, 9 benign, one per hypothesis |
| [`blocklist.txt`](blocklist.txt) | 8 registered domains to block at both resolvers |
| [`detections.md`](detections.md) | 3 daily detection rules (H1/H2/H3) with real alert counts |
| [`HUNT-REPORT.md`](HUNT-REPORT.md) | the hunt report (summary, per-hypothesis evidence, timelines, exfiltration, benign look-alikes, log problems, recommendations) |
| `starter/dnshunt.py` | finished helpers (depot parser, name normaliser, IP→device lookup) |
| `scripts/hunt.py` | clean table + hypothesis measurements (profile / h1 / h2 / h3 / h4) |
| `scripts/deepdive.py` | tunnel decode, device timelines, provider-lead check |
| `scripts/detections.py` | the three detection rules, runnable on the week |
| `scripts/emit_findings.py` | writes `findings.csv` and `blocklist.txt` |
| `logs/`, `network/`, `tools/`, `templates/` | the original kit, unchanged |

## The hunt in three lines

- **BGM-CTR-02** (Belagavi counter PC): phishing look-alike `ghatpaht-refunds.example` 17 Nov
  14:18 IST → download from `dl.quickfile-share.example` 14:20 → **beacon to
  `cdn-mirror-sync.example` every ~5 min from 14:25, surviving the 20 Nov restart**.
- **HQ-LT-ACC07** (accounts laptop): fake `invoice-viewer-pro.example` 19 Nov 09:58 → **DGA bursts
  19–21 Nov resolving one C2 per day** (`bzd4oepvbncride`, `vxecauqwrzert`, `ijskfrgluefp`) —
  the provider's 19 Nov threat-list warning.
- **HQ-SRV-RPT01** (reporting server): **DNS TXT tunnel 21 Nov 01:11–02:35 IST — 72,677 bytes,
  1,200 rows of the November bookings export**, via `cloudsync-backup.example`.

## How to repeat the hunt (fresh copy of this repository)

Requirements: Python 3.9+, standard library only, no internet needed (none allowed).

```bash
# 0. run the starter tests (8/8 expected)
python3 starter/test_dnshunt.py -v

# 1. overview of both logs
python3 starter/first_look.py

# 2. clean table + normal-week profile (also prints the H1/H4 tables)
python3 scripts/hunt.py profile
python3 scripts/hunt.py h1          # beaconing measurements
python3 scripts/hunt.py h2          # DGA bursts
python3 scripts/hunt.py h3          # tunnelling measurements
python3 scripts/hunt.py h4          # rare domains + look-alikes

# 3. deep dives: decode the tunnel, timelines, provider lead
python3 scripts/deepdive.py tunnel ctr02 acc07 rpt01 lead kiosk

# 4. detection rules and their alert counts on this week
python3 scripts/detections.py

# 5. regenerate the deliverable CSVs, then check their format
python3 scripts/emit_findings.py
python3 tools/check_hunt.py findings.csv blocklist.txt
```

Key facts used everywhere: depot log times are **IST** (attached at parse), HQ log times are
**UTC**; 57 exact duplicate depot lines are removed before counting; 3+2 damaged lines are
dropped and counted; IPs are mapped to devices with `Leases.host_at()` (BGM-CTR-02 changes IP
10.23.0.42 → 10.23.0.57 at its 20 Nov 06:10 restart). The tunnel decode reassembles 1039 base32
chunks in chunk order — 72,677 bytes, a 1,201-line CSV (1 header + 1,200 booking rows). Per the
brief, the decoded content is described in the report, not committed.

## Starter tests (2026-12-31, on this repository)

```text
test_entropy (__main__.TestComplete.test_entropy) ... ok
test_parse_hq_damaged (__main__.TestComplete.test_parse_hq_damaged) ... ok
test_parse_hq_ok (__main__.TestComplete.test_parse_hq_ok) ... ok
test_registered_domain (__main__.TestComplete.test_registered_domain) ... ok
test_host_at (__main__.TestYours.test_host_at) ... ok
test_normalise (__main__.TestYours.test_normalise) ... ok
test_parse_depot_damaged (__main__.TestYours.test_parse_depot_damaged) ... ok
test_parse_depot_ok (__main__.TestYours.test_parse_depot_ok) ... ok

----------------------------------------------------------------------
Ran 8 tests in 0.008s

OK
```

## `tools/check_hunt.py` output (2026-12-31, on the committed files)

```text
PASS  findings.csv header is exactly: finding_id,hypothesis,verdict,hostname,domain,first_seen_ist,last_seen_ist,query_count,key_metric,evidence
PASS  every row has 10 columns
PASS  finding_id values look like H-01 and are unique
PASS  hypothesis is H1, H2, H3 or H4
PASS  every hypothesis has at least one row
PASS  verdict is malicious, benign or needs_follow_up
PASS  at least four benign rows (you have 9)
PASS  every hostname is in assets.csv (or a pattern/ALL that matches one)
PASS  domain is a registered domain such as fastcdn.example
PASS  first/last seen are YYYY-MM-DD HH:MM:SS, inside the hunt window, first <= last
PASS  query_count is a whole number above 0
PASS  key_metric looks like name=value
PASS  every row has evidence (20+ characters)
PASS  blocklist.txt has domains (8)
PASS  blocklist lines are lower-case registered domains ending in .example, no wildcards
PASS  blocklist has no duplicates
PASS  blocklist does not block a company or known-vendor domain
PASS  every blocked domain appears in the logs

18 PASS, 0 FAIL
```
