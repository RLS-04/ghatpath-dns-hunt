# Threat Hunt Report — Ghatpath Coach Lines DNS, 16–22 November 2026 (fictional)

Prepared by: _[your name]_ · Hunt window: Mon 16 Nov 00:00 IST – Sun 22 Nov 23:59 IST ·
Data: 120,605 queries from 87 devices on two resolvers · All names/addresses are fictional.

## Summary (for the security lead)

Three devices are compromised. **BGM-CTR-02** (Belagavi counter PC, the "slow" one) visited a
phishing look-alike of our domain on 17 Nov 14:18 IST, downloaded a file, and has called
`cdn-mirror-sync.example` every ~5 minutes ever since — through Friday's restart. **HQ-LT-ACC07**
(accounts laptop, skipped by last week's re-image) fetched a fake "invoice viewer" on 19 Nov and
then ran a DGA that resolved a different C2 domain each day — this is the provider's 19 Nov
threat-list warning. **HQ-SRV-RPT01** exfiltrated **72,677 bytes — 1,200 customer booking rows**
(`bookings_nov2026.csv`) through a DNS TXT tunnel to `cloudsync-backup.example` on 21 Nov
01:11–02:35 IST. Recommended now: isolate all three devices, block 8 domains (`blocklist.txt`),
keep the logs. All numbers below reproduce with `scripts/hunt.py`, `scripts/deepdive.py`,
`scripts/detections.py`.

## How the week was prepared (one clean table)

Both logs parsed with `starter/dnshunt.py` (all 8 tests pass). Depot timestamps attached IST on
parse, HQ converted from UTC. Exact duplicate raw lines removed **before** any counting; damaged
lines dropped and counted; every query mapped to a hostname with `Leases.host_at()` (lease
windows, not raw IPs). Result: **120,605 records, 87 devices, 22,016 distinct names, 0 records
without a hostname.** Dropped: 3 damaged HQ lines, 2 damaged depot lines, 57 exact duplicate
depot lines (see "Problems in the logs").

## H1 — Beaconing: **CONFIRMED** (BGM-CTR-02 → cdn-mirror-sync.example)

**Method:** for every device+domain pair with ≥20 queries, computed inter-query gap statistics,
night coverage and regularity, then compared with the known_services.csv expectations.

| Device | Domain | Queries | Median gap | Regularity | Span | Night queries |
| --- | --- | --- | --- | --- | --- | --- |
| **BGM-CTR-02** | **cdn-mirror-sync.example** | **1562** | **297.1 s** | **100%** | **129.6 h** | **568** |
| *-KSK-01 (4 kiosks) | ghatpath.example | 1554 each | 300.0 s | 100% | 162.4 h | 294 |
| *-PRN-01 (7 printers) | gcl.internal (wpad) | 672 each | 900.0 s | 99–100% | 167.8 h | 252 |
| *-NVR-01 (4 recorders) | camvault.example | 364 each | 1798 s | 87–89% | 167.5 h | 140 |
| HQ-SRV-FILE01 | vaultbox.example | 574 | 206.4 s | 12% | 167.0 h | 469 |

The kiosks, printers, CCTV recorders and file server behave exactly as `known_services.csv`
describes (kiosk heartbeat every 5 min — moved from 10 min by **CHG-2026-109**; wpad NXDOMAIN
every 15 min = ticket INC-2291; camvault every 30 min; vaultbox hourly at ~5 past). **BGM-CTR-02
does not**: `cdn-mirror-sync.example` is no known service, its name imitates our CDN vendor, and
the device is a *counter PC* that should mostly resolve booking and printer names. The beacon runs
day and night, and **continued through the 20 Nov 06:10 restart** — the malware persisted. The
"very slow since Tuesday" complaint fits: the beacon began **Tuesday 17 Nov 14:25 IST**.

## H2 — Domain generation: **CONFIRMED** (HQ-LT-ACC07)

**Method:** distinct NXDOMAIN names per device per 10-minute bucket, mean Shannon entropy of the
queried labels, then what *resolves* around the bursts.

| Day | NXDOMAIN queries | Distinct names | Entropy max | Burst window (IST) | Domain that resolved (C2) |
| --- | --- | --- | --- | --- | --- |
| Wed 19 Nov | 575 | 23 | 3.77 | 10:02 → 18:01 | **bzd4oepvbncride.example** (25) |
| Thu 20 Nov | 838 | 32 | 3.77 | 09:49 → 18:28 | **vxecauqwrzert.example** (27) |
| Fri 21 Nov | 221 | 17 | 3.77 | 09:53 → 13:55 | **ijskfrgluefp.example** (13) |

Names like `wzuitwzqincull.example`, `mcnfhglguoswtdev.example` are machine-generated (entropy
≈3.8 vs ≈2.2 for real brands); each generated name is retried every ~20 minutes until one
resolves, then the C2 domain is used — a new one every day. **This answers the provider's
notice**: the threat-listed domain contacted from head office on 19 November was
`bzd4oepvbncride.example`, asked by **HQ-LT-ACC07** (the only device in the company that queried
it). Note **CHG-2026-119**: ACC01–03 were re-imaged on 19 Nov; **ACC07 was "booked for next
week"** — the infected laptop is the one that was left for later.

## H3 — DNS tunnelling: **CONFIRMED** (HQ-SRV-RPT01 → cloudsync-backup.example)

**Method:** per device+domain: TXT volume, unique sub-names, longest label, entropy; then offline
reassembly of the flagged session (no external look-ups, nothing published).

`HQ-SRV-RPT01` (the reporting server) sent **1062 TXT queries in 84 minutes** (21 Nov
01:11:41 → 02:35:17 IST) carrying 1041 unique 52–56 character base32 labels shaped
`<data>.<chunk 00000-01038>.k7q2.t.cloudsync-backup.example`, ending with an `end` marker, after
one A-record "handshake". The domain mimics our backup vendor (vaultbox) but is not it.

**What was hidden (described, not published):** reassembled in chunk order and base32-decoded on
an offline machine = **72,677 bytes**, 100% printable UTF-8 text — a CSV file whose first line
names it `bookings_nov2026.csv`, then 1,200 data rows with columns
`booking_id, travel_date, route, coach, seat, fare_inr, channel, passenger_ref` (booking IDs
GB-2611001…GB-2612200, travel dates 2026-11-02…2026-11-23). Per the brief, at most three lines
are shown:

```text
bookings_nov2026.csvbooking_id,travel_date,route,coach,seat,fare_inr,channel,passenger_ref
GB-2611001,2026-11-02,KLP-BGM,GC-120,L6,990,callcentre,P-348759
GB-2611002,2026-11-09,KLP-BOM,GC-111,U2,799,web,P-142804
```

The timing matters: the patch window **CHG-2026-123** ended ~00:58 IST; the tunnel started at
01:11. All 1039 chunks arrived — nothing was lost.

## H4 — Rare and new domains: **CONFIRMED** (two infection moments found)

**Method:** domains queried by exactly one device all week; edit-distance look-alikes of our own
and vendor domains; then what happened next on that device.

| Domain | Device | When (IST) | Why it is malicious |
| --- | --- | --- | --- |
| `invoice-viewer-pro.example` (+ cdn.) | HQ-LT-ACC07 | 19 Nov 09:58:14 (2 queries) | Only device all week; a fake "invoice viewer" tool on an accounts laptop **3 min 49 s before** the first DGA burst — the likely initial access |
| `ghatpaht-refunds.example` (+ www.) | BGM-CTR-02 | 17 Nov 14:18:52 (2 queries) | Look-alike of `ghatpath.example` (transposed letters), only device all week, **6 min 15 s before** the beacon starts — phishing visit |
| `dl.quickfile-share.example` | BGM-CTR-02 | 17 Nov 14:20:31 (1 query) | One-visit download from a file-share site, between the phishing visit and the beacon — the payload |

### Timeline of the compromised devices (IST)

**BGM-CTR-02** (Belagavi counter PC; DHCP IP 10.23.0.42 → 10.23.0.57 after the 20 Nov restart)

| When | What |
| --- | --- |
| Tue 17 Nov 14:18:52 | `ghatpaht-refunds.example` + www. — phishing look-alike (H-14) |
| Tue 17 Nov 14:20:31 | `dl.quickfile-share.example` — payload download (H-15) |
| Tue 17 Nov 14:25:07 | **Beacon to `cdn-mirror-sync.example` starts, ~every 5 min** (H-01) |
| Wed–Thu | Beacon continues day and night; depot reports the PC "very slow since Tuesday" |
| Fri 20 Nov 06:10 | Staff restart (CHG-2026-121, INC-2307). Beacon **continues after reboot**; device gets a new lease, IP 10.23.0.57 |
| Fri–Sun | Beacon uninterrupted until the log ends Sun 22 Nov 23:59 |

**HQ-LT-ACC07** (accounts laptop; DHCP)

| When | What |
| --- | --- |
| Wed 19 Nov 09:58:14 | `invoice-viewer-pro.example` + cdn. — fake tool (H-13) |
| Wed 19 Nov 10:02:03 | First DGA burst; resolves `bzd4oepvbncride.example` — the provider's 19 Nov threat-list domain |
| Thu 20 Nov 09:49–18:28 | Bursts; resolves `vxecauqwrzert.example` |
| Fri 21 Nov 09:53–13:55 | Bursts; resolves `ijskfrgluefp.example`; DGA stops after 13:55 (laptop shut down?) |

**HQ-SRV-RPT01** (reporting server; static IP)

| When | What |
| --- | --- |
| All week | Quiet: gcl.internal, timesource, osupdates, ghatpath only |
| Sat 21 Nov 00:30–00:58 | CHG-2026-123 patch window (context) |
| Sat 21 Nov 01:11:41–02:35:17 | **DNS TXT tunnel to `cloudsync-backup.example` — 72,677 bytes out (H-10)** |

## What left the network

**72,677 bytes** from **HQ-SRV-RPT01** on **21 Nov 01:11–02:35 IST**, hidden in DNS TXT queries to
`cloudsync-backup.example`. Content: the November bookings export — **1,200 rows of customer
booking data** (booking reference, travel date, route, coach, seat, fare in INR, sales channel,
passenger reference). No other device sent any tunnel-like traffic; the BGM-CTR-02 beacon (1562
A-queries) and ACC07 C2 sessions are control traffic, and their logs show no bulk transfer.

## Benign look-alikes ruled out (and why)

| Look-alike | Why it is normal |
| --- | --- |
| Kiosks → `api.ghatpath.example` every 300 s | Known kiosk heartbeat; 5-min cadence explained by CHG-2026-109 (12 Nov) |
| Printers → `wpad.gcl.internal` NXDOMAIN every 900 s | Documented misconfiguration, ticket INC-2291 (known_services.csv) |
| CCTV recorders → `camvault.example` every ~30 min | Matches known_services.csv exactly |
| HQ-SRV-FILE01 → `vaultbox.example` hourly at ~5 past | Matches known_services.csv (backup check + nightly upload) |
| BKG01/BKG02 → `sahyapay.example` from 18 Nov 11:20 | New payment partner live at 11:00 that day (CHG-2026-118) — add to known_services |
| All Windows PCs → `avshield.example` TXT 32-hex labels | Antivirus file-reputation hashes (known_services.csv); labels exactly 32 chars |
| Browsers → `<8-hex>.img.fastcdn.example` | CDN pattern in known_services.csv; labels exactly 8 hex chars |
| 66 devices → `jobsbatmya360.example`, 40 devices → `ghatbatmya.example` | Office-hours browsing of a popular portal/news site; steady all week, always NOERROR — not a one-device pattern |
| Single NXDOMAIN typos (`jobsbtamya360`, `hotetlools`, `tax-wrold`…) | 1–2 names, isolated, no burst, no resolve — human typing errors |

An attacker could not hide inside these: the beacons are pinned to allow-listed domains with
fixed cadences, and the "busy" domains are queried by dozens of devices in office hours, never by
one device alone at 03:00.

## Problems in the logs and how they were handled

1. **Time zones differ:** the HQ resolver logs UTC (`…T07:18:07.400Z`), the depot appliance logs
   local IST with no marker (`2026-11-16 00:00:11`). Handled by attaching IST at depot parse time
   and converting HQ on load; every comparison and report time is IST. (Test: a depot line
   `00:00:11` is `18:30:11Z` the previous day.)
2. **Exact duplicate lines:** 57 duplicated depot lines (0 in HQ). Removed before counting, so
   query counts are not inflated.
3. **Damaged lines:** 3 truncated HQ JSON lines, 2 depot lines with missing fields — dropped and
   counted (5 total, <0.01%).
4. **IP addresses are not devices:** laptops/counter PCs change DHCP leases; **BGM-CTR-02 held
   10.23.0.42 until the 20 Nov 06:10 restart, then 10.23.0.57**. Every query was mapped through
   `Leases.host_at()` (lease interval + static table) — 0 records unattributable; the beacon
   correctly stays one device across the IP change.
5. **Name normalisation:** the depot appliance logs names exactly as sent (`Api.Ghatpath.Example.`
   vs `api.ghatpath.example`) — lower-cased and trailing dots stripped before counting.
6. **Coverage:** first/last record per log matches the window; 0 queries outside 16–22 Nov;
   no missing hours were found (checked per-day totals on all three compromised devices).

## Recommendations

**Now (today):**
1. Isolate and rebuild **BGM-CTR-02** (malware survived a reboot — image, don't clean), and check
   what else the Belagavi user downloaded.
2. Isolate and rebuild **HQ-LT-ACC07** — it was skipped by CHG-2026-119; do not wait for next week.
3. Investigate **HQ-SRV-RPT01**: how the tunnel process ran right after the patch window, who can
   read the bookings database, rotate credentials the server holds.
4. Deploy `blocklist.txt` (8 domains) at both resolvers; tell the provider you found the 19 Nov
   source (HQ-LT-ACC07 behind the shared public IP).
5. Assume `bookings_nov2026.csv` (1,200 customer records incl. fare and passenger references) is
   disclosed — legal/privacy review, and notify per company policy. Treat the phishing domain
   `ghatpaht-refunds.example` as active: warn staff and check mail logs for messages linking to it.

**Next week / so the next hunt is easier:**
6. Run the three rules in `detections.md` daily; add `api.sahyapay.example` to
   `known_services.csv` (CHG-2026-118) and keep the change log feeding the allow-list.
7. Fix `wpad.gcl.internal` (INC-2291) so 672 NXDOMAIN/week per printer stops burying real NXDOMAIN
   noise.
8. Sync the depot resolver's clock to NTP and log its time zone, or log UTC with an explicit
   marker; write exactly-once logs (no duplicates); alert on damaged-line counts.
9. Restrict which domains servers may resolve (RPT01 needs ~5 domains — a tunnel to anything else
   would then be impossible); log TXT answers at both resolvers; block external DoH.
10. The provider warning took a week to reach a hunt because head office shares one public IP —
   put per-device egress logging (or per-site NAT pools) in place so the next warning names a
    device, not a building.
