#!/usr/bin/env python3
"""Emit findings.csv and blocklist.txt for the hunt (numbers verified by
scripts/hunt.py and scripts/deepdive.py)."""
import csv
from pathlib import Path

KIT = Path(__file__).resolve().parent.parent

ROWS = [
    # H1 beaconing
    dict(finding_id="H-01", hypothesis="H1", verdict="malicious", hostname="BGM-CTR-02",
         domain="cdn-mirror-sync.example", first_seen_ist="2026-11-17 14:25:07",
         last_seen_ist="2026-11-22 23:59:12", query_count="1562", key_metric="median_gap_s=297.1",
         evidence="A-record queries every ~5 min (gaps 259-344 s, 100% within 20% of the median) "
                  "from 17 Nov 14:25 to the end of the week, including 568 night queries, and "
                  "continuing through the 20 Nov 06:10 restart (device IP changed 10.23.0.42 -> "
                  "10.23.0.57). The domain is not a known service and the 5-min cadence mimics the "
                  "ticket-kiosk heartbeat."),
    dict(finding_id="H-02", hypothesis="H1", verdict="benign", hostname="*-KSK-01",
         domain="ghatpath.example", first_seen_ist="2026-11-16 05:00:00",
         last_seen_ist="2026-11-22 23:25:00", query_count="1554", key_metric="median_gap_s=300.0",
         evidence="All four kiosks query api.ghatpath.example exactly every 300 s from 05:00 to "
                  "23:30 IST. Matches known_services.csv (kiosk heartbeat) and change CHG-2026-109 "
                  "which moved the heartbeat from 10 to 5 minutes on 12 Nov."),
    dict(finding_id="H-03", hypothesis="H1", verdict="benign", hostname="*-PRN-01",
         domain="gcl.internal", first_seen_ist="2026-11-16 00:01:19",
         last_seen_ist="2026-11-22 23:56:00", query_count="672", key_metric="median_gap_s=900.0",
         evidence="Every printer queries wpad.gcl.internal every 15 minutes and always gets "
                  "NXDOMAIN. Documented misconfiguration, ticket INC-2291, in known_services.csv. "
                  "Looks like regular call-backs but it is one fixed internal name."),
    dict(finding_id="H-04", hypothesis="H1", verdict="benign", hostname="*-NVR-01",
         domain="camvault.example", first_seen_ist="2026-11-16 00:00:21",
         last_seen_ist="2026-11-22 23:51:00", query_count="364", key_metric="median_gap_s=1798.0",
         evidence="All four CCTV recorders check in to cloud.camvault.example every ~30 minutes "
                  "around the clock and time.camvault.example every 6 hours, exactly as "
                  "known_services.csv describes for the CCTV cloud service."),
    dict(finding_id="H-05", hypothesis="H1", verdict="benign", hostname="HQ-SRV-FILE01",
         domain="vaultbox.example", first_seen_ist="2026-11-16 00:05:12",
         last_seen_ist="2026-11-22 23:05:00", query_count="574", key_metric="median_gap_s=206.4",
         evidence="File server queries upload.vaultbox.example hourly at about five minutes past "
                  "plus the nightly upload window 01:00-04:00 IST, matching the known_services.csv "
                  "entry for the cloud backup service."),
    dict(finding_id="H-06", hypothesis="H1", verdict="benign", hostname="HQ-SRV-BKG*",
         domain="sahyapay.example", first_seen_ist="2026-11-18 11:20:05",
         last_seen_ist="2026-11-22 23:57:00", query_count="744", key_metric="start_delay_min=20",
         evidence="Both booking servers start querying api.sahyapay.example on 18 Nov at about "
                  "11:20-11:33 IST, 20-30 minutes after change CHG-2026-118 made SahyaPay the new "
                  "payment partner at 11:00 IST. Not in known_services.csv yet - an allow-list "
                  "update is recommended, but the behaviour is explained."),

    # H2 DGA
    dict(finding_id="H-07", hypothesis="H2", verdict="malicious", hostname="HQ-LT-ACC07",
         domain="bzd4oepvbncride.example", first_seen_ist="2026-11-19 10:02:03",
         last_seen_ist="2026-11-19 18:01:00", query_count="600", key_metric="nx_names_per_burst=23",
         evidence="First DGA burst: 575 NXDOMAIN queries to 23+ machine-generated names "
                  "(entropy up to 3.77) in 10-minute bursts from 10:02, and one random domain "
                  "resolves: bzd4oepvbncride.example (25 queries). This is the domain the "
                  "provider's threat-list notice of 19 Nov points at."),
    dict(finding_id="H-08", hypothesis="H2", verdict="malicious", hostname="HQ-LT-ACC07",
         domain="vxecauqwrzert.example", first_seen_ist="2026-11-20 09:49:00",
         last_seen_ist="2026-11-20 18:28:00", query_count="865", key_metric="nx_names_per_burst=32",
         evidence="838 NXDOMAIN queries to 32 distinct random names through the day; the domain "
                  "that resolves today is vxecauqwrzert.example (27 queries) - a different C2 "
                  "domain than 19 Nov, as expected from domain-generation malware."),
    dict(finding_id="H-09", hypothesis="H2", verdict="malicious", hostname="HQ-LT-ACC07",
         domain="ijskfrgluefp.example", first_seen_ist="2026-11-21 09:53:00",
         last_seen_ist="2026-11-21 13:55:00", query_count="234", key_metric="nx_names_per_burst=17",
         evidence="221 NXDOMAIN queries to 17 distinct random names, resolving "
                  "ijskfrgluefp.example (13 queries); the DGA activity stops after 13:55 on "
                  "21 Nov. Third different C2 domain in three days."),

    # H3 tunnelling
    dict(finding_id="H-10", hypothesis="H3", verdict="malicious", hostname="HQ-SRV-RPT01",
         domain="cloudsync-backup.example", first_seen_ist="2026-11-21 01:11:41",
         last_seen_ist="2026-11-21 02:35:17", query_count="1063", key_metric="bytes_decoded=72677",
         evidence="1062 TXT queries in 84 minutes carry 1041 unique 56-character base32 labels "
                  "with chunk ids 00000-01038 and an 'end' marker, all to one unknown domain that "
                  "mimics the backup vendor. Reassembled offline: 72,677 bytes, a CSV named "
                  "bookings_nov2026.csv with 1,200 booking rows (described in HUNT-REPORT.md)."),
    dict(finding_id="H-11", hypothesis="H3", verdict="benign", hostname="ALL",
         domain="avshield.example", first_seen_ist="2026-11-16 00:01:41",
         last_seen_ist="2026-11-22 23:58:00", query_count="10326", key_metric="max_label_len=32",
         evidence="Every Windows PC sends TXT lookups of <32-char hex hash>.rep.avshield.example, "
                  "a few per hour per PC - exactly the file-reputation behaviour in "
                  "known_services.csv. High-entropy labels and TXT records look like tunnelling, "
                  "but the labels are antivirus hashes under a known vendor domain."),
    dict(finding_id="H-12", hypothesis="H3", verdict="benign", hostname="ALL",
         domain="fastcdn.example", first_seen_ist="2026-11-16 00:00:14",
         last_seen_ist="2026-11-22 23:59:48", query_count="17479", key_metric="max_label_len=8",
         evidence="Browsers generate thousands of unique sub-names like <8-char hex>.img.fastcdn."
                  "example. Many unique labels under one domain resembles tunnelling, but the "
                  "labels are exactly 8 hex characters, resolve with A records, and match the CDN "
                  "behaviour in known_services.csv."),

    # H4 rare domains
    dict(finding_id="H-13", hypothesis="H4", verdict="malicious", hostname="HQ-LT-ACC07",
         domain="invoice-viewer-pro.example", first_seen_ist="2026-11-19 09:58:14",
         last_seen_ist="2026-11-19 09:58:14", query_count="2", key_metric="minutes_before_dga=3.8",
         evidence="HQ-LT-ACC07 is the only device in the whole week to ask for "
                  "invoice-viewer-pro.example (and cdn.invoice-viewer-pro.example), 3 min 49 s "
                  "before the first DGA burst - the likely infection vector on this accounts "
                  "laptop, which was deliberately left out of the 19 Nov re-image (CHG-2026-119)."),
    dict(finding_id="H-14", hypothesis="H4", verdict="malicious", hostname="BGM-CTR-02",
         domain="ghatpaht-refunds.example", first_seen_ist="2026-11-17 14:18:52",
         last_seen_ist="2026-11-17 14:18:53", query_count="2", key_metric="minutes_before_beacon=6.2",
         evidence="Look-alike of our own domain ghatpath.example (ghatpaht), asked only by "
                  "BGM-CTR-02, with empty answers, 6 min 15 s before the beacon to "
                  "cdn-mirror-sync.example starts - a phishing visit that begins the BGM-CTR-02 "
                  "incident."),
    dict(finding_id="H-15", hypothesis="H4", verdict="malicious", hostname="BGM-CTR-02",
         domain="quickfile-share.example", first_seen_ist="2026-11-17 14:20:31",
         last_seen_ist="2026-11-17 14:20:31", query_count="1", key_metric="minutes_before_beacon=4.6",
         evidence="dl.quickfile-share.example is asked once by BGM-CTR-02 between the phishing "
                  "look-alike visit and the beacon start - a one-visit file-sharing download that "
                  "no other device makes, consistent with pulling down the payload."),
    dict(finding_id="H-16", hypothesis="H4", verdict="benign", hostname="ALL",
         domain="ghatbatmya.example", first_seen_ist="2026-11-16 08:34:28",
         last_seen_ist="2026-11-22 15:29:56", query_count="100", key_metric="devices=40",
         evidence="Name resembles ghatpath.example, but 40 different devices ask for it steadily "
                  "all week in office hours, always NOERROR - a regional news site staff browse, "
                  "not a one-device phishing visit. A real look-alike attack shows one device at "
                  "one moment (see H-14)."),
    dict(finding_id="H-17", hypothesis="H4", verdict="benign", hostname="ALL",
         domain="jobsbatmya360.example", first_seen_ist="2026-11-16 06:09:11",
         last_seen_ist="2026-11-22 22:59:53", query_count="4232", key_metric="devices=66",
         evidence="4,232 queries spread over 66 devices during office hours, all NOERROR - a "
                  "popular jobs/news portal used across the company. Its single-query typo "
                  "variants (jobsbtamya360.example, hotetlools.example, tax-wrold.example) are "
                  "one-off user typing errors that return NXDOMAIN, not DGA bursts."),
]

BLOCKLIST = [
    "# Block at both resolvers - hunt 16-22 Nov 2026 (all fictional .example names).",
    "# BGM-CTR-02 beacon C2 (H-01)",
    "cdn-mirror-sync.example",
    "# HQ-SRV-RPT01 exfiltration tunnel (H-10)",
    "cloudsync-backup.example",
    "# HQ-LT-ACC07 DGA C2 domains, one per day (H-07, H-08, H-09)",
    "bzd4oepvbncride.example",
    "vxecauqwrzert.example",
    "ijskfrgluefp.example",
    "# infection vectors / phishing (H-13, H-14, H-15)",
    "invoice-viewer-pro.example",
    "ghatpaht-refunds.example",
    "quickfile-share.example",
]

with open(KIT / "findings.csv", "w", encoding="utf-8", newline="") as f:
    w = csv.writer(f)
    w.writerow(["finding_id", "hypothesis", "verdict", "hostname", "domain", "first_seen_ist",
                "last_seen_ist", "query_count", "key_metric", "evidence"])
    for r in ROWS:
        w.writerow([r[c] for c in ("finding_id", "hypothesis", "verdict", "hostname", "domain",
                                   "first_seen_ist", "last_seen_ist", "query_count", "key_metric",
                                   "evidence")])

with open(KIT / "blocklist.txt", "w", encoding="utf-8") as f:
    f.write("\n".join(BLOCKLIST) + "\n")

print(f"findings.csv: {len(ROWS)} rows, benign={sum(r['verdict'] == 'benign' for r in ROWS)}, "
      f"malicious={sum(r['verdict'] == 'malicious' for r in ROWS)}")
print(f"blocklist.txt: {len([d for d in BLOCKLIST if not d.startswith('#')])} domains")
