# Shodan InternetDB Scraper starter: research and verification notes

Checked on 2026-12-17 against the live Apify API, the live Actor build, the Actor source, the public Apify Store listings, Shodan InternetDB probes and live Actor run output.

## Product facts

- Actor: `benthepythondev/shodan-internetdb-scraper` (id `VXFrLZAGyoS4kz5Bo`), page https://apify.com/benthepythondev/shodan-internetdb-scraper
- Live title: "Shodan Internetdb Scraper"
- Actor stats from the live API on 2026-12-17 before this job's verification runs: 131 total runs, 4 total users, 0 users in the last 30 days, 0 ratings, 0 reviews, 0 bookmarks, 1 total build. The Store markdown twin says "4 total users, 0 monthly users, 100.0% runs succeeded, 0 bookmarks" and "No ratings yet". After the three verification runs the API showed 134 total runs, 4 total users, 0 users in the last 30 days.
- Default run options from the live API: build `latest`, timeout 300 seconds, memory 512 MB. The package `actor.json` declares `minMemoryMbytes: 512` and `maxMemoryMbytes: 1024`; the starter sends `memory=512` so `apify-actor-start` is charged once.
- Latest tagged build is `1.0.1` (`TMm1cvsbBAJKWACzs`), finished 2026-07-22T01:46:08.287Z, SUCCEEDED.
- Input schema: `ipAddress` (string, default and prefill `8.8.8.8`, described as a public IPv4 address) and `maxResults` (integer 1 to 1,000, default and prefill 3); `required` is empty.
- Output: one row with `ip_address`, `ports`, `hostnames`, `vulnerabilities` (mapped from InternetDB `vulns`), `cpes`, `tags`, `source` and `scraped_at`. Empty upstream lists map to `null` in the saved row. There is no `error` field in the raw Actor output; the starter adds it.
- The Actor package `.actor/actor.json` pointed `dockerfile` and `readme` at `./Dockerfile` and `./README.md` while both files sit in `apify-actor/`. They were changed to `../Dockerfile` and `../README.md` so apify-cli 1.13 validates the package layout (the same mismatch noted for other actors in `docs/agents/build-recipe.md`). Actor source and Store listing text are unchanged.

### Live pricing (pay per event, per plan)

| Event | Free | Bronze | Silver | Gold | Platinum | Diamond |
| --- | --- | --- | --- | --- | --- | --- |
| `apify-actor-start` | $0.00005 | $0.000045 | $0.0000425 | $0.00004 | $0.0000375 | $0.000035 |
| `apify-default-dataset-item` | $0.003 | $0.0027 | $0.00255 | $0.0024 | $0.00225 | $0.0021 |

The Free plan price is $3.00 per 1,000 results. The Store page offer "from $2.40 / 1,000 results" is the Gold plan rate; Silver is $2.55, Platinum is $2.25 and Diamond is $2.10 per 1,000 results. The start event is charged once per GB of memory with a minimum of one event. The live default run options use 512 MB, so `memory=512` charges one start event.

## Source behavior verified from `shodan-internetdb-scraper/apify-actor/src/main.py`

- Reads `ipAddress` and `maxResults` with `maxResults` bounded to 1 to 1,000 (default 3).
- Builds `GET https://internetdb.shodan.io/{ipAddress}` with the IP URL-encoded and sends it with a `benthepythondev Apify Actor/1.0 (+https://apify.com/benthepythondev)` User-Agent, `accept: application/json, application/xml, text/xml, text/plain;q=0.9, */*;q=0.8`, `accept-language: en-US,en;q=0.9` and a 90 second request timeout.
- Retries up to four times with 2, 4, 6 and 8 second backoff on HTTP 408, 425, 429, 500, 502, 503, 504 and on `httpx` or timeout errors. Other status codes such as 404 break immediately, return no response and raise `RuntimeError("Shodan InternetDB did not return a usable response after retries.")`.
- Parses one JSON object (`row_mode: single`) and maps `ip` to `ip_address`, `ports` to `ports`, `hostnames` to `hostnames`, `vulns` to `vulnerabilities`, `cpes` to `cpes` and `tags` to `tags`, then adds `source: "Shodan InternetDB"` and `scraped_at` as an ISO 8601 UTC timestamp.
- Slices `rows[:maxResults]`. Because the parser returns at most one row, one run saves at most one record regardless of `maxResults` above 1. When no row is produced it raises, so there is no `no_results` sentinel row for this Actor.
- The Actor does not scan ports, execute probes, resolve DNS, inspect TLS, fetch pages or call the paid Shodan API.

## Live sample runs on December 17, 2026

- `8.8.8.8`: run `zRbmq04Q2aG7oIVBa`, dataset `ti1QlrtuH8rsMDWQl`, started 2026-12-17T11:18:26.348Z, finished 2026-12-17T11:18:29.932Z, build `TMm1cvsbBAJKWACzs` (`1.0.1`), SUCCEEDED, 1 row, charged events `apify-actor-start: 1` and `apify-default-dataset-item: 1`, input `{"ipAddress":"8.8.8.8","maxResults":1}`, `memory=512`, `maxTotalChargeUsd=0.00305`. Row: `ports [53, 443]`, `hostnames ["dns.google", "ams-admin-auth.shimizu-group.co.jp"]`, `vulnerabilities null`, `cpes null`, `tags ["pqc"]`, `source "Shodan InternetDB"`, `scraped_at "2026-12-17T11:18:29.640524+00:00"`.
- `1.1.1.1`: run `KTJ4ffzAOqfglMbLF`, dataset `c2pLNHtNnTGhWMEdi`, started 2026-12-17T11:18:35.353Z, finished 2026-12-17T11:18:38.308Z, SUCCEEDED, 1 row, charged events `apify-actor-start: 1` and `apify-default-dataset-item: 1`. Row: `ports [53, 80, 443, 2082, 2087, 2095, 8080]`, `hostnames ["wireless-webauth.nexworks.com", "one.one.one.one"]`, `vulnerabilities null`, `cpes ["cpe:/a:cloudflare:cloudflare"]`, `tags ["http3", "pqc"]`, `scraped_at "2026-12-17T11:18:37.945403+00:00"`.
- `192.0.2.1`: run `sgeQlrLt3YHArujMR`, dataset `uibNcvA7NoECGtBZK`, started 2026-12-17T11:18:38.840Z, finished 2026-12-17T11:18:41.713Z, FAILED, charged events `apify-actor-start: 1` and `apify-default-dataset-item: 0`, exit code 91. The run-sync API answered HTTP 400 with `{"error":{"type":"run-failed","message":"Actor run did not succeed (run ID: sgeQlrLt3YHArujMR, status: FAILED)."}}` because InternetDB answered HTTP 404 `{"detail":"No information available"}`. The starter saves that message in an error row with `has_error: true` while other IPs continue.

## Live upstream probes (2026-12-17)

- Direct `https://internetdb.shodan.io/<ip>` probes returned HTTP 200 for `8.8.8.8` (133 bytes), `1.1.1.1` (194 bytes), `34.195.164.63` (155 bytes), `2001:4860:4860::8888` (109 bytes), `2606:4700:4700::1111` (192 bytes) and URL-encoded `2001%3A4860%3A4860%3A%3A8888` (200). Both IPv6 addresses show the endpoint supports IPv6 even though the Actor schema description mentions public IPv4.
- `192.0.2.1` and `93.184.216.34` answered HTTP 404 with `{"detail":"No information available"}`.
- `https://internetdb.shodan.io/docs` answered HTTP 200 with the "InternetDB API" Swagger UI page. `https://internetdb.shodan.io/` root answered HTTP 404 on 2026-12-17, so the starter links the docs page, not the root.
- `https://apify.com/benthepythondev/shodan-internetdb-scraper`, its `.md` twin, its `/api/openapi` endpoint, `https://apify.com/benthepythondev`, `https://docs.apify.com/api/v2#/reference/actors/run-collection/run-sync-get-dataset-items`, `https://docs.apify.com/actors/monetize/pay-per-event`, `https://console.apify.com/settings/integrations` and `https://apify.com/agents.md` all answered HTTP 200.
- Same-publisher related pages that answered HTTP 200 and are linked: `cisa-kev-scraper`, `epss-cve-scraper`, `ipwho-is-lookup-scraper`, `dns-records-checker`, `http-headers-checker`, `feodo-malware-ips-scraper` and `sslbl-ssls-scraper`. The Actor README mentions `nvd-cve-scraper` and `osv-vulnerability-scraper`, which answered HTTP 404 on 2026-12-17, so the starter does not link them.

## Adjacent and competing Store listings (2026-12-17)

The Store search for `shodan`, `internetdb`, `shodan api` and `port scanner` returned 13 Shodan-related listings and served mostly very small usage counts, no written reviews and a wide spread of result prices. The most relevant listings are below; user counts are from each Store markdown twin or Store search result, and prices are per-plan event rates from the Store search pricing info.

| Actor | Monthly (total) users | Rating | Store price | Notes |
| --- | --- | --- | --- | --- |
| [apex-b2b-data/shodan-internetdb-cisa-kev-scanner](https://apify.com/apex-b2b-data/shodan-internetdb-cisa-kev-scanner) | 2 (3) | No ratings | from $1.05 / 1,000 results | Bulk domains and IPs via InternetDB, Google DoH DNS and CISA KEV catalog, plus 0-100 risk score; 100.0% runs succeeded; start $0.00005, result $0.0015 Free / $0.00105 Gold |
| [gmpsignal/shodan-internetdb-zero-key-ip-port-cve-scanner](https://apify.com/gmpsignal/shodan-internetdb-zero-key-ip-port-cve-scanner) | 1 (2) | No ratings | from $4.20 / 1,000 intelligence records | Queries official InternetDB JSON for ports, CPEs, hostnames, tags and CVEs; 100.0% runs succeeded; start $0.00005, record $0.006 Free / $0.0042 Gold |
| [b2b_lead_generation/shodan-internetdb-ip-scanner](https://apify.com/b2b_lead_generation/shodan-internetdb-ip-scanner) | 1 (1) | No ratings | from $2.99 / 1,000 results | Batch-scans IPs for ports, hostnames, CPEs, tags and vulnerabilities; 100.0% runs succeeded; result $0.00599 Free / $0.00299 Gold, no start event listed |
| [unrivaled_fortress/shodan-internetdb-exposure-scanner](https://apify.com/unrivaled_fortress/shodan-internetdb-exposure-scanner) | 0 (1) | No ratings | from $1.30 / 1,000 results | IPs or hostnames with exposure score from sensitive ports and vulnerability counts; 100.0% runs succeeded; start $0.0001, result $0.002 Free / $0.0013 Gold |
| [gochujang/shodan-surface-mapper](https://apify.com/gochujang/shodan-surface-mapper) | 1 (1) | No ratings | from $5.00 / 1,000 hosts scanned | Ports, services, banners, CVEs, geolocation, ASN and ISP; requires a free Shodan API key; 100.0% runs succeeded; start $0.001, host-scanned $0.005 flat |
| [onescales/port-scanner](https://apify.com/onescales/port-scanner) (adjacent) | 8 (28) | 5.00 from 3 ratings | from $10.00 / 1,000 results | Live TCP port scanner with service detection; 95.0% runs succeeded, 4 bookmarks; start $0.00005, result $0.1 Free / $0.01 Gold; reviews page shows "No written reviews yet" on 2026-12-17 |
| [benthepythondev/shodan-internetdb-scraper](https://apify.com/benthepythondev/shodan-internetdb-scraper) (ours) | 0 (4) | No ratings | from $2.40 / 1,000 results | Free $3.00 per 1,000 results; start $0.00005, result $0.003 Free / $0.0024 Gold; 100.0% runs succeeded; one `ipAddress` per run and at most one saved row |

Our Actor is priced below gmpsignal, b2b_lead_generation, gochujang and onescales on the Free plan and above apex-b2b-data and unrivaled_fortress. The category has no written reviews, so a starter that makes bulk use, error handling and the exact cost ceiling clear is a direct distribution advantage.

## Customer voice and market context

- Direct Shodan InternetDB listings had no ratings or written reviews on 2026-12-17. The closest adjacent high-rated listing, `onescales/port-scanner`, has a 5.00 average from 3 ratings and its reviews page says "No written reviews yet".
- Apify buyer review by Glunt_harris99 (5 stars) on URL Redirect Tracer & Unshortener: "Excellent! Super fast and 100% accurate. The best one I've used, congrats to the dev." at https://apify.com/bgfc97/url-redirect-tracer/reviews
- Apify buyer review by Fabiane_SILVA091 (5 stars) on the same listing: "Muito bom, funcionou da forma correta e me atendeu. E vi que o preço está ótimo, irei continuar usando pois vale apena, e compensa mais que outros. Parabéns ao desenvolvedor." at https://apify.com/bgfc97/url-redirect-tracer/reviews. The buyer says it worked correctly, the price is great compared with others and they will keep using it.
- Apify buyer preferences recorded in the engine playbook: buyers value clean data without proxy trouble, per-run spending caps and easy API or n8n use; they dislike costs that climb at scale, runs without a cost estimate and undisclosed plan limits (https://www.trustpilot.com/review/apify.com?page=3 cited in the playbook).
- Takeaway for this starter: the category is cheap per result but has tiny usage and no reviews. The friction is first-run setup, single-IP input, silent 404 failures and no cost estimate. The starter addresses all four with one command per IP list, error rows, derived filters and a printed charge cap.

## Data rights and attribution

- The Actor queries the public `https://internetdb.shodan.io/` endpoint and returns public InternetDB fields. No Shodan API key, login or account is needed for the upstream lookup.
- Only submit IP addresses you own or are authorized to assess, and respect Shodan's terms and applicable law.
- InternetDB data can lag live services. Cloud and shared-hosting addresses can list hostnames from a shared reverse DNS record, so verify consequential findings against the host or authoritative source.
- This starter is an independent MIT-licensed project and is not affiliated with or endorsed by Apify or Shodan. It links only to Apify-native pages, official Apify docs, the official Shodan InternetDB docs page and same-publisher Apify Actors.
- Keep the run ID, dataset ID, build ID and observation time with reused rows.

## Why a starter for this Actor

- No public starter repository existed for this Actor: `gh api repos/benthepythondev00/starter-shodan-internetdb-scraper` returned 404 on 2026-12-17, no `starter-shodan-internetdb-scraper` directory existed under `_marketing/ecosystem/`, and no other repository in the `benthepythondev00` account matched `shodan` or `internetdb`.
- The Actor had 0 monthly users and 4 total users on 2026-12-17 while several direct competitors already advertise batch IP input, extra CVE context or exposure scores.
- The Actor schema accepts one IP per run and returns at most one record, so a useful starter has to coordinate multiple runs. The starter does that with one run per unique IP, turns upstream 404 failures into error rows, validates IPv4 and IPv6 up front, and computes the exact worst-case charge per run and across the batch.

## What the starter adds beyond the raw Actor

| Field | Rule |
| --- | --- |
| `error` | Error text from a failed IP run, otherwise null |
| `has_error` | True when `error` is a non-empty string |
| `ip_version` | `ipv4` or `ipv6` from `ip_address`, else null |
| `port_count` | Number of integer ports in `ports` |
| `has_ports` | True when `port_count` is greater than 0 |
| `risky_ports` | Sorted intersection of `ports` with 21, 23, 445, 1433, 3389, 3306, 5432, 5900, 6379, 9200, 11211 and 27017 |
| `risky_port_count` | Number of ports in `risky_ports` |
| `has_risky_ports` | True when `risky_port_count` is greater than 0 |
| `web_ports` | Sorted intersection of `ports` with 80, 443, 8080 and 8443 |
| `web_port_count` | Number of ports in `web_ports` |
| `has_web_ports` | True when `web_port_count` is greater than 0 |
| `hostname_count` | Number of entries in `hostnames` |
| `cpe_count` | Number of entries in `cpes` |
| `tag_count` | Number of entries in `tags` |
| `vulnerability_count` | Number of entries in `vulnerabilities` |
| `has_vulnerabilities` | True when `vulnerability_count` is greater than 0 |
| `is_cloud` | True when `tags` contains `cloud` after lowercasing |
| `has_self_signed` | True when `tags` contains `self-signed` after lowercasing |
| `records_returned` | Rows returned in the run |
| `unique_ips` | Distinct non-empty `ip_address` values |
| `resolved_count` | Rows where `has_error` is false |
| `error_count` | Rows where `has_error` is true |
| `total_ports` | Sum of `port_count` across rows |
| `unique_port_count` | Distinct port numbers across every row |
| `risky_ip_count` | Rows where `has_risky_ports` is true |
| `total_vulnerabilities` | Sum of `vulnerability_count` across rows |
| `vulnerable_ip_count` | Rows where `has_vulnerabilities` is true |
| `cloud_ip_count` | Rows where `is_cloud` is true |
| `max_port_count` | Highest `port_count` in the run |
| `ipv4_count` | Rows with `ip_version` equal to `ipv4` |
| `ipv6_count` | Rows with `ip_version` equal to `ipv6` |

## Risk and compliance notes

- The starter sends only IP strings to the Apify Actor and writes only the files the user asks for. No credentials from the target hosts are collected.
- The starter never prints the Apify token. It reads `APIFY_TOKEN` or `--token` and sends it only in the Authorization header to `api.apify.com`.
- The starter contains no external checkout links, rival marketplace links or web UI files. It points to the live Apify Actor, Apify docs and the official Shodan InternetDB docs page.
- A price or listing text change is out of scope for this asset. Only the actor package metadata paths were corrected so the beta build can run.
