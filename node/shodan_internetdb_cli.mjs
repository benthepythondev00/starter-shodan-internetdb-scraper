#!/usr/bin/env node
// Zero-dependency CLI starter for the Shodan InternetDB Apify Actor.
//
// Usage:
//   export APIFY_TOKEN="apify_api_..."
//   node node/shodan_internetdb_cli.mjs
//   node node/shodan_internetdb_cli.mjs --ip 8.8.8.8 --ip 1.1.1.1
//   node node/shodan_internetdb_cli.mjs --ips-file ips.txt
//   node node/shodan_internetdb_cli.mjs --output hosts.json --csv hosts.csv
//   node node/shodan_internetdb_cli.mjs --dry-run

import { readFileSync, writeFileSync } from "node:fs";
import { isIP } from "node:net";

const ACTOR_ID = "benthepythondev~shodan-internetdb-scraper";
const API_BASE = "https://api.apify.com/v2";
const PRODUCT_URL = "https://apify.com/benthepythondev/shodan-internetdb-scraper";
const TOKEN_URL = "https://console.apify.com/settings/integrations";
const DEFAULT_IP = "8.8.8.8";
const MAX_IPS = 1000;
const START_EVENT_USD = 0.00005;
const RESULT_EVENT_USD = 0.003;
const RESULTS_PER_RUN = 1;
const DEFAULT_MEMORY_MB = 512;
const MIN_MEMORY_MB = 512;
const MAX_MEMORY_MB = 1024;
const MAX_RESULTS = 1;
const SOURCE_NAME = "Shodan InternetDB";
const RISKY_PORTS = [21, 23, 445, 1433, 3389, 3306, 5432, 5900, 6379, 9200, 11211, 27017];
const WEB_PORTS = [80, 443, 8080, 8443];

const ACTOR_FIELDS = [
  "ip_address",
  "ports",
  "hostnames",
  "vulnerabilities",
  "cpes",
  "tags",
  "source",
  "scraped_at",
];

const DERIVED_FIELDS = [
  "error",
  "has_error",
  "ip_version",
  "port_count",
  "has_ports",
  "risky_ports",
  "risky_port_count",
  "has_risky_ports",
  "web_ports",
  "web_port_count",
  "has_web_ports",
  "hostname_count",
  "cpe_count",
  "tag_count",
  "vulnerability_count",
  "has_vulnerabilities",
  "is_cloud",
  "has_self_signed",
  "records_returned",
  "unique_ips",
  "resolved_count",
  "error_count",
  "total_ports",
  "unique_port_count",
  "risky_ip_count",
  "total_vulnerabilities",
  "vulnerable_ip_count",
  "cloud_ip_count",
  "max_port_count",
  "ipv4_count",
  "ipv6_count",
];

const CSV_COLUMNS = [...ACTOR_FIELDS, ...DERIVED_FIELDS];

class ActorRunFailed extends Error {}

function cleanIps(ips = null) {
  if (ips === null || ips === undefined) return [];
  const items = Array.isArray(ips) ? ips : [ips];
  const out = [];
  for (const item of items) {
    if (item === null || item === undefined) continue;
    const raw = String(item).trim();
    if (!raw) continue;
    if (!out.includes(raw)) out.push(raw);
  }
  return out.slice(0, MAX_IPS);
}

function ipVersion(value) {
  if (typeof value !== "string") return null;
  const text = value.trim();
  if (!text) return null;
  const version = isIP(text);
  if (version === 4) return "ipv4";
  if (version === 6) return "ipv6";
  return null;
}

function parseIntStrict(value, fallback) {
  if (typeof value === "boolean") return fallback;
  if (typeof value === "number" && Number.isFinite(value)) return Math.trunc(value);
  if (typeof value === "string" && /^[+-]?\d+$/.test(value.trim())) {
    return Number.parseInt(value.trim(), 10);
  }
  return fallback;
}

function buildInput(ip = DEFAULT_IP) {
  const cleaned = cleanIps([ip]);
  const chosen = cleaned.length ? cleaned[0] : DEFAULT_IP;
  return { ipAddress: chosen, maxResults: MAX_RESULTS };
}

function startEvents(memoryMb = DEFAULT_MEMORY_MB) {
  return Math.max(1, Math.ceil(Number(memoryMb) / 1024));
}

function perRunCap(memoryMb = DEFAULT_MEMORY_MB) {
  const raw = startEvents(memoryMb) * START_EVENT_USD + RESULTS_PER_RUN * RESULT_EVENT_USD;
  return Number(raw.toFixed(6));
}

function estimateCap(ips, memoryMb = DEFAULT_MEMORY_MB) {
  const count = cleanIps(ips).length || 1;
  return Number((count * perRunCap(memoryMb)).toFixed(6));
}

function chargePerRun(totalMaxCharge, count, memoryMb = DEFAULT_MEMORY_MB) {
  if (totalMaxCharge === null || totalMaxCharge === undefined) return perRunCap(memoryMb);
  const runs = Math.max(1, Math.trunc(count));
  return Math.floor((Number(totalMaxCharge) / runs) * 1e5 + 1e-9) / 1e5;
}

function buildRunUrl(maxChargeUsd = null, timeoutSecs = null, memoryMb = null, apiBase = API_BASE) {
  const params = new URLSearchParams();
  if (maxChargeUsd !== null) params.set("maxTotalChargeUsd", Number(maxChargeUsd).toFixed(5));
  if (timeoutSecs !== null) params.set("timeout", String(Number.parseInt(timeoutSecs, 10)));
  if (memoryMb !== null) params.set("memory", String(Number.parseInt(memoryMb, 10)));
  const query = params.toString();
  return `${apiBase}/acts/${ACTOR_ID}/run-sync-get-dataset-items${query ? `?${query}` : ""}`;
}

function listValue(value) {
  return Array.isArray(value) ? value : [];
}

function intPorts(value) {
  const out = [];
  for (const item of listValue(value)) {
    if (typeof item === "boolean") continue;
    if (typeof item === "number" && Number.isInteger(item)) out.push(item);
    if (typeof item === "string" && /^[+-]?\d+$/.test(item.trim())) {
      out.push(Number.parseInt(item.trim(), 10));
    }
  }
  return out;
}

function riskyPortsFor(ports) {
  return [...new Set(ports.filter((port) => RISKY_PORTS.includes(port)))].sort((a, b) => a - b);
}

function webPortsFor(ports) {
  return [...new Set(ports.filter((port) => WEB_PORTS.includes(port)))].sort((a, b) => a - b);
}

function errorRow(ip, message) {
  return {
    ip_address: ip,
    ports: null,
    hostnames: null,
    vulnerabilities: null,
    cpes: null,
    tags: null,
    source: SOURCE_NAME,
    scraped_at: null,
    error: message,
  };
}

function rowFields(row) {
  const ports = intPorts(row.ports);
  const risky = riskyPortsFor(ports);
  const web = webPortsFor(ports);
  const hostnames = listValue(row.hostnames);
  const cpes = listValue(row.cpes);
  const tags = listValue(row.tags);
  const vulnerabilities = listValue(row.vulnerabilities);
  const loweredTags = new Set(tags.map((tag) => String(tag).trim().toLowerCase()));
  let error = row.error;
  if (error !== null && error !== undefined && (typeof error !== "string" || !error.trim())) {
    error = null;
  }
  if (error === undefined) error = null;
  const hasError = typeof error === "string" && Boolean(error.trim());
  return {
    error,
    has_error: hasError,
    ip_version: ipVersion(row.ip_address),
    port_count: ports.length,
    has_ports: ports.length > 0,
    risky_ports: risky,
    risky_port_count: risky.length,
    has_risky_ports: risky.length > 0,
    web_ports: web,
    web_port_count: web.length,
    has_web_ports: web.length > 0,
    hostname_count: hostnames.length,
    cpe_count: cpes.length,
    tag_count: tags.length,
    vulnerability_count: vulnerabilities.length,
    has_vulnerabilities: vulnerabilities.length > 0,
    is_cloud: loweredTags.has("cloud"),
    has_self_signed: loweredTags.has("self-signed"),
  };
}

function cleanString(value) {
  return value === null || value === undefined ? "" : String(value).trim();
}

function runStats(rows) {
  const ips = new Set(rows.map((row) => cleanString(row.ip_address)).filter(Boolean));
  const allPorts = new Set();
  for (const row of rows) {
    for (const port of intPorts(row.ports)) allPorts.add(port);
  }
  let totalPorts = 0;
  let totalVulnerabilities = 0;
  let maxPortCount = 0;
  for (const row of rows) {
    const portCount = parseIntStrict(row.port_count, 0);
    totalPorts += portCount;
    if (portCount > maxPortCount) maxPortCount = portCount;
    totalVulnerabilities += parseIntStrict(row.vulnerability_count, 0);
  }
  return {
    records_returned: rows.length,
    unique_ips: ips.size,
    resolved_count: rows.filter((row) => row.has_error === false).length,
    error_count: rows.filter((row) => row.has_error === true).length,
    total_ports: totalPorts,
    unique_port_count: allPorts.size,
    risky_ip_count: rows.filter((row) => row.has_risky_ports === true).length,
    total_vulnerabilities: totalVulnerabilities,
    vulnerable_ip_count: rows.filter((row) => row.has_vulnerabilities === true).length,
    cloud_ip_count: rows.filter((row) => row.is_cloud === true).length,
    max_port_count: maxPortCount,
    ipv4_count: rows.filter((row) => row.ip_version === "ipv4").length,
    ipv6_count: rows.filter((row) => row.ip_version === "ipv6").length,
  };
}

function normalizeRows(rows) {
  const normalized = [];
  for (const row of rows) {
    if (row === null || typeof row !== "object" || Array.isArray(row)) continue;
    normalized.push({ ...row, ...rowFields(row) });
  }
  const stats = runStats(normalized);
  return normalized.map((row) => ({ ...row, ...stats }));
}

function csvCell(value) {
  if (value === null || value === undefined) return "";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (Array.isArray(value)) {
    if (value.some((item) => item !== null && typeof item === "object")) {
      return JSON.stringify(value);
    }
    return value
      .filter((item) => item !== null && item !== undefined)
      .map(csvCell)
      .join("; ");
  }
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

function csvValue(text) {
  if (/[",\r\n]/.test(text)) return `"${text.replaceAll('"', '""')}"`;
  return text;
}

function writeCsv(rows, path) {
  const lines = [CSV_COLUMNS.join(",")];
  for (const row of rows) {
    lines.push(CSV_COLUMNS.map((column) => csvValue(csvCell(row[column]))).join(","));
  }
  writeFileSync(path, `${lines.join("\n")}\n`, "utf8");
}

function readIpsFile(path) {
  const out = [];
  for (const line of readFileSync(path, "utf8").split(/\r?\n/)) {
    const text = line.trim();
    if (!text || text.startsWith("#")) continue;
    out.push(text);
  }
  return out;
}

function summarize(rows) {
  if (!rows.length) return "0 IP records returned";
  const stats = runStats(rows);
  return (
    `${stats.records_returned} IP record(s), ` +
    `${stats.resolved_count} resolved, ` +
    `${stats.error_count} error(s), ` +
    `${stats.total_vulnerabilities} vulnerability match(es)`
  );
}

function parseArgs(argv) {
  const args = {
    ip: null,
    ipsFile: null,
    maxCharge: null,
    timeout: null,
    memory: DEFAULT_MEMORY_MB,
    token: null,
    output: null,
    csvPath: null,
    dryRun: false,
  };
  const valueFlags = new Map([
    ["--ip", "ip"],
    ["--ips-file", "ipsFile"],
    ["--max-charge", "maxCharge"],
    ["--timeout", "timeout"],
    ["--memory", "memory"],
    ["--token", "token"],
    ["--output", "output"],
    ["--csv", "csvPath"],
  ]);
  for (let i = 0; i < argv.length; i += 1) {
    const item = argv[i];
    if (item === "--dry-run") {
      args.dryRun = true;
      continue;
    }
    if (item === "--help" || item === "-h") {
      printHelp();
      process.exit(0);
    }
    if (!valueFlags.has(item)) {
      fail(`unknown option ${item}`);
    }
    const key = valueFlags.get(item);
    i += 1;
    if (i >= argv.length) fail(`${item} requires a value`);
    const raw = argv[i];
    if (["timeout", "memory"].includes(key)) {
      if (!/^-?\d+$/.test(raw)) fail(`${item} requires an integer`);
      args[key] = Number.parseInt(raw, 10);
    } else if (key === "maxCharge") {
      const num = Number(raw);
      if (!Number.isFinite(num)) fail(`${item} requires a number`);
      args[key] = num;
    } else if (key === "ip") {
      if (!Array.isArray(args.ip)) args.ip = [];
      args.ip.push(raw);
    } else {
      args[key] = raw;
    }
  }
  return args;
}

function printHelp() {
  console.log(
    [
      "Inspect IPv4 and IPv6 hosts with the Shodan InternetDB Apify Actor.",
      "",
      "Options:",
      `  --ip ADDR               IPv4 or IPv6 address to inspect; repeat for up to ${MAX_IPS} IPs (default ${DEFAULT_IP})`,
      "  --ips-file FILE         Read IP addresses from a text file, one per line, ignoring blank lines and # comments",
      "  --max-charge USD        Total Apify maxTotalChargeUsd ceiling across all runs; defaults to the computed worst case",
      "  --timeout SECS          Apify run timeout in seconds per IP run",
      `  --memory MB             Apify run memory in MB, ${MIN_MEMORY_MB}-${MAX_MEMORY_MB} (default ${DEFAULT_MEMORY_MB})`,
      "  --token TOKEN           Apify token (default: APIFY_TOKEN environment variable)",
      "  --output FILE           Write the full JSON rows to this file",
      "  --csv FILE              Write a flat CSV to this file",
      "  --dry-run               Print the requests without calling Apify",
      "",
      `Actor page: ${PRODUCT_URL}`,
    ].join("\n"),
  );
}

function fail(message) {
  console.error(`Input error: ${message}`);
  process.exit(2);
}

async function fetchRows(ip, token, maxChargeUsd, timeoutSecs, memoryMb) {
  const url = buildRunUrl(maxChargeUsd, timeoutSecs, memoryMb);
  let response;
  try {
    response = await fetch(url, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
        "User-Agent": "starter-shodan-internetdb-scraper/1.0",
      },
      body: JSON.stringify(buildInput(ip)),
      signal: AbortSignal.timeout(900000),
    });
  } catch (error) {
    throw new Error(`Could not reach the Apify API: ${error.message}`);
  }
  const text = await response.text();
  if (!response.ok) {
    let errorType = null;
    let message = null;
    try {
      const detail = JSON.parse(text);
      if (detail && typeof detail === "object" && detail.error && typeof detail.error === "object") {
        errorType = detail.error.type;
        message = detail.error.message;
      }
    } catch {
      // keep the raw text fallback below
    }
    if (response.status === 400 && errorType === "run-failed") {
      throw new ActorRunFailed(message || text.slice(0, 500));
    }
    throw new Error(
      `Apify API returned HTTP ${response.status}: ${message || text.slice(0, 500)}`,
    );
  }
  let payload;
  try {
    payload = JSON.parse(text);
  } catch {
    throw new Error(`Unexpected response from the Apify API: ${text.slice(0, 500)}`);
  }
  if (!Array.isArray(payload)) {
    throw new Error(`Unexpected response from the Apify API: ${text.slice(0, 500)}`);
  }
  return payload;
}

async function runAll(ips, token, maxChargeUsd, timeoutSecs, memoryMb) {
  const perRun = chargePerRun(maxChargeUsd, ips.length, memoryMb);
  const rows = [];
  for (const ip of ips) {
    try {
      rows.push(...(await fetchRows(ip, token, perRun, timeoutSecs, memoryMb)));
    } catch (error) {
      if (error instanceof ActorRunFailed) {
        rows.push(errorRow(ip, error.message));
      } else {
        throw error;
      }
    }
  }
  return rows;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.memory < MIN_MEMORY_MB || args.memory > MAX_MEMORY_MB) {
    fail(`--memory must be between ${MIN_MEMORY_MB} and ${MAX_MEMORY_MB}`);
  }
  let rawIps = Array.isArray(args.ip) ? [...args.ip] : [];
  if (args.ipsFile) {
    try {
      rawIps = rawIps.concat(readIpsFile(args.ipsFile));
    } catch (error) {
      fail(`could not read --ips-file: ${error.message}`);
    }
  }
  let ips = cleanIps(rawIps);
  if (!ips.length) ips = [DEFAULT_IP];
  for (const ip of ips) {
    if (ipVersion(ip) === null) {
      fail(`${ip} is not a valid IPv4 or IPv6 address`);
    }
  }
  if (args.maxCharge !== null && !(args.maxCharge > 0)) {
    fail("--max-charge must be greater than 0");
  }
  const computedCap = estimateCap(ips, args.memory);
  const perRun = chargePerRun(args.maxCharge, ips.length, args.memory);
  if (!(perRun > 0)) {
    fail("--max-charge is too small for the requested IP count");
  }
  const effectiveTotal = Number((perRun * ips.length).toFixed(6));
  const requests = ips.map((ip) => ({
    url: buildRunUrl(perRun, args.timeout, args.memory),
    input: buildInput(ip),
  }));
  if (args.dryRun) {
    console.log(
      JSON.stringify(
        {
          requests,
          max_total_charge_usd: effectiveTotal,
          max_charge_per_run_usd: perRun,
          estimated_max_charge_usd: computedCap,
          estimated_max_rows: ips.length,
        },
        null,
        2,
      ),
    );
    return;
  }
  const token = args.token || process.env.APIFY_TOKEN || "";
  if (!token) {
    console.error(
      `Missing APIFY_TOKEN. Get a free token at ${TOKEN_URL} and export APIFY_TOKEN.`,
    );
    process.exit(2);
  }
  let rows;
  try {
    rows = await runAll(ips, token, args.maxCharge, args.timeout, args.memory);
  } catch (error) {
    console.error(error.message);
    process.exit(1);
  }
  const normalized = normalizeRows(rows);
  if (args.output) {
    writeFileSync(args.output, `${JSON.stringify(normalized, null, 2)}\n`, "utf8");
  }
  if (args.csvPath) {
    writeCsv(normalized, args.csvPath);
  }
  if (args.output || args.csvPath) {
    console.error(summarize(normalized));
    if (args.output) console.error(`JSON: ${args.output}`);
    if (args.csvPath) console.error(`CSV: ${args.csvPath}`);
  } else {
    console.log(JSON.stringify(normalized, null, 2));
  }
}

await main();
