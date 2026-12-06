#!/usr/bin/env node
// certwatch — watch TLS certificates and domain registrations for expiry.
//
// Point it at hosts; it connects, reads each certificate and (optionally) the
// domain's RDAP registration, and prints how many days are left with a status.
// Exit code is non-zero when anything is critical or expired, so it drops
// straight into cron or a CI gate.
//
//   certwatch example.com www.example.org
//   certwatch --domains example.com         # also check registration expiry
//   certwatch --json example.com            # machine-readable
//   certwatch --warning 45 --critical 10 example.com

import { fetchCertificate } from "../lib/tls.js";
import { lookupDomain } from "../lib/rdap.js";
import { check, worst, DEFAULT_THRESHOLDS } from "../lib/status.js";

function parseArgs(argv) {
  const opts = { hosts: [], json: false, domains: false, thresholds: { ...DEFAULT_THRESHOLDS } };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--json") opts.json = true;
    else if (a === "--domains") opts.domains = true;
    else if (a === "--warning") opts.thresholds.warning = +argv[++i];
    else if (a === "--critical") opts.thresholds.critical = +argv[++i];
    else if (a === "-h" || a === "--help") opts.help = true;
    else if (a.startsWith("-")) throw new Error(`unknown option ${a}`);
    else opts.hosts.push(a);
  }
  return opts;
}

const HELP = `certwatch — TLS certificate and domain expiry monitor

Usage: certwatch [options] <host...>

Options:
  --domains           also check domain registration expiry (RDAP)
  --warning <days>    warn threshold   (default ${DEFAULT_THRESHOLDS.warning})
  --critical <days>   critical threshold (default ${DEFAULT_THRESHOLDS.critical})
  --json              output JSON
  -h, --help          show this help

Exit code is 1 if any target is critical or expired.`;

const ICON = { ok: "ok ", warning: "WARN", critical: "CRIT", expired: "DEAD" };

async function run(host, opts) {
  const row = { host };
  try {
    const cert = await fetchCertificate(host);
    row.cert = check(`${host} cert`, cert.notAfter, new Date(), opts.thresholds);
    row.issuer = cert.issuer?.O || cert.issuer?.CN || "";
  } catch (err) {
    row.error = String(err.message || err);
  }
  if (opts.domains && !row.error) {
    try {
      const d = await lookupDomain(host);
      if (d.expires) row.domain = check(`${host} domain`, d.expires, new Date(), opts.thresholds);
    } catch (err) {
      row.domainError = String(err.message || err);
    }
  }
  return row;
}

function overall(rows) {
  const statuses = [];
  for (const r of rows) {
    if (r.error) statuses.push("critical");
    if (r.cert) statuses.push(r.cert.status);
    if (r.domain) statuses.push(r.domain.status);
  }
  return worst(...statuses);
}

function printTable(rows) {
  for (const r of rows) {
    if (r.error) { console.log(`[DEAD] ${r.host}  ${r.error}`); continue; }
    const c = r.cert;
    console.log(`[${ICON[c.status]}] ${r.host}  cert expires ${c.expires.toISOString().slice(0, 10)}  (${c.days}d)${r.issuer ? `  — ${r.issuer}` : ""}`);
    if (r.domain) {
      const d = r.domain;
      console.log(`[${ICON[d.status]}] ${r.host}  domain expires ${d.expires.toISOString().slice(0, 10)}  (${d.days}d)`);
    } else if (r.domainError) {
      console.log(`       ${r.host}  domain: ${r.domainError}`);
    }
  }
}

async function main() {
  let opts;
  try { opts = parseArgs(process.argv.slice(2)); }
  catch (err) { console.error(String(err.message || err)); process.exit(2); }

  if (opts.help || opts.hosts.length === 0) { console.log(HELP); process.exit(opts.help ? 0 : 2); }

  const rows = await Promise.all(opts.hosts.map((h) => run(h, opts)));
  if (opts.json) console.log(JSON.stringify({ checkedAt: new Date().toISOString(), targets: rows }, null, 2));
  else printTable(rows);

  const status = overall(rows);
  process.exit(status === "critical" || status === "expired" ? 1 : 0);
}

main();
