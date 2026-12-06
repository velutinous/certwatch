import { test } from "node:test";
import assert from "node:assert/strict";
import { parseRdap, lookupDomain } from "../lib/rdap.js";

// A trimmed RDAP response in the RFC 9083 shape.
const sample = {
  objectClassName: "domain",
  ldhName: "EXAMPLE.CC",
  status: ["client transfer prohibited"],
  events: [
    { eventAction: "registration", eventDate: "2010-01-01T00:00:00Z" },
    { eventAction: "expiration", eventDate: "2027-03-15T00:00:00Z" },
    { eventAction: "last changed", eventDate: "2025-02-02T00:00:00Z" },
  ],
  entities: [
    { roles: ["registrar"], vcardArray: ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example Registrar Inc"]]] },
  ],
};

test("parseRdap pulls the expiration event", () => {
  const r = parseRdap(sample);
  assert.equal(r.expires.toISOString(), "2027-03-15T00:00:00.000Z");
});

test("parseRdap reads the registrar name", () => {
  assert.equal(parseRdap(sample).registrar, "Example Registrar Inc");
});

test("parseRdap carries status codes", () => {
  assert.deepEqual(parseRdap(sample).status, ["client transfer prohibited"]);
});

test("parseRdap returns null expiry when absent", () => {
  const r = parseRdap({ events: [{ eventAction: "registration", eventDate: "2010-01-01T00:00:00Z" }] });
  assert.equal(r.expires, null);
});

test("parseRdap tolerates a missing events array", () => {
  assert.equal(parseRdap({}).expires, null);
  assert.deepEqual(parseRdap({}).status, []);
});

test("lookupDomain parses what the service returns", async () => {
  const fetchImpl = async (url) => {
    assert.match(url, /example\.cc$/);
    return { ok: true, json: async () => sample };
  };
  const r = await lookupDomain("example.cc", { fetchImpl });
  assert.equal(r.domain, "example.cc");
  assert.equal(r.expires.toISOString(), "2027-03-15T00:00:00.000Z");
});

test("lookupDomain throws on a non-ok response", async () => {
  const fetchImpl = async () => ({ ok: false, status: 404 });
  await assert.rejects(() => lookupDomain("nope.cc", { fetchImpl }), /RDAP 404/);
});
