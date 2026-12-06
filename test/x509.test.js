import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parseCertificate, pemToDer } from "../lib/x509.js";

const pem = readFileSync(fileURLToPath(new URL("./fixture-cert.pem", import.meta.url)), "utf8");

test("parses the subject distinguished name", () => {
  const c = parseCertificate(pem);
  assert.equal(c.subject.CN, "www.privateparty.cc");
  assert.equal(c.subject.O, "Privateparty Ltd");
  assert.equal(c.subject.C, "GB");
});

test("parses the issuer", () => {
  const c = parseCertificate(pem);
  assert.equal(c.issuer.CN, "www.privateparty.cc");
  assert.equal(c.issuer.O, "Privateparty Ltd");
});

test("reads the serial number as hex", () => {
  const c = parseCertificate(pem);
  assert.equal(c.serialNumber, "12345678");
});

test("reads the validity window as UTC dates", () => {
  const c = parseCertificate(pem);
  assert.equal(c.notBefore.toISOString(), "2026-12-06T01:21:36.000Z");
  assert.equal(c.notAfter.toISOString(), "2027-12-06T01:21:36.000Z");
});

test("extracts every subjectAltName DNS entry", () => {
  const c = parseCertificate(pem);
  assert.deepEqual(c.san, ["www.privateparty.cc", "privateparty.cc", "api.privateparty.cc"]);
});

test("accepts raw DER bytes as well as PEM", () => {
  const der = pemToDer(pem);
  const c = parseCertificate(der);
  assert.equal(c.subject.CN, "www.privateparty.cc");
});
