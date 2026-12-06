// A from-scratch X.509 certificate parser. Zero dependencies, browser-safe.
//
// It walks the DER (ASN.1) encoding of a certificate by hand — enough of it to
// pull out the fields a monitor cares about: who the cert is for, who issued it,
// when it is valid, and which host names it covers. It does NOT verify the
// signature or the chain; it reads what the certificate says.
//
// DER is tag–length–value all the way down:
//   SEQUENCE / SET group other values; INTEGER, OID, the string and time types
//   are leaves. The one trick is the length: a byte < 0x80 is the length itself,
//   otherwise its low 7 bits say how many following bytes hold the length.

const TAG = {
  INTEGER: 0x02, BIT_STRING: 0x03, OCTET_STRING: 0x04, OID: 0x06,
  UTF8: 0x0c, SEQUENCE: 0x30, SET: 0x31, PRINTABLE: 0x13, IA5: 0x16,
  UTCTIME: 0x17, GENTIME: 0x18,
};

// Short names for the distinguished-name attributes we care to surface.
const OID_NAMES = {
  "2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST",
  "2.5.4.10": "O", "2.5.4.11": "OU", "2.5.4.5": "serialNumber",
  "1.2.840.113549.1.9.1": "emailAddress",
};
const OID_SAN = "2.5.29.17";

class Reader {
  constructor(bytes, start = 0, end = bytes.length) { this.b = bytes; this.p = start; this.end = end; }
  get done() { return this.p >= this.end; }

  // Read one tag-length-value; return a view over its contents plus its tag.
  tlv() {
    const tag = this.b[this.p++];
    let len = this.b[this.p++];
    if (len & 0x80) {
      const n = len & 0x7f;
      if (n === 0 || n > 4) throw new Error("unsupported DER length");
      len = 0;
      for (let i = 0; i < n; i++) len = (len << 8) | this.b[this.p++];
    }
    const start = this.p;
    this.p += len;
    if (this.p > this.end) throw new Error("DER length runs past the end");
    return { tag, start, end: start + len, bytes: this.b.subarray(start, start + len) };
  }

  into(node) { return new Reader(this.b, node.start, node.end); }
}

/** Parse a PEM string ("-----BEGIN CERTIFICATE----- ...") into raw DER bytes. */
export function pemToDer(pem) {
  const m = pem.match(/-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/);
  const b64 = (m ? m[1] : pem).replace(/[^A-Za-z0-9+/=]/g, "");
  if (typeof atob === "function") {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  return new Uint8Array(Buffer.from(b64, "base64"));
}

function oidToString(bytes) {
  const parts = [];
  let v = 0, started = false;
  // First byte encodes the first two arcs: 40*a + b.
  const first = bytes[0];
  parts.push(Math.floor(first / 40), first % 40);
  for (let i = 1; i < bytes.length; i++) {
    v = (v << 7) | (bytes[i] & 0x7f);
    started = true;
    if (!(bytes[i] & 0x80)) { parts.push(v); v = 0; started = false; }
  }
  if (started) throw new Error("truncated OID");
  return parts.join(".");
}

const td = new TextDecoder();

function parseTime(node) {
  const s = td.decode(node.bytes);
  // UTCTime: YYMMDDHHMMSSZ (2-digit year). GeneralizedTime: YYYYMMDDHHMMSSZ.
  let y, rest;
  if (node.tag === TAG.UTCTIME) {
    const yy = +s.slice(0, 2);
    y = yy < 50 ? 2000 + yy : 1900 + yy;
    rest = s.slice(2);
  } else {
    y = +s.slice(0, 4);
    rest = s.slice(4);
  }
  const mo = +rest.slice(0, 2), d = +rest.slice(2, 4), h = +rest.slice(4, 6), mi = +rest.slice(6, 8), se = +rest.slice(8, 10) || 0;
  return new Date(Date.UTC(y, mo - 1, d, h, mi, se));
}

// Name ::= SEQUENCE OF SET OF SEQUENCE { type OID, value }
function parseName(node) {
  const out = {};
  // node.bytes is the content of the Name SEQUENCE: a run of SETs.
  const r = new Reader(node.bytes, 0, node.bytes.length);
  while (!r.done) {
    const set = r.tlv();                 // SET
    const sr = new Reader(set.bytes, 0, set.bytes.length);
    while (!sr.done) {
      const atv = sr.tlv();              // SEQUENCE { OID, value }
      const ar = new Reader(atv.bytes, 0, atv.bytes.length);
      const oid = ar.tlv();
      const val = ar.tlv();
      const key = OID_NAMES[oidToString(oid.bytes)];
      if (key) out[key] = td.decode(val.bytes);
    }
  }
  return out;
}

// SubjectAltName extnValue = OCTET STRING wrapping SEQUENCE OF GeneralName.
// dNSName is context tag [2] (0x82).
function parseSAN(extnValueBytes) {
  const outer = new Reader(extnValueBytes, 0, extnValueBytes.length);
  const seq = outer.tlv();               // the inner SEQUENCE
  const r = new Reader(seq.bytes, 0, seq.bytes.length);
  const names = [];
  while (!r.done) {
    const gn = r.tlv();
    if (gn.tag === 0x82) names.push(td.decode(gn.bytes)); // dNSName
    else if (gn.tag === 0x87 && (gn.bytes.length === 4 || gn.bytes.length === 16)) names.push(ipFromBytes(gn.bytes)); // iPAddress
  }
  return names;
}
function ipFromBytes(b) {
  if (b.length === 4) return Array.from(b).join(".");
  const parts = []; for (let i = 0; i < 16; i += 2) parts.push(((b[i] << 8) | b[i + 1]).toString(16));
  return parts.join(":");
}

/**
 * Parse a certificate (PEM string or DER bytes) into a plain object:
 * { subject, issuer, serialNumber, notBefore, notAfter, san }.
 */
export function parseCertificate(input) {
  const der = typeof input === "string" ? pemToDer(input) : input;
  const top = new Reader(der);
  const cert = top.tlv();                         // Certificate SEQUENCE
  const cr = new Reader(cert.bytes, 0, cert.bytes.length);
  const tbs = cr.tlv();                            // tbsCertificate SEQUENCE
  const t = new Reader(tbs.bytes, 0, tbs.bytes.length);

  let node = t.tlv();
  if (node.tag === 0xa0) node = t.tlv();           // skip optional [0] version
  const serial = node;                             // serialNumber INTEGER
  t.tlv();                                         // signature AlgorithmIdentifier
  const issuer = t.tlv();                          // issuer Name
  const validity = t.tlv();                        // validity SEQUENCE
  const subject = t.tlv();                         // subject Name
  t.tlv();                                         // subjectPublicKeyInfo

  // validity → notBefore, notAfter
  const vr = new Reader(validity.bytes, 0, validity.bytes.length);
  const notBefore = parseTime(vr.tlv());
  const notAfter = parseTime(vr.tlv());

  // Optional extensions: [3] EXPLICIT SEQUENCE OF Extension
  let san = [];
  while (!t.done) {
    const n = t.tlv();
    if (n.tag === 0xa3) {
      const er = new Reader(n.bytes, 0, n.bytes.length);
      const extns = er.tlv();                       // SEQUENCE OF Extension
      const xr = new Reader(extns.bytes, 0, extns.bytes.length);
      while (!xr.done) {
        const ext = xr.tlv();
        const pr = new Reader(ext.bytes, 0, ext.bytes.length);
        const oid = oidToString(pr.tlv().bytes);
        let nxt = pr.tlv();
        if (nxt.tag === 0x01) nxt = pr.tlv();       // skip optional critical BOOLEAN
        if (oid === OID_SAN) san = parseSAN(nxt.bytes); // nxt is the extnValue OCTET STRING
      }
    }
  }

  return {
    subject: parseName(subject),
    issuer: parseName(issuer),
    serialNumber: toHex(serial.bytes),
    notBefore,
    notAfter,
    san,
  };
}

function toHex(bytes) {
  let s = "";
  for (const b of bytes) s += b.toString(16).padStart(2, "0");
  return s.replace(/^00(?=.)/, ""); // drop a leading sign-padding zero byte
}
