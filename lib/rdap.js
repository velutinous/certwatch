// Domain registration expiry via RDAP (RFC 9083), the JSON successor to WHOIS.
//
// Two halves, on purpose:
//   parseRdap(json)  — pure, browser-safe: pulls the expiry out of an RDAP
//                      response object. This is what the demo and the tests
//                      exercise, with no network in sight.
//   lookupDomain(d)  — fetches from an RDAP service and parses the result.
//
// RDAP carries dates in an `events` array; the one we want has
// eventAction "expiration" (RFC 9083 §4.5).

/**
 * Extract { expires, registrar, status } from a parsed RDAP response.
 * `expires` is a Date, or null when the response carries no expiration event.
 */
export function parseRdap(json) {
  const events = Array.isArray(json?.events) ? json.events : [];
  const exp = events.find((e) => e.eventAction === "expiration" && e.eventDate);
  const registrar = (json?.entities || [])
    .find((e) => Array.isArray(e.roles) && e.roles.includes("registrar"))
    ?.vcardArray?.[1]?.find((f) => f[0] === "fn")?.[3];
  return {
    expires: exp ? new Date(exp.eventDate) : null,
    registrar: registrar || null,
    status: Array.isArray(json?.status) ? json.status : [],
  };
}

/**
 * Look a domain up through an RDAP service and return parseRdap's shape.
 * Defaults to rdap.org, which redirects to the authoritative registry for the
 * TLD. Uses global fetch (Node >=18, browsers) — no dependency.
 */
export async function lookupDomain(domain, { base = "https://rdap.org/domain/", timeout = 10000, fetchImpl = fetch } = {}) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeout);
  try {
    const res = await fetchImpl(base + encodeURIComponent(domain), {
      headers: { accept: "application/rdap+json" },
      signal: ctrl.signal,
    });
    if (!res.ok) throw new Error(`RDAP ${res.status} for ${domain}`);
    return { domain, ...parseRdap(await res.json()) };
  } finally {
    clearTimeout(timer);
  }
}
