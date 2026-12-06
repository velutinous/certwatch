// Fetch a live TLS certificate from a host and hand back its raw DER bytes.
// Node-only (opens a real socket), so node:tls is imported lazily — a browser
// bundle that pulls in this file for parseCertificate never tries to load it.

import { parseCertificate } from "./x509.js";

/**
 * Open a TLS connection to `host:port`, read the leaf certificate, close.
 * Returns the parsed certificate (see x509.parseCertificate) plus `host`.
 *
 * We do NOT ask Node to verify the chain (`rejectUnauthorized: false`): the
 * point is to report what the server presents — including an expired or
 * self-signed cert — not to refuse to look at it. certwatch reads; it is the
 * operator who decides.
 */
export async function fetchCertificate(host, { port = 443, servername, timeout = 10000 } = {}) {
  const tls = await import("node:tls");
  return new Promise((resolve, reject) => {
    const socket = tls.connect(
      { host, port, servername: servername || host, rejectUnauthorized: false, ALPNProtocols: ["http/1.1"] },
      () => {
        try {
          const der = socket.getPeerCertificate(false)?.raw;
          socket.end();
          if (!der || !der.length) return reject(new Error(`no certificate from ${host}:${port}`));
          const cert = parseCertificate(new Uint8Array(der));
          resolve({ host, ...cert });
        } catch (err) {
          socket.destroy();
          reject(err);
        }
      },
    );
    socket.setTimeout(timeout, () => {
      socket.destroy();
      reject(new Error(`timed out connecting to ${host}:${port}`));
    });
    socket.on("error", reject);
  });
}
