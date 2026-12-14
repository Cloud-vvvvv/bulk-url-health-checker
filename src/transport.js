// Real HTTP/HTTPS transport for checker.js. Uses node:http/https directly
// (no browser, no body download beyond headers) so runs are cheap and fast.
// TLS is verified; an invalid/expired certificate is reported as an error
// with its code, which is exactly what an uptime check should surface.
import http from 'node:http';
import https from 'node:https';
import { lookup } from 'node:dns/promises';

export async function resolveHost(hostname) {
    const records = await lookup(hostname, { all: true, verbatim: true });
    return records.map((r) => r.address);
}

export function requestFn(url, { method = 'HEAD', timeoutMs = 10000, userAgent } = {}) {
    return new Promise((resolve, reject) => {
        const u = new URL(url);
        const lib = u.protocol === 'https:' ? https : http;
        const started = Date.now();
        const req = lib.request(u, {
            method,
            headers: {
                'user-agent': userAgent,
                accept: '*/*',
                // For GET fallback we only need headers; ask for 1 byte.
                ...(method === 'GET' ? { range: 'bytes=0-0' } : {}),
            },
            timeout: timeoutMs,
        }, (res) => {
            let ssl = null;
            if (u.protocol === 'https:' && res.socket?.getPeerCertificate) {
                const cert = res.socket.getPeerCertificate() || {};
                ssl = {
                    authorized: res.socket.authorized,
                    authorizationError: res.socket.authorizationError
                        ? String(res.socket.authorizationError.code || res.socket.authorizationError) : null,
                    issuer: cert.issuer?.O || cert.issuer?.CN || null,
                    subject: cert.subject?.CN || null,
                    validFrom: cert.valid_from || null,
                    validTo: cert.valid_to || null,
                    protocol: res.socket.getProtocol?.() || null,
                };
            }
            res.resume(); // drain (range-limited) body, then resolve on headers data
            resolve({
                statusCode: res.statusCode,
                headers: res.headers,
                ssl,
                responseTimeMs: Date.now() - started,
            });
            res.destroy();
        });
        req.on('timeout', () => {
            const e = new Error(`Request timed out after ${timeoutMs} ms`);
            e.code = 'ETIMEDOUT';
            req.destroy(e);
        });
        req.on('error', reject);
        req.end();
    });
}
