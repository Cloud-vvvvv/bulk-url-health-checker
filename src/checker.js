// Pure bulk URL health-checking logic. No Apify dependency: the HTTP
// transport is injected, so everything here is unit-testable offline.
//
// One row per URL: first/final status, full redirect chain, response time,
// broken-link category, SSL certificate expiry (https), and security-header
// posture of the final response. Public URLs only — private / loopback /
// link-local targets are refused (SSRF guard), including redirect hops.

const REDIRECT_CODES = new Set([301, 302, 303, 307, 308]);

export function normalizeUrl(raw) {
    if (typeof raw !== 'string') return null;
    let s = raw.trim();
    if (!s) return null;
    if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = `https://${s}`; // bare domain/path
    let u;
    try { u = new URL(s); } catch { return null; }
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    if (u.username || u.password) return null; // no embedded credentials
    if (!u.hostname.includes('.') && u.hostname !== 'localhost') return null;
    u.hash = '';
    return u.toString();
}

// --- SSRF guard -------------------------------------------------------------
function ipv4ToInt(ip) {
    const p = ip.split('.');
    if (p.length !== 4 || p.some((x) => !/^\d+$/.test(x) || Number(x) > 255)) return null;
    return p.reduce((acc, x) => acc * 256 + Number(x), 0);
}
const PRIVATE_V4 = [
    ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
    ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24],
    ['192.0.2.0', 24], ['192.88.99.0', 24], ['192.168.0.0', 16],
    ['198.51.100.0', 24], ['198.18.0.0', 15], ['203.0.113.0', 24],
    ['224.0.0.0', 4], ['240.0.0.0', 4],
].map(([base, bits]) => ({ base: ipv4ToInt(base), mask: bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0 }));

export function isPrivateIp(ip) {
    if (typeof ip !== 'string') return true;
    const s = ip.toLowerCase().replace(/^\[|\]$/g, '');
    if (s.includes(':')) { // IPv6
        if (s === '::1' || s === '::') return true;
        if (/^fe[89ab]/.test(s)) return true;          // link-local fe80::/10
        if (/^f[cd]/.test(s)) return true;              // unique-local fc00::/7
        if (s.startsWith('::ffff:')) return isPrivateIp(s.slice(7)); // v4-mapped
        return false;
    }
    const n = ipv4ToInt(s);
    if (n === null) return true; // unparseable -> refuse
    return PRIVATE_V4.some(({ base, mask }) => ((n & mask) >>> 0) === ((base & mask) >>> 0));
}

export function isBlockedHost(hostname) {
    const h = String(hostname || '').toLowerCase().replace(/\.$/, '');
    if (!h || h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal')) return true;
    if (/^\d+\.\d+\.\d+\.\d+$/.test(h) || h.includes(':')) return isPrivateIp(h);
    return false;
}

// --- Classification ---------------------------------------------------------
export function brokenCategory(finalStatusCode, error) {
    if (error) return 'unreachable';
    if (finalStatusCode >= 200 && finalStatusCode < 300) return null;
    if (finalStatusCode >= 300 && finalStatusCode < 400) return 'redirect-not-followed';
    if (finalStatusCode === 404 || finalStatusCode === 410) return 'not-found';
    if (finalStatusCode === 401 || finalStatusCode === 403) return 'blocked-or-auth';
    if (finalStatusCode === 429) return 'rate-limited';
    if (finalStatusCode >= 400 && finalStatusCode < 500) return 'client-error';
    if (finalStatusCode >= 500) return 'server-error';
    return 'unknown';
}

const SECURITY_HEADERS = [
    ['strictTransportSecurity', 'strict-transport-security'],
    ['contentSecurityPolicy', 'content-security-policy'],
    ['xFrameOptions', 'x-frame-options'],
    ['xContentTypeOptions', 'x-content-type-options'],
    ['referrerPolicy', 'referrer-policy'],
    ['permissionsPolicy', 'permissions-policy'],
];

export function securityHeaderReport(headers = {}) {
    const lower = {};
    for (const [k, v] of Object.entries(headers)) lower[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : v;
    const report = {};
    let present = 0;
    for (const [field, header] of SECURITY_HEADERS) {
        report[field] = lower[header] ? String(lower[header]).slice(0, 300) : null;
        if (report[field]) present += 1;
    }
    report.presentCount = present;
    report.totalChecked = SECURITY_HEADERS.length;
    return report;
}

export function sslReport(ssl, now = Date.now()) {
    if (!ssl) return null;
    const expiresAt = ssl.validTo ? new Date(ssl.validTo) : null;
    const days = expiresAt && !Number.isNaN(expiresAt.getTime())
        ? Math.floor((expiresAt.getTime() - now) / 86400000) : null;
    return {
        valid: ssl.authorized !== false && (days === null || days >= 0),
        authorized: ssl.authorized ?? null,
        authorizationError: ssl.authorizationError || null,
        issuer: ssl.issuer || null,
        subject: ssl.subject || null,
        validFrom: ssl.validFrom || null,
        expiresAt: expiresAt && !Number.isNaN(expiresAt.getTime()) ? expiresAt.toISOString() : null,
        daysUntilExpiry: days,
        protocol: ssl.protocol || null,
    };
}

// --- Core check -------------------------------------------------------------
// requestFn(url, { method, timeoutMs, userAgent }) must resolve to
// { statusCode, headers, ssl?, responseTimeMs } and reject with an Error
// carrying a `code` (ENOTFOUND, ETIMEDOUT, CERT_HAS_EXPIRED, ...) on failure.
// resolveHost(hostname) -> array of IPs, used for the DNS-rebinding guard;
// pass null to skip (tests with fake transports).
export async function checkUrl(rawUrl, {
    requestFn,
    resolveHost = null,
    maxRedirects = 10,
    timeoutMs = 10000,
    userAgent = 'BulkUrlHealthChecker/1.0 (+https://apify.com/store)',
    retries = 1,
    now = () => Date.now(),
} = {}) {
    const startedAt = now();
    const url = normalizeUrl(rawUrl);
    const base = {
        url: url || String(rawUrl ?? ''),
        checkedAt: new Date(startedAt).toISOString(),
        finalUrl: null, statusCode: null, finalStatusCode: null,
        ok: false, isBroken: true, brokenCategory: 'invalid-url',
        isRedirect: false, redirectCount: 0, redirectChain: [],
        upgradedToHttps: false, downgradedToHttps: false,
        responseTimeMs: null, finalResponseTimeMs: null,
        contentType: null, contentLength: null, server: null,
        securityHeaders: null, ssl: null, issues: [], error: null,
        chargeable: false,
    };
    if (!url) { base.error = { code: 'INVALID_URL', message: 'Not a valid public http(s) URL.' }; return base; }

    const seen = new Set();
    let current = url;
    let method = 'HEAD';
    let attemptsLeft = retries;

    for (let hop = 0; hop <= maxRedirects; hop += 1) {
        const parsed = new URL(current);
        if (isBlockedHost(parsed.hostname)) {
            base.error = { code: 'BLOCKED_HOST', message: `Refused non-public host: ${parsed.hostname}` };
            base.brokenCategory = 'blocked-host';
            base.responseTimeMs = now() - startedAt;
            return base;
        }
        if (resolveHost && !/^\d+\.\d+\.\d+\.\d+$/.test(parsed.hostname) && !parsed.hostname.includes(':')) {
            try {
                const ips = await resolveHost(parsed.hostname);
                if (!ips?.length || ips.some((ip) => isPrivateIp(ip))) {
                    base.error = { code: 'BLOCKED_HOST', message: `Host resolves to a non-public address: ${parsed.hostname}` };
                    base.brokenCategory = 'blocked-host';
                    base.responseTimeMs = now() - startedAt;
                    return base;
                }
            } catch (e) {
                base.error = { code: e.code || 'ENOTFOUND', message: `DNS lookup failed for ${parsed.hostname}` };
                base.brokenCategory = 'unreachable';
                base.responseTimeMs = now() - startedAt;
                return base;
            }
        }
        if (seen.has(current)) {
            base.error = { code: 'REDIRECT_LOOP', message: `Redirect loop at ${current}` };
            base.brokenCategory = 'redirect-loop';
            base.issues.push('Redirect loop detected.');
            base.responseTimeMs = now() - startedAt;
            return base;
        }
        seen.add(current);

        let resp;
        try {
            resp = await requestFn(current, { method, timeoutMs, userAgent });
            // Some servers refuse HEAD; retry the same hop with GET.
            if (method === 'HEAD' && (resp.statusCode === 405 || resp.statusCode === 501)) {
                method = 'GET';
                resp = await requestFn(current, { method, timeoutMs, userAgent });
            }
        } catch (e) {
            if (attemptsLeft > 0 && ['ETIMEDOUT', 'ECONNRESET', 'ECONNREFUSED', 'EAI_AGAIN'].includes(e.code)) {
                attemptsLeft -= 1; hop -= 1; seen.delete(current); continue;
            }
            base.error = { code: e.code || 'REQUEST_FAILED', message: String(e.message || e).slice(0, 300) };
            base.brokenCategory = brokenCategory(null, base.error);
            if (/CERT|SSL|TLS/i.test(base.error.code)) base.brokenCategory = 'ssl-error';
            base.finalUrl = current;
            base.responseTimeMs = now() - startedAt;
            return base;
        }

        const headers = resp.headers || {};
        const location = headers.location || headers.Location || null;
        if (hop === 0) base.statusCode = resp.statusCode;
        base.finalUrl = current;
        base.finalStatusCode = resp.statusCode;
        base.finalResponseTimeMs = resp.responseTimeMs ?? null;
        base.chargeable = true; // a real HTTP answer was received

        if (REDIRECT_CODES.has(resp.statusCode) && location && hop < maxRedirects) {
            let next;
            try { next = new URL(location, current).toString(); } catch { next = null; }
            if (next && normalizeUrl(next)) {
                base.redirectChain.push({
                    url: current, statusCode: resp.statusCode,
                    location: next, responseTimeMs: resp.responseTimeMs ?? null,
                });
                if (resp.statusCode === 303) method = 'GET';
                current = next;
                continue;
            }
        }
        if (REDIRECT_CODES.has(resp.statusCode) && location && hop >= maxRedirects) {
            base.issues.push(`Stopped after ${maxRedirects} redirects (chain may continue).`);
        }

        // Final response.
        const lower = {};
        for (const [k, v] of Object.entries(headers)) lower[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : v;
        base.contentType = lower['content-type'] || null;
        base.contentLength = lower['content-length'] != null && /^\d+$/.test(String(lower['content-length']))
            ? Number(lower['content-length']) : null;
        base.server = lower.server || null;
        base.securityHeaders = securityHeaderReport(headers);
        base.ssl = parsed.protocol === 'https:' ? sslReport(resp.ssl, now()) : null;
        break;
    }

    base.redirectCount = base.redirectChain.length;
    base.isRedirect = base.redirectCount > 0;
    const first = new URL(url); const final = base.finalUrl ? new URL(base.finalUrl) : first;
    base.upgradedToHttps = first.protocol === 'http:' && final.protocol === 'https:';
    base.downgradedToHttps = first.protocol === 'https:' && final.protocol === 'http:';
    base.brokenCategory = brokenCategory(base.finalStatusCode, null);
    base.ok = base.brokenCategory === null;
    base.isBroken = !base.ok;
    base.responseTimeMs = now() - startedAt;

    if (base.redirectCount >= 3) base.issues.push(`Long redirect chain (${base.redirectCount} hops) — SEO and latency cost.`);
    if (base.downgradedToHttps) base.issues.push('Redirect downgrades https to http.');
    if (first.protocol === 'http:' && !base.upgradedToHttps && base.ok) base.issues.push('Served over plain http without upgrading to https.');
    if (base.ssl?.daysUntilExpiry != null && base.ssl.daysUntilExpiry < 30) {
        base.issues.push(base.ssl.daysUntilExpiry < 0
            ? 'SSL certificate has expired.'
            : `SSL certificate expires in ${base.ssl.daysUntilExpiry} day(s).`);
    }
    if (base.finalResponseTimeMs != null && base.finalResponseTimeMs > 3000) {
        base.issues.push(`Slow final response (${base.finalResponseTimeMs} ms).`);
    }
    if (base.ok && base.securityHeaders && base.securityHeaders.presentCount === 0) {
        base.issues.push('No common security headers on the final response.');
    }
    return base;
}

// Bounded-concurrency batch with a per-host cap, so one big site in the list
// is never hammered. Order of results matches input order.
export async function checkUrls(urls, { concurrency = 10, perHostConcurrency = 2, onResult, ...opts } = {}) {
    const results = new Array(urls.length);
    const hostActive = new Map();
    let idx = 0;
    const hostOf = (u) => { try { return new URL(normalizeUrl(u) || u).hostname; } catch { return ''; } };
    async function worker() {
        for (;;) {
            // Pick the next URL whose host is under its cap; wait if all busy.
            let picked = -1;
            for (let i = idx; i < urls.length; i += 1) {
                if (results[i] !== undefined) continue;
                if ((hostActive.get(hostOf(urls[i])) || 0) < perHostConcurrency) { picked = i; break; }
            }
            if (picked === -1) {
                if (results.every((r) => r !== undefined)) return;
                await new Promise((r) => setTimeout(r, 10));
                continue;
            }
            results[picked] = null; // claim
            const host = hostOf(urls[picked]);
            hostActive.set(host, (hostActive.get(host) || 0) + 1);
            try {
                results[picked] = await checkUrl(urls[picked], opts);
            } finally {
                hostActive.set(host, hostActive.get(host) - 1);
            }
            if (onResult) await onResult(results[picked]);
            while (idx < urls.length && results[idx] !== undefined) idx += 1;
        }
    }
    await Promise.all(Array.from({ length: Math.min(Math.max(1, concurrency), urls.length || 1) }, worker));
    return results;
}
