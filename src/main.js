import { Actor, log } from 'apify';
import { normalizeUrl, checkUrls } from './checker.js';
import { requestFn, resolveHost } from './transport.js';

await Actor.init();

const input = (await Actor.getInput()) || {};
const rawUrls = Array.isArray(input.urls) ? input.urls : [];
const MAX_URLS = 5000;
const urls = [...new Set(rawUrls.map((u) => normalizeUrl(u) || String(u ?? '').trim()).filter(Boolean))];
if (!urls.length) throw new Error('No URLs in input. Provide e.g. ["https://example.com", "example.com/pricing"].');
if (urls.length > MAX_URLS) {
    log.warning(`Input has ${urls.length} unique URLs; checking the first ${MAX_URLS}. Split larger lists across runs.`);
    urls.length = MAX_URLS;
}

const concurrency = Math.min(Math.max(1, input.concurrency ?? 10), 20);
const perHostConcurrency = Math.min(Math.max(1, input.perHostConcurrency ?? 2), 5);
const maxRedirects = Math.min(Math.max(0, input.maxRedirects ?? 10), 10);
const timeoutMs = Math.min(Math.max(1000, input.timeoutMs ?? 10000), 30000);

log.info(`Checking ${urls.length} URL(s), concurrency ${concurrency} (per-host ${perHostConcurrency})...`);
let ok = 0; let broken = 0; let charged = 0;
await checkUrls(urls, {
    requestFn,
    resolveHost,
    concurrency,
    perHostConcurrency,
    maxRedirects,
    timeoutMs,
    userAgent: input.userAgent || undefined,
    onResult: async (result) => {
        await Actor.pushData(result);
        // Pay-per-event: charge only when a real HTTP answer was received.
        // Invalid URLs, blocked hosts, DNS failures and timeouts are free.
        // The event name must match Monetization in Apify Console (PUBLISH.md).
        if (result.chargeable) {
            try { await Actor.charge({ eventName: 'url-checked' }); charged += 1; }
            catch (e) { log.warning(`Charge failed (event not configured?): ${e.message}`); }
        }
        if (result.ok) ok += 1; else broken += 1;
        log.info(`${result.url} -> ${result.finalStatusCode ?? result.error?.code} (${result.redirectCount} redirect(s), ${result.responseTimeMs} ms)`);
    },
});

log.info(`Done: ${ok} OK, ${broken} broken/unreachable, ${charged} charged.`);
await Actor.exit();
