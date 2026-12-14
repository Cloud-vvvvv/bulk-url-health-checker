# Bulk URL Health Checker — Status, Redirects, Response Time, SSL Expiry

Check **hundreds of URLs in one run** and get one clean row per URL: HTTP status, the **full redirect chain**, response time, a plain-English **broken-link category**, **SSL certificate expiry**, and the **security-header posture** of the final page.

Built for **SEO audits, site-migration redirect QA, marketing link checks, and uptime / link-health monitoring** — anywhere you have a list of URLs (a sitemap export, a redirect map, an ad campaign, a backlink list) and need to know which ones still work, where they land, and what's about to break.

**You only pay for URLs that return an HTTP answer.** Invalid URLs, blocked private addresses, DNS failures and timeouts are free.

## What you get per URL

| Field | What it tells you |
|---|---|
| `statusCode` / `finalStatusCode` | First response vs. where the chain ends (200, 301→200, 404, 503…) |
| `redirectChain` | Every hop: URL, status code, destination, per-hop response time |
| `finalUrl`, `upgradedToHttps`, `downgradedToHttps` | Where users actually land; flags https→http downgrades |
| `ok`, `isBroken`, `brokenCategory` | `not-found`, `server-error`, `blocked-or-auth`, `rate-limited`, `unreachable`, `redirect-loop`, `ssl-error`… |
| `responseTimeMs`, `finalResponseTimeMs` | Whole check and final-hop latency |
| `ssl` | Issuer, subject, protocol, **expiry date and days left** — catch expiring certificates before they take a site down |
| `securityHeaders` | HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy + count present |
| `contentType`, `contentLength`, `server` | What the final response actually is |
| `issues` | Human-readable warnings: long chains (3+ hops), expiring SSL, slow responses, plain-http serving, missing security headers |

## Input

```json
{
  "urls": ["https://example.com", "http://example.com/old-page", "example.com/pricing"],
  "concurrency": 10,
  "perHostConcurrency": 2,
  "maxRedirects": 10,
  "timeoutMs": 10000
}
```

Bare domains are accepted (`https://` is assumed). Duplicates are removed. Up to **5,000 unique URLs per run** — schedule it daily or weekly for monitoring, or run it once before/after a migration.

## Output (one dataset item per URL)

```json
{
  "url": "http://example.com/old-page",
  "finalUrl": "https://www.example.com/new-page",
  "statusCode": 301,
  "finalStatusCode": 200,
  "ok": true,
  "isBroken": false,
  "brokenCategory": null,
  "redirectCount": 2,
  "redirectChain": [
    { "url": "http://example.com/old-page", "statusCode": 301, "location": "https://example.com/old-page", "responseTimeMs": 84 }
  ],
  "upgradedToHttps": true,
  "responseTimeMs": 231,
  "ssl": { "issuer": "Let's Encrypt", "daysUntilExpiry": 47, "protocol": "TLSv1.3" },
  "securityHeaders": { "presentCount": 4, "totalChecked": 6 },
  "issues": []
}
```

Export to CSV / Excel / JSON, or pipe the dataset into Sheets, Airtable, Make, n8n, Zapier or your own pipeline via the Apify API. Filter on `isBroken = true` for a fix-list, or on `ssl.daysUntilExpiry < 30` for a renewal alert.

## How it checks (and what it doesn't do)

- Lightweight `HEAD` requests (automatic `GET` fallback when a server refuses `HEAD`) — no browser, no JavaScript rendering, no page-body download, so runs are fast and cheap.
- It checks exactly the URLs you give it; it does **not** crawl sites to discover links.
- Public URLs only: private, loopback and link-local addresses are refused, including redirect hops into them.
- Per-host concurrency cap (default 2) so a list full of one site's URLs never hammers that site.
- JavaScript/meta-refresh redirects are not followed — the server's own status code is reported.
- Response time is measured from the Apify server; use it for relative comparison, not as a page-speed score.

## Pricing

Pay per URL checked — no subscription, no per-seat fees, and **no charge for URLs that don't answer**. Auditing a 1,000-URL redirect map costs less than a coffee, versus manual checks or a dedicated monitoring platform.
