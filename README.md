# SetAside Signal safety check

Automated, $0 external safety check for https://setasidesignal.net. Python standard library only, no secrets,
no site code. The site itself lives and deploys elsewhere.

**Schedule:** every hour at :37 UTC. The 11:37 UTC run (and manual runs by default) also crawls every page in the sitemap.
Manual run: Actions → SetAside safety check → Run workflow.

**Hourly checks:** key pages return 200; SSL valid and more than 14 days from expiry; security headers (CSP, HSTS,
X-Content-Type-Options, Referrer-Policy, Permissions-Policy, X-Frame-Options or frame-ancestors) and no stray noindex;
Google Safe Browsing (keyless transparency-report lookup); no Stripe payment links on the site (sponsors removed
Oct 2026); Kit signup form id unchanged; all outbound domains on an allowlist; terms and privacy text match `safety/baseline.json` (the retired /sponsor/ page, which now 301s to /, was dropped from the checks Dec 11 2026).

**Daily full check:** every sitemap page returns 200 and outbound/internal links are not broken.

**On failure** the run fails and one open `safety-alert` issue is created or updated; it is closed automatically when checks pass again.

If a content change is intentional, regenerate the baseline: `python3 scripts/safety_check.py --write-baseline` and commit `safety/baseline.json`.

## Daily SEO check (`seo-daily`)

`.github/workflows/seo-daily.yml` runs `scripts/seo_check.py` (stdlib only) every day at 12:17 UTC against the repo
variable `SITE_URL` (https://setasidesignal.net): titles, meta descriptions, canonical, one H1, heading order, noindex,
JSON-LD, Open Graph/Twitter tags, viewport, lang, favicon, hreflang, real 404 status, broken internal links, host and
https redirects. Any FAIL opens or updates one `SEO alert` issue (labels `safety-alert` + `seo`) and it closes itself on
the next clean run. Warnings are reported in the job summary and artifact but do not fail the run.
