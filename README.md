# csp-scan

A CLI tool that loads a website with a real browser (Playwright), intercepts all network requests, and generates a Content Security Policy header — with inline script/style hashing, SRI recommendations, and security scoring.

## Install

```bash
npm install
npx playwright install chromium
```

## Usage

```bash
node bin/csp-scan.js <url> [options]
```

### Options

| Flag | Description | Default |
|---|---|---|
| `<url>` | Target URL to scan (required) | — |
| `--depth <n>` | Crawl depth (levels of links to follow) | `1` |
| `--follow-links` | Discover and crawl same-origin links | `false` |
| `--interact` | Click buttons/modals to trigger lazy-loaded resources | `false` |
| `--report-only` | Output as `Content-Security-Policy-Report-Only` | `false` |
| `--output <formats>` | Comma-separated: `terminal`, `json`, `html`, `nginx`, `apache` | `terminal` |
| `--out-dir <path>` | Directory for file outputs | `.` |
| `--timeout <ms>` | Page load timeout | `30000` |
| `--no-headless` | Show browser window | `false` |
| `--hash-algo <algo>` | Hash algorithm for inline hashing: `sha256`, `sha384`, `sha512` | `sha256` |
| `--no-inline-hashing` | Skip inline script/style extraction | enabled |
| `--stability-loads <n>` | Number of page loads for inline stability check | `3` |
| `--sri` | Enable SRI recommendations for external resources | `false` |

### Examples

Basic scan with terminal output:

```bash
node bin/csp-scan.js https://example.com
```

Generate all output formats:

```bash
node bin/csp-scan.js https://example.com --output terminal,json,html,nginx,apache
```

Crawl same-origin links two levels deep:

```bash
node bin/csp-scan.js https://example.com --follow-links --depth 2
```

Interact with page elements to discover lazy-loaded resources:

```bash
node bin/csp-scan.js https://example.com --interact
```

Generate a report-only policy and save to a specific directory:

```bash
node bin/csp-scan.js https://example.com --report-only --output json,html --out-dir ./reports
```

Scan with SHA-384 inline hashing and SRI recommendations:

```bash
node bin/csp-scan.js https://example.com --hash-algo sha384 --sri
```

Skip inline hashing:

```bash
node bin/csp-scan.js https://example.com --no-inline-hashing
```

## Output Formats

| Format | File | Description |
|---|---|---|
| `terminal` | — | Color-coded output to stdout |
| `json` | `csp-report.json` | Machine-readable scan results |
| `html` | `csp-report.html` | Self-contained HTML report with color-coded directives and risk table |
| `nginx` | `csp-nginx.conf` | Ready-to-use `add_header` directive |
| `apache` | `csp-apache.conf` | Ready-to-use `Header set` directive |

## Risk Analysis

The scanner flags potential issues in the generated policy:

- **HIGH** — Broad wildcards (`*`, `https:`), `data:` in `script-src`, `unsafe-inline`/`unsafe-eval` in existing CSP
- **MEDIUM** — HTTP origins (vulnerable to MITM), known risky CDNs that serve user-uploaded content, missing `object-src`, wildcard subdomains (`*.example.com`)
- **LOW** — Directives with more than 15 origins (consider consolidating), missing `base-uri`, `data:` in `style-src`

## Security Score

Each scan produces a letter grade (A–F) on a 100-point scale. Points are deducted for:

- Each risk found (high: -20, medium: -10, low: -5)
- Missing defensive directives like `object-src`, `base-uri`, `frame-ancestors` (-10 each)
- Dynamic inline content requiring `unsafe-inline` (-15)

Actionable recommendations are provided for missing directives.

## Inline Script & Style Hashing

By default, the scanner extracts all inline `<script>` and `<style>` elements, computes their content hashes, and includes them in the generated CSP. This avoids the need for `'unsafe-inline'`.

- Non-executable script types (`application/json`, `application/ld+json`, etc.) are skipped
- Server-side template patterns (`{{`, `<%`, `<?`, `${}`, `@{}`) are detected automatically
- When templates are found, a stability check re-loads the page to see if the content changes between loads
- Dynamic inlines are flagged as unsafe to hash, with guidance on using nonces instead
- Use `--no-inline-hashing` to disable, or `--hash-algo` to change the algorithm

## SRI Recommendations

With `--sri`, the scanner identifies external scripts and stylesheets and generates Subresource Integrity hashes:

- Fetches each external resource twice to verify content stability
- Checks for CORS support (`Access-Control-Allow-Origin` header)
- Generates ready-to-use `<script>` / `<link>` tags with `integrity` and `crossorigin` attributes
- Warns when CORS is missing or content is unstable

## How It Works

1. Launches a headless Chromium browser via Playwright
2. Navigates to the target URL and passively intercepts all network requests
3. Maps each request's resource type (script, stylesheet, image, etc.) to the corresponding CSP directive
4. Extracts inline scripts/styles and computes content hashes
5. Optionally crawls same-origin links and interacts with page elements
6. Checks inline stability for pages with detected template patterns
7. Builds a CSP header from the collected origins and inline hashes
8. Analyzes the policy for risky patterns and computes a security score
9. Optionally generates SRI recommendations for external resources
10. Outputs results in the requested formats
