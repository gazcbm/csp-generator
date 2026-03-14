import { DIRECTIVE_ORDER } from './constants.js';

/**
 * Build CSP header from a ResourceMap.
 * @returns {{ headerName: string, headerValue: string, directives: object }}
 */
export function build(resourceMap, options = {}) {
  const { reportOnly = false, inlineHashes = [] } = options;

  const headerName = reportOnly
    ? 'Content-Security-Policy-Report-Only'
    : 'Content-Security-Policy';

  const raw = resourceMap.getDirectives();

  // Always include default-src 'self'
  const directives = { "default-src": ["'self'"] };

  // Add directives that have sources beyond what default-src covers
  for (const directive of DIRECTIVE_ORDER) {
    if (directive === 'default-src') continue;
    const sources = raw[directive];
    if (!sources || sources.length === 0) continue;

    // Only emit if there are external origins (not just 'self')
    const hasExternal = sources.some((s) => s !== "'self'");
    if (hasExternal) {
      directives[directive] = sources.sort();
    }
  }

  // Append inline hashes to matching directives
  for (const { directive, hash } of inlineHashes) {
    if (!directives[directive]) {
      directives[directive] = ["'self'"];
    }
    directives[directive].push(`'${hash}'`);
    // Add 'unsafe-inline' as CSP Level 1 fallback — Level 2+ browsers ignore it when hashes present
    if (!directives[directive].includes("'unsafe-inline'")) {
      directives[directive].push("'unsafe-inline'");
    }
  }

  // Build header value string
  const parts = [];
  for (const directive of DIRECTIVE_ORDER) {
    if (directives[directive]) {
      parts.push(`${directive} ${directives[directive].join(' ')}`);
    }
  }

  const headerValue = parts.join('; ');

  return { headerName, headerValue, directives };
}
