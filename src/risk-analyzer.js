import { RISKY_CDNS } from './constants.js';

/**
 * Analyze CSP result for risky configurations.
 * @returns {Array<{ severity: string, directive: string, source: string, message: string }>}
 */
export function analyze(cspResult, existingCsp) {
  const risks = [];

  for (const [directive, sources] of Object.entries(cspResult.directives)) {
    for (const source of sources) {
      // Broad wildcards
      if (source === '*' || source === 'https:' || source === 'http:') {
        risks.push({
          severity: 'high',
          directive,
          source,
          message: `Broad wildcard "${source}" allows loading from any origin`,
        });
      }

      // HTTP origins (not https)
      if (source.startsWith('http://')) {
        risks.push({
          severity: 'medium',
          directive,
          source,
          message: 'HTTP origin is vulnerable to man-in-the-middle attacks',
        });
      }

      // data: in script-src
      if (source === 'data:' && directive === 'script-src') {
        risks.push({
          severity: 'high',
          directive,
          source,
          message: 'data: URIs in script-src allow arbitrary script injection',
        });
      }

      // Known risky CDNs
      try {
        const hostname = new URL(source).hostname;
        if (RISKY_CDNS.includes(hostname)) {
          risks.push({
            severity: 'medium',
            directive,
            source,
            message: `${hostname} allows user-uploaded content and can be used to bypass CSP`,
          });
        }
      } catch {
        // Not a URL-like source
      }
    }

    // Too many origins per directive
    if (sources.length > 15) {
      risks.push({
        severity: 'low',
        directive,
        source: `(${sources.length} origins)`,
        message: `Directive has ${sources.length} origins — consider consolidating`,
      });
    }
  }

  // Missing object-src
  if (!cspResult.directives['object-src']) {
    risks.push({
      severity: 'medium',
      directive: 'object-src',
      source: '(missing)',
      message: 'Missing object-src directive — allows plugin content (Flash, Java) by default',
    });
  }

  // Missing base-uri
  if (!cspResult.directives['base-uri']) {
    risks.push({
      severity: 'low',
      directive: 'base-uri',
      source: '(missing)',
      message: 'Missing base-uri directive — allows base tag hijacking',
    });
  }

  // Wildcard subdomain sources
  for (const [directive, sources] of Object.entries(cspResult.directives)) {
    for (const source of sources) {
      if (/^\*\./.test(source) || /^https?:\/\/\*\./.test(source)) {
        risks.push({
          severity: 'medium',
          directive,
          source,
          message: 'Wildcard subdomain allows any subdomain — consider pinning specific subdomains',
        });
      }

      // data: in style-src
      if (source === 'data:' && directive === 'style-src') {
        risks.push({
          severity: 'low',
          directive,
          source,
          message: 'data: URIs in style-src can be used for data exfiltration',
        });
      }
    }
  }

  // Check existing CSP for unsafe directives
  if (existingCsp) {
    if (existingCsp.includes("'unsafe-inline'")) {
      risks.push({
        severity: 'high',
        directive: 'existing-csp',
        source: "'unsafe-inline'",
        message: "Existing CSP uses 'unsafe-inline' which defeats XSS protection",
      });
    }
    if (existingCsp.includes("'unsafe-eval'")) {
      risks.push({
        severity: 'high',
        directive: 'existing-csp',
        source: "'unsafe-eval'",
        message: "Existing CSP uses 'unsafe-eval' which allows dynamic code execution",
      });
    }
  }

  return risks;
}
