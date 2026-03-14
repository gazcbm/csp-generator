import { createHash } from 'node:crypto';

const MAX_RESOURCE_SIZE = 10 * 1024 * 1024; // 10MB

/**
 * Check external scripts/stylesheets for SRI recommendations.
 * @param {import('playwright').Page} page
 * @param {string} siteOrigin
 * @param {{ hashAlgo?: string }} options
 * @returns {Array<SriRecommendation>}
 */
export async function checkSri(page, siteOrigin, options = {}) {
  const { hashAlgo = 'sha384' } = options;

  const resources = await page.evaluate(() => {
    const results = [];
    for (const el of document.querySelectorAll('script[src]')) {
      results.push({ type: 'script', url: el.src, tag: el.outerHTML });
    }
    for (const el of document.querySelectorAll('link[rel="stylesheet"][href]')) {
      results.push({ type: 'stylesheet', url: el.href, tag: el.outerHTML });
    }
    return results;
  });

  const recommendations = [];

  for (const resource of resources) {
    // Skip same-origin, data:, blob: URIs
    try {
      const url = new URL(resource.url);
      if (url.origin === siteOrigin) continue;
      if (url.protocol === 'data:' || url.protocol === 'blob:') continue;
    } catch {
      continue;
    }

    const rec = await checkResource(resource, hashAlgo);
    if (rec) recommendations.push(rec);
  }

  return recommendations;
}

async function checkResource(resource, hashAlgo) {
  const warnings = [];
  let hash1, hash2;
  let corsSupported = false;
  let finalUrl = resource.url;

  // First fetch
  try {
    const resp = await fetch(resource.url, { redirect: 'follow' });
    finalUrl = resp.url;

    // Check CORS
    const acao = resp.headers.get('access-control-allow-origin');
    corsSupported = acao === '*' || !!acao;
    if (!corsSupported) {
      warnings.push('No CORS headers — SRI will fail without crossorigin support');
    }

    // Check size
    const contentLength = parseInt(resp.headers.get('content-length') || '0', 10);
    if (contentLength > MAX_RESOURCE_SIZE) {
      warnings.push(`Resource exceeds ${MAX_RESOURCE_SIZE / 1024 / 1024}MB — skipped`);
      return {
        type: resource.type,
        url: resource.url,
        integrity: null,
        crossorigin: 'anonymous',
        corsSupported,
        stable: false,
        readyTag: null,
        warnings,
      };
    }

    const body = await resp.arrayBuffer();
    hash1 = createHash(hashAlgo).update(Buffer.from(body)).digest('base64');
  } catch (err) {
    warnings.push(`Fetch failed: ${err.message}`);
    return {
      type: resource.type,
      url: resource.url,
      integrity: null,
      crossorigin: 'anonymous',
      corsSupported: false,
      stable: false,
      readyTag: null,
      warnings,
    };
  }

  // Second fetch for stability check
  try {
    const resp2 = await fetch(resource.url, { redirect: 'follow' });
    const body2 = await resp2.arrayBuffer();
    hash2 = createHash(hashAlgo).update(Buffer.from(body2)).digest('base64');
  } catch {
    warnings.push('Second fetch failed — stability unknown');
    hash2 = hash1; // Treat as stable if second fetch fails
  }

  const stable = hash1 === hash2;
  if (!stable) {
    warnings.push('Content changed between fetches — SRI hash would break on updates');
  }

  const integrity = stable ? `${hashAlgo}-${hash1}` : null;

  // Build ready-to-use tag
  let readyTag = null;
  if (integrity) {
    if (resource.type === 'script') {
      readyTag = `<script src="${finalUrl}" integrity="${integrity}" crossorigin="anonymous"></script>`;
    } else {
      readyTag = `<link rel="stylesheet" href="${finalUrl}" integrity="${integrity}" crossorigin="anonymous">`;
    }
  }

  return {
    type: resource.type,
    url: resource.url,
    integrity,
    crossorigin: 'anonymous',
    corsSupported,
    stable,
    readyTag,
    warnings,
  };
}
