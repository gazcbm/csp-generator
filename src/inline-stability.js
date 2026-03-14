import { createHash } from 'node:crypto';

/**
 * Check stability of inline scripts/styles by loading the page multiple times.
 * Only checks pages where template patterns were detected.
 * @param {import('playwright').Browser} browser
 * @param {string} url
 * @param {Array} inlines - Inline entries (from extractInlines) for this URL
 * @param {string} hashAlgo
 * @param {number} loads - Number of page loads for comparison
 * @returns {Array} Updated inlines array with safeToHash and nonceGuidance
 */
export async function checkStability(browser, url, inlines, hashAlgo = 'sha256', loads = 3) {
  // Only proceed if there are inlines with template patterns
  const hasTemplates = inlines.some((i) => i.hasTemplatePattern);
  if (!hasTemplates) return inlines;

  // Collect hashes across multiple loads
  const hashSets = [];

  for (let i = 0; i < loads; i++) {
    const context = await browser.newContext();
    const page = await context.newPage();

    try {
      await page.goto(url, { waitUntil: 'networkidle', timeout: 30000 });
      const hashes = await collectInlineHashes(page, hashAlgo);
      hashSets.push(hashes);
    } catch {
      // If a load fails, skip it
    } finally {
      await page.close();
      await context.close();
    }
  }

  if (hashSets.length < 2) return inlines;

  // Compare: for each inline with template patterns, check if its content hash varies
  return inlines.map((entry) => {
    if (!entry.hasTemplatePattern) return entry;

    // Find matching inline across loads by position (type + index)
    const matchingHashes = hashSets.map((set) => {
      const matches = set.filter((h) => h.type === entry.type);
      // Try to find by approximate position
      const byContent = matches.find((h) => h.hash === entry.hash);
      if (byContent) return byContent.hash;
      // Fall back to index-based matching
      const idx = inlines.filter((i) => i.type === entry.type).indexOf(entry);
      return matches[idx]?.hash ?? null;
    }).filter(Boolean);

    const allSame = matchingHashes.every((h) => h === matchingHashes[0]);

    if (!allSame) {
      return {
        ...entry,
        safeToHash: false,
        nonceGuidance: generateNonceGuidance(entry.type),
      };
    }

    return entry;
  });
}

async function collectInlineHashes(page, hashAlgo) {
  const rawInlines = await page.evaluate(() => {
    const results = [];
    for (const el of document.querySelectorAll('script:not([src])')) {
      const type = (el.getAttribute('type') || '').toLowerCase();
      if (!type || type === 'text/javascript' || type === 'application/javascript' || type === 'module') {
        const content = el.textContent;
        if (content && content.trim()) {
          results.push({ type: 'script', content });
        }
      }
    }
    for (const el of document.querySelectorAll('style')) {
      const content = el.textContent;
      if (content && content.trim()) {
        results.push({ type: 'style', content });
      }
    }
    return results;
  });

  return rawInlines.map((r) => ({
    type: r.type,
    hash: createHash(hashAlgo).update(r.content).digest('base64'),
  }));
}

function generateNonceGuidance(type) {
  const directive = type === 'script' ? 'script-src' : 'style-src';
  return `This ${type} appears to have dynamic content (server-side templates).
Use a nonce instead of a hash:

CSP Header:
  ${directive} 'nonce-{random}' 'strict-dynamic'

Express example:
  import crypto from 'node:crypto';
  app.use((req, res, next) => {
    res.locals.nonce = crypto.randomBytes(16).toString('base64');
    next();
  });

Fastify example:
  fastify.decorateReply('nonce', '');
  fastify.addHook('onRequest', (req, reply, done) => {
    reply.nonce = crypto.randomBytes(16).toString('base64');
    done();
  });

Then add nonce="{nonce}" to your <${type}> tag.`;
}
