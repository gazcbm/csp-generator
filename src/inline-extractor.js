import { createHash } from 'node:crypto';
import { TEMPLATE_PATTERNS } from './constants.js';

const MAX_INLINES = 200;
const NON_EXECUTABLE_TYPES = [
  'application/json',
  'application/ld+json',
  'text/template',
  'text/html',
  'text/ng-template',
];

/**
 * Extract inline scripts and styles from a page, compute hashes.
 * @param {import('playwright').Page} page
 * @param {string} hashAlgo - sha256, sha384, or sha512
 * @returns {Array<InlineEntry>}
 */
export async function extractInlines(page, hashAlgo = 'sha256') {
  const rawInlines = await page.evaluate(() => {
    const results = [];
    const fullHtml = document.documentElement.outerHTML;

    // Inline scripts (no src attribute)
    const scripts = document.querySelectorAll('script:not([src])');
    for (const el of scripts) {
      const content = el.textContent;
      const type = (el.getAttribute('type') || '').toLowerCase();
      const outerHTML = el.outerHTML;
      const offset = fullHtml.indexOf(outerHTML);
      results.push({ type: 'script', content, scriptType: type, offset, outerHTML });
    }

    // Inline styles
    const styles = document.querySelectorAll('style');
    for (const el of styles) {
      const content = el.textContent;
      const outerHTML = el.outerHTML;
      const offset = fullHtml.indexOf(outerHTML);
      results.push({ type: 'style', content, scriptType: '', offset, outerHTML });
    }

    return results;
  });

  const entries = [];

  for (const raw of rawInlines) {
    // Skip non-executable script types
    if (raw.type === 'script' && raw.scriptType && NON_EXECUTABLE_TYPES.includes(raw.scriptType)) {
      continue;
    }

    // Skip empty/whitespace-only content
    if (!raw.content || !raw.content.trim()) {
      continue;
    }

    if (entries.length >= MAX_INLINES) {
      console.warn(`Warning: More than ${MAX_INLINES} inline elements found — truncating`);
      break;
    }

    const content = raw.content;
    const hash = computeHash(content, hashAlgo);
    const lineNumber = raw.offset >= 0 ? countNewlines(raw.offset, await page.content()) + 1 : null;

    // Check for template patterns
    const matchedPatterns = [];
    for (const pattern of TEMPLATE_PATTERNS) {
      if (pattern.test(content)) {
        matchedPatterns.push(pattern.source);
      }
    }

    entries.push({
      type: raw.type,
      content,
      preview: content.trim().slice(0, 60),
      lineNumber,
      hash: `${hashAlgo}-${hash}`,
      hashAlgo,
      hasTemplatePattern: matchedPatterns.length > 0,
      templatePatterns: matchedPatterns,
      safeToHash: true,
    });
  }

  return entries;
}

function computeHash(content, algo) {
  return createHash(algo).update(content).digest('base64');
}

function countNewlines(offset, html) {
  let count = 0;
  for (let i = 0; i < offset && i < html.length; i++) {
    if (html[i] === '\n') count++;
  }
  return count;
}
