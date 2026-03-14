import { attachInterceptor } from './interceptor.js';
import { interact } from './interactor.js';
import { extractInlines as extractInlinesFromPage } from './inline-extractor.js';

/**
 * BFS crawl starting from startUrl.
 * @returns {{ pagesScanned: number, existingCsp: string|null, inlines: Array }}
 */
export async function crawl(browser, startUrl, resourceMap, options = {}) {
  const {
    depth = 1,
    followLinks = false,
    shouldInteract = false,
    timeout = 30000,
    hashAlgo = 'sha256',
    inlineHashing = true,
    onPage,
  } = options;

  const startOrigin = new URL(startUrl).origin;
  const visited = new Set();
  const queue = [{ url: startUrl, level: 0 }];
  let pagesScanned = 0;
  let existingCsp = null;
  const allInlines = [];

  while (queue.length > 0) {
    const { url, level } = queue.shift();

    const normalized = normalizeUrl(url);
    if (visited.has(normalized)) continue;
    visited.add(normalized);

    const page = await browser.newPage();
    const interceptor = attachInterceptor(page, resourceMap, startOrigin);

    try {
      await page.goto(url, { waitUntil: 'networkidle', timeout });
      pagesScanned++;

      if (!existingCsp) {
        existingCsp = interceptor.getExistingCsp();
      }

      if (onPage) onPage(url, pagesScanned);

      if (shouldInteract) {
        await interact(page);
      }

      if (inlineHashing) {
        const pageInlines = await extractInlinesFromPage(page, hashAlgo);
        for (const entry of pageInlines) {
          entry.pageUrl = url;
        }
        allInlines.push(...pageInlines);
      }

      if (followLinks && level < depth) {
        const links = await discoverLinks(page, startOrigin);
        for (const link of links) {
          if (!visited.has(normalizeUrl(link))) {
            queue.push({ url: link, level: level + 1 });
          }
        }
      }
    } catch (err) {
      if (onPage) onPage(url, pagesScanned, err);
    } finally {
      interceptor.detach();
      await page.close();
    }
  }

  return { pagesScanned, existingCsp, inlines: allInlines };
}

async function discoverLinks(page, origin) {
  try {
    const hrefs = await page.$$eval('a[href]', (anchors) =>
      anchors.map((a) => a.href)
    );
    return hrefs.filter((href) => {
      try {
        const u = new URL(href);
        return u.origin === origin && (u.protocol === 'http:' || u.protocol === 'https:');
      } catch {
        return false;
      }
    });
  } catch {
    return [];
  }
}

function normalizeUrl(url) {
  try {
    const u = new URL(url);
    u.hash = '';
    u.search = '';
    return u.href;
  } catch {
    return url;
  }
}
