#!/usr/bin/env node

import { program } from 'commander';
import { chromium } from 'playwright';
import chalk from 'chalk';
import { resolve } from 'node:path';
import { mkdir } from 'node:fs/promises';

import { ResourceMap } from '../src/resource-map.js';
import { crawl } from '../src/crawler.js';
import { build } from '../src/csp-builder.js';
import { analyze } from '../src/risk-analyzer.js';
import { report as terminalReport } from '../src/reporters/terminal.js';
import { report as jsonReport } from '../src/reporters/json.js';
import { report as htmlReport } from '../src/reporters/html.js';
import { reportNginx, reportApache } from '../src/reporters/server-config.js';
import { score } from '../src/security-scorer.js';
import { checkStability } from '../src/inline-stability.js';
import { checkSri } from '../src/sri-checker.js';

program
  .name('csp-scan')
  .description('Scan a website and generate a Content Security Policy header')
  .argument('<url>', 'Target URL to scan')
  .option('--depth <n>', 'Crawl depth (levels of links to follow)', parseInt, 1)
  .option('--follow-links', 'Discover and crawl same-origin links', false)
  .option('--interact', 'Click buttons/modals to trigger lazy loads', false)
  .option('--report-only', 'Output as Content-Security-Policy-Report-Only', false)
  .option('--output <formats>', 'Comma-separated: terminal, json, html, nginx, apache', 'terminal')
  .option('--out-dir <path>', 'Directory for file outputs', '.')
  .option('--timeout <ms>', 'Page load timeout', parseInt, 30000)
  .option('--no-headless', 'Show browser window')
  .option('--hash-algo <algo>', 'Hash algorithm for inline hashing: sha256, sha384, sha512', 'sha256')
  .option('--no-inline-hashing', 'Skip inline script/style extraction')
  .option('--stability-loads <n>', 'Page loads for inline stability check', parseInt, 3)
  .option('--sri', 'Enable SRI recommendations for external resources', false)
  .action(run);

program.parse();

async function run(url, opts) {
  // Validate URL
  let parsedUrl;
  try {
    parsedUrl = new URL(url);
    if (!parsedUrl.protocol.startsWith('http')) throw new Error();
  } catch {
    console.error(chalk.red(`Invalid URL: ${url}`));
    process.exit(1);
  }

  const formats = opts.output.split(',').map((f) => f.trim().toLowerCase());
  const outDir = resolve(opts.outDir);
  await mkdir(outDir, { recursive: true });

  console.log(chalk.bold.white(`\nScanning ${url}...`));

  let browser;
  try {
    browser = await chromium.launch({ headless: opts.headless });
  } catch (err) {
    console.error(chalk.red(`Failed to launch browser: ${err.message}`));
    console.error(chalk.yellow('Run: npx playwright install chromium'));
    process.exit(1);
  }

  try {
    const resourceMap = new ResourceMap();

    const { pagesScanned, existingCsp, inlines } = await crawl(browser, url, resourceMap, {
      depth: opts.depth,
      followLinks: opts.followLinks,
      shouldInteract: opts.interact,
      timeout: opts.timeout,
      hashAlgo: opts.hashAlgo,
      inlineHashing: opts.inlineHashing,
      onPage(pageUrl, count, err) {
        if (err) {
          console.log(chalk.yellow(`  [${count}] ${pageUrl} — ${err.message}`));
        } else {
          console.log(chalk.gray(`  [${count}] ${pageUrl}`));
        }
      },
    });

    // Run stability check if template patterns detected
    let checkedInlines = inlines;
    if (inlines.length > 0 && inlines.some((i) => i.hasTemplatePattern)) {
      console.log(chalk.gray('  Checking inline content stability...'));
      // Group inlines by page URL and check each
      const pageUrls = [...new Set(inlines.map((i) => i.pageUrl))];
      for (const pageUrl of pageUrls) {
        const pageInlines = inlines.filter((i) => i.pageUrl === pageUrl);
        if (pageInlines.some((i) => i.hasTemplatePattern)) {
          const updated = await checkStability(browser, pageUrl, pageInlines, opts.hashAlgo, opts.stabilityLoads);
          checkedInlines = checkedInlines.map((i) => {
            if (i.pageUrl !== pageUrl) return i;
            const match = updated.find((u) => u.hash === i.hash && u.type === i.type);
            return match || i;
          });
        }
      }
    }

    // Build inline hashes for safe-to-hash inlines
    const inlineHashes = checkedInlines
      .filter((i) => i.safeToHash)
      .map((i) => ({
        directive: i.type === 'script' ? 'script-src' : 'style-src',
        hash: i.hash,
      }));

    const cspResult = build(resourceMap, { reportOnly: opts.reportOnly, inlineHashes });
    const risks = analyze(cspResult, existingCsp);
    const securityScore = score(cspResult, risks, checkedInlines, existingCsp);

    // SRI recommendations
    let sriRecommendations = [];
    if (opts.sri) {
      console.log(chalk.gray('  Checking SRI for external resources...'));
      const sriPage = await browser.newPage();
      try {
        await sriPage.goto(url, { waitUntil: 'networkidle', timeout: opts.timeout });
        sriRecommendations = await checkSri(sriPage, parsedUrl.origin, { hashAlgo: 'sha384' });
      } finally {
        await sriPage.close();
      }
    }

    const meta = { url, pagesScanned, existingCsp, securityScore, inlines: checkedInlines, sriRecommendations };

    // Run reporters
    const outputFiles = [];

    if (formats.includes('terminal')) {
      terminalReport(cspResult, risks, meta);
    }
    if (formats.includes('json')) {
      const f = await jsonReport(cspResult, risks, meta, outDir);
      outputFiles.push(f);
    }
    if (formats.includes('html')) {
      const f = await htmlReport(cspResult, risks, meta, outDir);
      outputFiles.push(f);
    }
    if (formats.includes('nginx')) {
      const f = await reportNginx(cspResult, outDir);
      outputFiles.push(f);
    }
    if (formats.includes('apache')) {
      const f = await reportApache(cspResult, outDir);
      outputFiles.push(f);
    }

    if (outputFiles.length > 0) {
      console.log(chalk.green('Files written:'));
      for (const f of outputFiles) {
        console.log(chalk.gray(`  ${f}`));
      }
      console.log();
    }
  } catch (err) {
    console.error(chalk.red(`Error: ${err.message}`));
    process.exit(1);
  } finally {
    await browser.close();
  }
}
