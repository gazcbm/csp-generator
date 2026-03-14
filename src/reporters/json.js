import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';

export async function report(cspResult, risks, meta, outDir) {
  const inlines = meta.inlines || [];
  const data = {
    url: meta.url,
    scannedAt: new Date().toISOString(),
    pagesScanned: meta.pagesScanned,
    header: {
      name: cspResult.headerName,
      value: cspResult.headerValue,
    },
    directives: cspResult.directives,
    risks,
    securityScore: meta.securityScore || null,
    recommendations: meta.securityScore?.recommendations || [],
    inlineScripts: inlines.filter((i) => i.type === 'script').map(stripContent),
    inlineStyles: inlines.filter((i) => i.type === 'style').map(stripContent),
    sriRecommendations: meta.sriRecommendations || [],
  };

  function stripContent(entry) {
    const { content, ...rest } = entry;
    return rest;
  }

  const filePath = join(outDir, 'csp-report.json');
  await writeFile(filePath, JSON.stringify(data, null, 2) + '\n');
  return filePath;
}
