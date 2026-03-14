import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';

export async function report(cspResult, risks, meta, outDir) {
  const { headerName, headerValue, directives } = cspResult;
  const securityScore = meta.securityScore;
  const inlines = meta.inlines || [];
  const sriRecommendations = meta.sriRecommendations || [];

  const directiveCards = Object.entries(directives)
    .map(([directive, sources]) => {
      const badges = sources
        .map((s) => {
          let cls = 'badge-external';
          if (s === "'self'") cls = 'badge-self';
          else if (s.startsWith('http://') || s === 'data:' || s === '*') cls = 'badge-risky';
          return `<span class="badge ${cls}">${escapeHtml(s)}</span>`;
        })
        .join(' ');
      return `<div class="card"><h3>${escapeHtml(directive)}</h3><div class="sources">${badges}</div></div>`;
    })
    .join('\n');

  const riskRows = risks
    .map((r) => {
      const cls = `severity-${r.severity}`;
      return `<tr>
        <td><span class="severity ${cls}">${r.severity.toUpperCase()}</span></td>
        <td>${escapeHtml(r.directive)}</td>
        <td><code>${escapeHtml(r.source)}</code></td>
        <td>${escapeHtml(r.message)}</td>
      </tr>`;
    })
    .join('\n');

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CSP Report — ${escapeHtml(meta.url)}</title>
<style>
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; background: #0d1117; color: #c9d1d9; padding: 2rem; line-height: 1.6; }
  .container { max-width: 960px; margin: 0 auto; }
  h1 { color: #f0f6fc; margin-bottom: 0.5rem; }
  h2 { color: #f0f6fc; margin: 2rem 0 1rem; border-bottom: 1px solid #30363d; padding-bottom: 0.5rem; }
  h3 { color: #58a6ff; margin-bottom: 0.5rem; }
  .meta { color: #8b949e; margin-bottom: 1.5rem; }
  pre { background: #161b22; border: 1px solid #30363d; border-radius: 6px; padding: 1rem; overflow-x: auto; white-space: pre-wrap; word-break: break-all; cursor: pointer; position: relative; }
  pre:hover::after { content: 'Click to copy'; position: absolute; top: 0.5rem; right: 0.5rem; background: #30363d; padding: 0.2rem 0.5rem; border-radius: 4px; font-size: 0.75rem; }
  .card { background: #161b22; border: 1px solid #30363d; border-radius: 6px; padding: 1rem; margin-bottom: 0.75rem; }
  .sources { display: flex; flex-wrap: wrap; gap: 0.4rem; }
  .badge { padding: 0.2rem 0.6rem; border-radius: 12px; font-size: 0.85rem; font-family: monospace; }
  .badge-self { background: #1a3a2a; color: #3fb950; }
  .badge-external { background: #0c2d6b; color: #58a6ff; }
  .badge-risky { background: #4a1d1d; color: #f85149; }
  table { width: 100%; border-collapse: collapse; margin-top: 0.5rem; }
  th, td { text-align: left; padding: 0.6rem 0.8rem; border-bottom: 1px solid #30363d; }
  th { color: #8b949e; font-weight: 600; }
  .severity { padding: 0.15rem 0.5rem; border-radius: 10px; font-size: 0.75rem; font-weight: 700; text-transform: uppercase; }
  .severity-high { background: #4a1d1d; color: #f85149; }
  .severity-medium { background: #3d2e00; color: #d29922; }
  .severity-low { background: #0c2d6b; color: #58a6ff; }
  .grade-badge { display: inline-block; font-size: 1.5rem; font-weight: 700; padding: 0.3rem 0.8rem; border-radius: 8px; margin-left: 1rem; }
  .grade-a, .grade-b { background: #1a3a2a; color: #3fb950; }
  .grade-c, .grade-d { background: #3d2e00; color: #d29922; }
  .grade-f { background: #4a1d1d; color: #f85149; }
  .inline-dynamic { background: #3d2e00; }
  .inline-safe { background: #161b22; }
  .rec-card { background: #161b22; border: 1px solid #30363d; border-radius: 6px; padding: 1rem; margin-bottom: 0.75rem; }
  .rec-card h4 { color: #58a6ff; margin-bottom: 0.5rem; }
  .copy-tag { background: #0d1117; border: 1px solid #30363d; padding: 0.5rem; border-radius: 4px; font-family: monospace; font-size: 0.8rem; overflow-x: auto; white-space: pre-wrap; word-break: break-all; cursor: pointer; position: relative; }
  .copy-tag:hover::after { content: 'Click to copy'; position: absolute; top: 0.3rem; right: 0.5rem; background: #30363d; padding: 0.2rem 0.5rem; border-radius: 4px; font-size: 0.7rem; }
  code { background: #161b22; padding: 0.1rem 0.4rem; border-radius: 4px; font-size: 0.85em; }
  .summary { display: flex; gap: 2rem; margin-top: 1rem; }
  .summary .stat { text-align: center; }
  .summary .stat .num { font-size: 1.5rem; font-weight: 700; color: #f0f6fc; }
  .summary .stat .label { font-size: 0.85rem; color: #8b949e; }
</style>
</head>
<body>
<div class="container">
  <h1>CSP Scan Report</h1>
  <p class="meta">${escapeHtml(meta.url)} &mdash; ${new Date().toISOString()}</p>

  <div class="summary">
    <div class="stat"><div class="num">${meta.pagesScanned}</div><div class="label">Pages Scanned</div></div>
    <div class="stat"><div class="num">${Object.keys(directives).length}</div><div class="label">Directives</div></div>
    <div class="stat"><div class="num">${Object.values(directives).reduce((n, s) => n + s.length, 0)}</div><div class="label">Origins</div></div>
    <div class="stat"><div class="num">${risks.length}</div><div class="label">Risks</div></div>
    ${securityScore ? `<div class="stat"><div class="num"><span class="grade-badge grade-${securityScore.grade.toLowerCase()}">${escapeHtml(securityScore.grade)}</span></div><div class="label">${securityScore.points}/${securityScore.maxPoints}</div></div>` : ''}
  </div>

  <h2>Generated CSP Header</h2>
  <pre onclick="navigator.clipboard.writeText(this.textContent)">${escapeHtml(headerName)}: ${escapeHtml(headerValue)}</pre>

  <h2>Directives</h2>
  ${directiveCards}

  ${risks.length > 0 ? `
  <h2>Risk Analysis</h2>
  <table>
    <thead><tr><th>Severity</th><th>Directive</th><th>Source</th><th>Issue</th></tr></thead>
    <tbody>${riskRows}</tbody>
  </table>` : ''}

  ${inlines.length > 0 ? `
  <h2>Inline Scripts &amp; Styles</h2>
  <table>
    <thead><tr><th>Type</th><th>Location</th><th>Preview</th><th>Hash</th><th>Status</th></tr></thead>
    <tbody>${inlines.map((i) => `<tr class="${i.safeToHash ? 'inline-safe' : 'inline-dynamic'}">
      <td>${escapeHtml(i.type)}</td>
      <td>${i.lineNumber ? '~line ' + i.lineNumber : '—'}${i.pageUrl ? '<br><small>' + escapeHtml(i.pageUrl) + '</small>' : ''}</td>
      <td><code>${escapeHtml(i.preview.replace(/\n/g, '\\n'))}</code></td>
      <td><code>${escapeHtml(i.hash)}</code></td>
      <td>${i.safeToHash
        ? '<span class="severity severity-low">Safe</span>'
        : '<span class="severity severity-high">Dynamic</span>'
      }${i.hasTemplatePattern ? '<br><small>Template: ' + escapeHtml(i.templatePatterns.join(', ')) + '</small>' : ''}</td>
    </tr>`).join('\n')}</tbody>
  </table>` : ''}

  ${securityScore && securityScore.recommendations.length > 0 ? `
  <h2>Recommendations</h2>
  ${securityScore.recommendations.map((rec) => `<div class="rec-card">
    <h4>${escapeHtml(rec.directive)}</h4>
    <p>${escapeHtml(rec.suggestion)}</p>
    <code>${escapeHtml(rec.snippet)}</code>
  </div>`).join('\n')}` : ''}

  ${sriRecommendations.length > 0 ? `
  <h2>SRI Recommendations</h2>
  <table>
    <thead><tr><th>Type</th><th>URL</th><th>CORS</th><th>Stable</th><th>Integrity</th></tr></thead>
    <tbody>${sriRecommendations.map((r) => `<tr>
      <td>${escapeHtml(r.type)}</td>
      <td><code>${escapeHtml(r.url)}</code></td>
      <td>${r.corsSupported ? '<span class="severity severity-low">Yes</span>' : '<span class="severity severity-high">No</span>'}</td>
      <td>${r.stable ? '<span class="severity severity-low">Yes</span>' : '<span class="severity severity-medium">No</span>'}</td>
      <td>${r.integrity ? '<code>' + escapeHtml(r.integrity) + '</code>' : '—'}</td>
    </tr>`).join('\n')}</tbody>
  </table>
  ${sriRecommendations.filter((r) => r.readyTag).map((r) => `
  <div class="rec-card">
    <h4>${escapeHtml(r.type)}: ${escapeHtml(r.url)}</h4>
    <div class="copy-tag" onclick="navigator.clipboard.writeText(this.textContent)">${escapeHtml(r.readyTag)}</div>
    ${r.warnings.length > 0 ? '<p style="color:#d29922;margin-top:0.5rem">⚠ ' + r.warnings.map(escapeHtml).join('<br>⚠ ') + '</p>' : ''}
  </div>`).join('\n')}` : ''}
</div>
</body>
</html>
`;

  const filePath = join(outDir, 'csp-report.html');
  await writeFile(filePath, html);
  return filePath;
}

function escapeHtml(str) {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}
