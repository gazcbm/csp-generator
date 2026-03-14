import chalk from 'chalk';
import { RISKY_CDNS } from '../constants.js';

export function report(cspResult, risks, { pagesScanned, existingCsp, securityScore, inlines, sriRecommendations }) {
  const { headerName, headerValue, directives } = cspResult;

  console.log();
  console.log(chalk.bold.white('CSP Scanner Results'));
  console.log(chalk.gray('═'.repeat(60)));

  // Existing CSP
  if (existingCsp) {
    console.log();
    console.log(chalk.bold.yellow('Existing CSP detected:'));
    console.log(chalk.gray(existingCsp.slice(0, 200) + (existingCsp.length > 200 ? '...' : '')));
  }

  // Directives
  console.log();
  console.log(chalk.bold.white('Generated Policy:'));
  console.log();

  for (const [directive, sources] of Object.entries(directives)) {
    const colored = sources.map((s) => {
      if (s === "'self'") return chalk.green(s);
      if (isRisky(s)) return chalk.red(s);
      return chalk.yellow(s);
    });
    console.log(`  ${chalk.cyan(directive)} ${colored.join(' ')}`);
  }

  // Full header
  console.log();
  console.log(chalk.bold.white('Full Header:'));
  console.log(chalk.gray(`${headerName}: ${headerValue}`));

  // Risks
  if (risks.length > 0) {
    console.log();
    console.log(chalk.bold.white('Risk Analysis:'));
    console.log();

    for (const risk of risks) {
      const icon = risk.severity === 'high' ? chalk.red('[HIGH]')
        : risk.severity === 'medium' ? chalk.yellow('[MED]')
        : chalk.blue('[LOW]');
      console.log(`  ${icon} ${chalk.cyan(risk.directive)} ${chalk.gray(risk.source)}`);
      console.log(`       ${risk.message}`);
    }
  }

  // Inline Scripts & Styles
  if (inlines && inlines.length > 0) {
    console.log();
    console.log(chalk.bold.white('Inline Scripts & Styles:'));
    console.log();

    for (const entry of inlines) {
      const typeLabel = entry.type === 'script' ? chalk.magenta('SCRIPT') : chalk.blue('STYLE');
      const loc = entry.lineNumber ? chalk.gray(`~line ${entry.lineNumber}`) : '';
      const hashLabel = entry.safeToHash ? chalk.green(entry.hash) : chalk.red(entry.hash + ' (dynamic)');
      const preview = chalk.gray(entry.preview.replace(/\n/g, '\\n'));

      console.log(`  ${typeLabel} ${loc}`);
      console.log(`    ${preview}`);
      console.log(`    Hash: ${hashLabel}`);

      if (entry.hasTemplatePattern) {
        console.log(`    ${chalk.yellow('⚠ Template patterns detected:')} ${entry.templatePatterns.join(', ')}`);
      }
      if (!entry.safeToHash && entry.nonceGuidance) {
        console.log(`    ${chalk.yellow('→ Use a nonce instead of a hash for this element')}`);
      }
      console.log();
    }
  }

  // Security Score
  if (securityScore) {
    console.log();
    console.log(chalk.bold.white('Security Score:'));
    console.log();

    const gradeColor = securityScore.grade === 'A' ? chalk.green
      : securityScore.grade === 'B' ? chalk.green
      : securityScore.grade === 'C' ? chalk.yellow
      : securityScore.grade === 'D' ? chalk.yellow
      : chalk.red;

    console.log(`  Grade: ${gradeColor(securityScore.grade)} (${securityScore.points}/${securityScore.maxPoints})`);
    console.log();

    if (securityScore.deductions.length > 0) {
      for (const d of securityScore.deductions) {
        const icon = d.severity === 'high' ? chalk.red(`-${d.points}`)
          : d.severity === 'medium' ? chalk.yellow(`-${d.points}`)
          : chalk.blue(`-${d.points}`);
        console.log(`  ${icon} ${d.reason}`);
      }
    }

    if (securityScore.recommendations.length > 0) {
      console.log();
      console.log(chalk.bold.white('Recommendations:'));
      console.log();
      for (const rec of securityScore.recommendations) {
        console.log(`  ${chalk.cyan(rec.directive)}: ${rec.suggestion}`);
        console.log(`    ${chalk.gray('Add:')} ${chalk.white(rec.snippet)}`);
      }
    }
  }

  // SRI Recommendations
  if (sriRecommendations && sriRecommendations.length > 0) {
    console.log();
    console.log(chalk.bold.white('SRI Recommendations:'));
    console.log();

    for (const rec of sriRecommendations) {
      const typeLabel = rec.type === 'script' ? chalk.magenta('SCRIPT') : chalk.blue('STYLE');
      const corsLabel = rec.corsSupported ? chalk.green('CORS ✓') : chalk.red('No CORS');
      const stableLabel = rec.stable ? chalk.green('Stable') : chalk.yellow('Unstable');

      console.log(`  ${typeLabel} ${chalk.gray(rec.url)}`);
      console.log(`    ${corsLabel}  ${stableLabel}`);

      if (rec.integrity) {
        console.log(`    Integrity: ${chalk.white(rec.integrity)}`);
      }
      if (rec.readyTag) {
        console.log(`    ${chalk.gray('Tag:')} ${rec.readyTag}`);
      }
      for (const w of rec.warnings) {
        console.log(`    ${chalk.yellow('⚠')} ${w}`);
      }
      console.log();
    }
  }

  // Summary
  console.log();
  console.log(chalk.gray('═'.repeat(60)));
  const dirCount = Object.keys(directives).length;
  const originCount = Object.values(directives).reduce((n, s) => n + s.length, 0);
  const riskCount = risks.length;
  console.log(
    `${chalk.white('Pages:')} ${pagesScanned}  ` +
    `${chalk.white('Directives:')} ${dirCount}  ` +
    `${chalk.white('Origins:')} ${originCount}  ` +
    `${chalk.white('Risks:')} ${riskCount > 0 ? chalk.red(riskCount) : chalk.green(0)}` +
    (securityScore ? `  ${chalk.white('Score:')} ${securityScore.grade}` : '')
  );
  console.log();
}

function isRisky(source) {
  if (source.startsWith('http://')) return true;
  if (source === 'data:' || source === '*') return true;
  try {
    return RISKY_CDNS.includes(new URL(source).hostname);
  } catch {
    return false;
  }
}
