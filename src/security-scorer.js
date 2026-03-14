/**
 * Security scoring and recommendations for generated CSP.
 * @param {object} cspResult - Output from build()
 * @param {Array} risks - Output from analyze()
 * @param {Array|null} inlines - Inline extraction results (null if not run)
 * @param {string|null} existingCsp - Existing CSP header string
 * @returns {{ grade: string, points: number, maxPoints: number, deductions: Array, recommendations: Array }}
 */
export function score(cspResult, risks, inlines, existingCsp) {
  const maxPoints = 100;
  let points = maxPoints;
  const deductions = [];
  const recommendations = [];

  // Deduct per risk severity
  for (const risk of risks) {
    let amount;
    if (risk.severity === 'high') amount = 20;
    else if (risk.severity === 'medium') amount = 10;
    else amount = 5;

    points -= amount;
    deductions.push({
      points: amount,
      reason: `${risk.directive}: ${risk.message}`,
      severity: risk.severity,
    });
  }

  // Deduct for missing defensive directives
  const directives = cspResult.directives;

  if (!directives['object-src']) {
    points -= 10;
    deductions.push({ points: 10, reason: "Missing object-src directive", severity: 'medium' });
    recommendations.push({
      directive: 'object-src',
      suggestion: "Add object-src 'none' to block plugin-based content (Flash, Java)",
      snippet: "object-src 'none'",
    });
  }

  if (!directives['base-uri']) {
    points -= 10;
    deductions.push({ points: 10, reason: "Missing base-uri directive", severity: 'medium' });
    recommendations.push({
      directive: 'base-uri',
      suggestion: "Add base-uri 'self' to prevent base tag hijacking",
      snippet: "base-uri 'self'",
    });
  }

  if (!directives['frame-ancestors']) {
    points -= 10;
    deductions.push({ points: 10, reason: "Missing frame-ancestors directive", severity: 'medium' });
    recommendations.push({
      directive: 'frame-ancestors',
      suggestion: "Add frame-ancestors 'self' to prevent clickjacking",
      snippet: "frame-ancestors 'self'",
    });
  }

  // Deduct if unsafe-inline is required due to dynamic inlines
  if (inlines && inlines.some((i) => !i.safeToHash)) {
    points -= 15;
    deductions.push({
      points: 15,
      reason: "Dynamic inline scripts/styles detected — 'unsafe-inline' may be required",
      severity: 'high',
    });
  }

  // Clamp to 0
  points = Math.max(0, points);

  const grade =
    points >= 90 ? 'A' :
    points >= 80 ? 'B' :
    points >= 70 ? 'C' :
    points >= 60 ? 'D' : 'F';

  return { grade, points, maxPoints, deductions, recommendations };
}
