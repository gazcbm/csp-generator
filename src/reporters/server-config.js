import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';

export function toNginx(cspResult) {
  return `add_header ${cspResult.headerName} "${cspResult.headerValue}" always;\n`;
}

export function toApache(cspResult) {
  return `Header set ${cspResult.headerName} "${cspResult.headerValue}"\n`;
}

export async function reportNginx(cspResult, outDir) {
  const filePath = join(outDir, 'csp-nginx.conf');
  await writeFile(filePath, toNginx(cspResult));
  return filePath;
}

export async function reportApache(cspResult, outDir) {
  const filePath = join(outDir, 'csp-apache.conf');
  await writeFile(filePath, toApache(cspResult));
  return filePath;
}
