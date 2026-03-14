/**
 * Attach a passive request listener to capture all resource loads.
 * Returns a detach function and a promise for existing CSP headers.
 */
export function attachInterceptor(page, resourceMap, siteOrigin) {
  let existingCsp = null;

  const onRequest = (request) => {
    const url = request.url();
    const resourceType = request.resourceType();
    resourceMap.addRequest(url, resourceType, siteOrigin);
  };

  const onResponse = (response) => {
    if (existingCsp) return;
    const headers = response.headers();
    const csp = headers['content-security-policy'] || headers['content-security-policy-report-only'];
    if (csp) {
      existingCsp = csp;
    }
  };

  page.on('request', onRequest);
  page.on('response', onResponse);

  return {
    detach() {
      page.off('request', onRequest);
      page.off('response', onResponse);
    },
    getExistingCsp() {
      return existingCsp;
    },
  };
}
