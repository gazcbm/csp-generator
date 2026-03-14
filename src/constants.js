/** Playwright resourceType → CSP directive mapping */
export const RESOURCE_TYPE_TO_DIRECTIVE = {
  script: 'script-src',
  stylesheet: 'style-src',
  image: 'img-src',
  font: 'font-src',
  xhr: 'connect-src',
  fetch: 'connect-src',
  websocket: 'connect-src',
  eventsource: 'connect-src',
  document: 'frame-src',
  media: 'media-src',
  manifest: 'manifest-src',
  other: 'default-src',
};

/** Ordered list of CSP directives for consistent output */
export const DIRECTIVE_ORDER = [
  'default-src',
  'script-src',
  'style-src',
  'img-src',
  'font-src',
  'connect-src',
  'frame-src',
  'media-src',
  'manifest-src',
  'object-src',
  'base-uri',
  'form-action',
  'frame-ancestors',
];

/** Known risky CDN domains that allow arbitrary user content */
export const RISKY_CDNS = [
  'cdn.jsdelivr.net',
  'cdnjs.cloudflare.com',
  'unpkg.com',
  'raw.githubusercontent.com',
  'gist.githubusercontent.com',
  'pastebin.com',
  'storage.googleapis.com',
];

/** Patterns indicating server-side template rendering in inline content */
export const TEMPLATE_PATTERNS = [
  /\{\{/,        // Mustache / Handlebars / Vue / Angular
  /<%[=\-]?/,   // EJS / ERB / ASP
  /<\?/,         // PHP
  /\$\{/,        // Template literals (server-side JS)
  /@\{/,         // Thymeleaf
];
