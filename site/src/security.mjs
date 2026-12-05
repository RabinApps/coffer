// Shared security settings. GitHub Pages cannot set HTTP response headers, so
// Astro generates the Content-Security-Policy as a <meta> tag and adds a hash
// for each inline script and style it emits. Browsers ignore frame-ancestors,
// report-uri and sandbox in a meta tag, so they are intentionally absent.
export const CSP_DIRECTIVES = [
  "default-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'none'",
];

// Pagefind (site search) compiles WebAssembly, which CSP blocks unless allowed.
export const SCRIPT_SOURCES = ["'self'", "'wasm-unsafe-eval'"];

// Shiki code highlighting writes inline style="" attributes. Allow those
// attributes only (style-src-attr). Inline <style> elements stay blocked
// because the element-level source list is 'self' alone.
export const STYLE_ELEMENT_SOURCES = ["'self'"];
export const STYLE_ATTRIBUTE_SOURCES = [{ resource: "'unsafe-inline'", kind: 'attribute' }];

export const REFERRER = 'strict-origin-when-cross-origin';
