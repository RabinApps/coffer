// Shared by the post-build step and the security check.
// A CSP hash is the base64 SHA-256 of the script text exactly as it appears
// between <script> and </script>. Browsers hash the raw text, so do the same.
import { createHash } from 'node:crypto';

export const INLINE_SCRIPT = /<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/g;

export function scriptHash(body) {
  return 'sha256-' + createHash('sha256').update(body, 'utf8').digest('base64');
}

export function inlineScriptHashes(html) {
  return [...html.matchAll(INLINE_SCRIPT)].map((m) => scriptHash(m[1]));
}
