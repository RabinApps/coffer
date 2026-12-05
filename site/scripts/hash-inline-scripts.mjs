// Runs after `astro build`. Astro hashes only the scripts it bundles itself,
// so the inline scripts from Starlight's components (theme toggle, mobile menu,
// sidebar) would be blocked. This adds a hash for each one to script-src, so
// the policy stays hash-based and never falls back to 'unsafe-inline'.
import { readdir, readFile, writeFile } from 'node:fs/promises';
import { join, resolve } from 'node:path';
import { inlineScriptHashes } from './inline-hashes.mjs';

const dist = resolve('dist');

async function walk(dir) {
  const out = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const p = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...(await walk(p)));
    else if (entry.name.endsWith('.html')) out.push(p);
  }
  return out;
}

const META = /(<meta http-equiv="content-security-policy" content=")([^"]*)(")/i;
let changed = 0;

for (const file of await walk(dist)) {
  const html = await readFile(file, 'utf8');
  const match = html.match(META);
  if (!match) throw new Error(`${file}: no Content-Security-Policy meta tag to extend`);

  const wanted = [...new Set(inlineScriptHashes(html))];
  let policy = match[2];
  const missing = wanted.filter((h) => !policy.includes(`'${h}'`));
  if (missing.length === 0) continue;

  // Insert the hashes at the end of the script-src directive.
  policy = policy.replace(/(script-src [^;]*)/, (dir) => `${dir} ${missing.map((h) => `'${h}'`).join(' ')}`);
  if (!policy.includes(`'${missing[0]}'`)) throw new Error(`${file}: could not add script hashes`);

  await writeFile(file, html.replace(META, `$1${policy}$3`));
  changed++;
  console.log(`added ${missing.length} script hash(es) to ${file.slice(dist.length)}`);
}
console.log(`inline script hashes: ${changed} page(s) updated`);
