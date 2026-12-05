// Fails if an internal link in dist/ points at a page or file that does not exist.
import { readdir, readFile, stat } from 'node:fs/promises';
import { join, resolve } from 'node:path';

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

async function exists(path) {
  try {
    await stat(path);
    return true;
  } catch {
    return false;
  }
}

const problems = [];
const files = await walk(dist);
for (const file of files) {
  const html = await readFile(file, 'utf8');
  for (const [, href] of html.matchAll(/href="(\/[^"#?]*)(?:[#?][^"]*)?"/g)) {
    const rel = decodeURI(href).replace(/^\//, '');
    const candidates = [
      join(dist, rel),
      join(dist, rel, 'index.html'),
      join(dist, rel.replace(/\/$/, '') + '.html'),
    ];
    let ok = false;
    for (const c of candidates) if (await exists(c)) ok = true;
    if (!ok && rel !== '') problems.push(`${file}: broken internal link ${href}`);
  }
}

if (problems.length) {
  console.error(problems.join('\n'));
  process.exit(1);
}
console.log(`links ok across ${files.length} pages`);
