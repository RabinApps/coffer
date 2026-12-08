// Copies the repo's Markdown sources into the Starlight content collection.
// The generated files are git-ignored, so the site always matches the source.
import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, '..', '..');
const outRoot = resolve(here, '..', 'src', 'content', 'docs');
const repoBlob = 'https://github.com/RabinApps/coffer/blob/main';

// source (repo-relative) -> site route (no leading slash, no trailing slash)
const pages = [
  { src: 'docs/agent-memory.md', route: 'concepts/agent-memory', title: 'Agent memory', description: 'Schema, backends and roadmap for Coffer Memory.' },
  { src: 'docs/post-quantum.md', route: 'security/post-quantum', title: 'Post-quantum posture', description: 'What is and is not post-quantum safe in Coffer Memory.' },
  { src: 'docs/remote-access.md', route: 'guides/remote-access', title: 'Remote access', description: 'Serve Coffer Memory behind a Cloudflare tunnel with Access.' },
  { src: 'SECURITY.md', route: 'security/policy', title: 'Security policy', description: 'How to report a vulnerability in Coffer.' },
  { src: 'CHANGELOG.md', route: 'changelog', title: 'Changelog', description: 'Release history for Coffer.' },
];

const routeFor = new Map(pages.map((p) => [p.src, `/${p.route}/`]));

function rewriteLinks(md) {
  return md.replace(/\]\(([^)\s]+)\)/g, (match, target) => {
    if (/^[a-z]+:/i.test(target) || target.startsWith('#')) return match;
    const clean = target.replace(/^\.\//, '').replace(/^\.\.\//, '');
    const [path, hash] = clean.split('#');
    if (routeFor.has(path)) return `](${routeFor.get(path)}${hash ? `#${hash}` : ''})`;
    if (path === 'README.md') return `](${repoBlob}/README.md${hash ? `#${hash}` : ''})`;
    if (path === 'config.example.json' || path === 'config.memory.example.json') return `](${repoBlob}/${path})`;
    return match;
  });
}

function stripLeadingH1(md) {
  return md.replace(/^\s*#\s+[^\n]+\n+/, '');
}

for (const page of pages) {
  const source = await readFile(resolve(repoRoot, page.src), 'utf8');
  const body = rewriteLinks(stripLeadingH1(source));
  const frontmatter = `---\ntitle: ${JSON.stringify(page.title)}\ndescription: ${JSON.stringify(page.description)}\nsidebar:\n  order: 0\n---\n\n`;
  const outPath = resolve(outRoot, `${page.route}.md`);
  await mkdir(dirname(outPath), { recursive: true });
  await writeFile(outPath, frontmatter + `<!-- Generated from ${page.src} by scripts/sync.mjs. Edit the source, not this file. -->\n\n` + body);
  console.log(`synced ${page.src} -> ${page.route}`);
}
