import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import {
  CSP_DIRECTIVES,
  SCRIPT_SOURCES,
  STYLE_ELEMENT_SOURCES,
  STYLE_ATTRIBUTE_SOURCES,
  REFERRER,
} from './src/security.mjs';

const site = 'https://coffer.rabinapps.com';

export default defineConfig({
  site,
  security: {
    csp: {
      directives: CSP_DIRECTIVES,
      scriptDirective: { resources: SCRIPT_SOURCES },
      styleDirective: { resources: [...STYLE_ELEMENT_SOURCES, ...STYLE_ATTRIBUTE_SOURCES] },
    },
  },
  build: {
    // Keep CSS in external files so style-src needs no hashes for inline CSS.
    inlineStylesheets: 'never',
  },
  integrations: [
    starlight({
      title: 'Coffer',
      description:
        'A credential broker and encrypted memory store for AI agents. Agents use secrets without seeing them.',
      social: [{ icon: 'github', label: 'GitHub', href: 'https://github.com/RabinApps/coffer' }],
      editLink: { baseUrl: 'https://github.com/RabinApps/coffer/edit/main/site/' },
      lastUpdated: true,
      customCss: ['./src/styles/custom.css'],
      head: [{ tag: 'meta', attrs: { name: 'referrer', content: REFERRER } }],
      sidebar: [
        { label: 'Start', items: ['start/quick-start', 'start/install'] },
        { label: 'Concepts', items: ['concepts/how-it-works', 'concepts/agent-memory', 'concepts/security-model'] },
        { label: 'Reference', items: ['reference/configuration', 'reference/actions', 'reference/http-api'] },
        { label: 'Guides', items: ['guides/remote-access'] },
        { label: 'Security', items: ['security/post-quantum', 'security/policy'] },
        { label: 'Changelog', items: ['changelog'] },
      ],
    }),
  ],
});
