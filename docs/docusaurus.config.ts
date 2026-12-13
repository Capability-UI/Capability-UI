import type { Config } from '@docusaurus/types';
import type * as Preset from '@docusaurus/preset-classic';

const config: Config = {
  title: 'Grantbound',
  tagline: 'Agent-neutral permissions for data, tools, and generated interfaces',
  favicon: 'img/favicon.ico',
  url: 'https://grantbound.github.io',
  baseUrl: '/grantbound/',
  organizationName: 'Grantbound',
  projectName: 'grantbound',
  onBrokenLinks: 'throw',
  markdown: { mermaid: true, hooks: { onBrokenMarkdownLinks: 'throw' } },
  i18n: { defaultLocale: 'en', locales: ['en'] },
  presets: [
    [
      'classic',
      {
        docs: {
          sidebarPath: './sidebars.ts',
          editUrl: 'https://github.com/Grantbound/grantbound/tree/main/docs/',
          showLastUpdateTime: true,
        },
        blog: false,
        theme: { customCss: './src/css/custom.css' },
      } satisfies Preset.Options,
    ],
  ],
  themeConfig: {
    navbar: {
      title: 'Grantbound',
      items: [
        { type: 'docSidebar', sidebarId: 'developerSidebar', position: 'left', label: 'Documentation' },
        { href: 'https://github.com/Grantbound/grantbound', label: 'GitHub', position: 'right' },
      ],
    },
    prism: { additionalLanguages: ['bash', 'json', 'typescript'] },
  } satisfies Preset.ThemeConfig,
};

export default config;
