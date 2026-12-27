import { defineConfig } from 'vitepress'

const repo = 'https://github.com/cryo2010/nim-navi'
// A project site is served from https://<owner>.github.io/<repo>/, so every
// asset and link needs the repo name as its base. Set this to '/' (and update
// `site`) if the docs move to a custom domain.
const base = '/nim-navi/'
const site = `https://cryo2010.github.io${base}`
// The branch the site is deployed from (.github/workflows/docs.yml), which is
// where "Edit this page" has to land for an edit to go live.
const branch = 'vitepress-site'
const description =
  'A fast HTTP/1.1-3 client for Nim with TLS, streaming, SSE and WebSockets.'

export default defineConfig({
  title: 'navi',
  description,
  lang: 'en-US',
  base,
  cleanUrls: true,
  lastUpdated: true,
  sitemap: { hostname: site },
  head: [
    ['link', { rel: 'icon', type: 'image/svg+xml', href: `${base}logo.svg` }],
    ['meta', { name: 'theme-color', content: '#0e7490' }],
    ['meta', { property: 'og:type', content: 'website' }],
    ['meta', { property: 'og:site_name', content: 'navi' }],
  ],
  // Per-page social metadata, from the title and description each page declares.
  transformPageData(page) {
    const path = page.relativePath.replace(/(^|\/)index\.md$/, '$1').replace(/\.md$/, '')
    page.frontmatter.head ??= []
    page.frontmatter.head.push(
      ['link', { rel: 'canonical', href: site + path }],
      ['meta', { property: 'og:url', content: site + path }],
      ['meta', { property: 'og:title', content: page.title ? `${page.title} | navi` : 'navi' }],
      ['meta', { property: 'og:description', content: page.description || description }],
    )
  },

  themeConfig: {
    logo: '/logo.svg',
    nav: [
      { text: 'Guide', link: '/guide/introduction', activeMatch: '/guide/' },
      { text: 'Reference', link: '/reference/configuration', activeMatch: '/reference/' },
      { text: 'Examples', link: '/examples', activeMatch: '/examples' },
      { text: 'Changelog', link: `${repo}/blob/main/CHANGELOG.md` },
    ],
    // One sidebar for the whole site, so moving between guide and reference
    // never swaps the navigation.
    sidebar: [
      {
        text: 'Getting started',
        items: [
          { text: 'Introduction', link: '/guide/introduction' },
          { text: 'Installation', link: '/guide/installation' },
          { text: 'Quick start', link: '/guide/quick-start' },
          { text: 'Choosing a client', link: '/guide/choosing-a-client' },
        ],
      },
      {
        text: 'Making requests',
        items: [
          { text: 'Requests', link: '/guide/requests' },
          { text: 'Responses', link: '/guide/responses' },
          { text: 'Errors', link: '/guide/errors' },
          { text: 'Retries', link: '/guide/retries' },
          { text: 'Timeouts', link: '/guide/timeouts' },
          { text: 'Cancellation', link: '/guide/cancellation' },
          { text: 'Cookies', link: '/guide/cookies' },
          { text: 'Middleware', link: '/guide/middleware' },
        ],
      },
      {
        text: 'Streaming and real time',
        items: [
          { text: 'Downloads', link: '/guide/downloads' },
          { text: 'Uploads', link: '/guide/uploads' },
          { text: 'Full duplex', link: '/guide/full-duplex' },
          { text: 'Server-Sent Events', link: '/guide/server-sent-events' },
          { text: 'WebSockets', link: '/guide/websockets' },
        ],
      },
      {
        text: 'Security',
        items: [
          { text: 'TLS', link: '/guide/tls' },
          { text: 'Client certificates', link: '/guide/client-certificates' },
          { text: 'Authentication', link: '/guide/authentication' },
          { text: 'Security model', link: '/guide/security' },
        ],
      },
      {
        text: 'Connections',
        items: [
          { text: 'HTTP/2 and HTTP/3', link: '/guide/http2-and-http3' },
          { text: 'Connection pool', link: '/guide/connection-pool' },
          { text: 'Proxies', link: '/guide/proxies' },
          { text: 'Unix domain sockets', link: '/guide/unix-sockets' },
        ],
      },
      {
        text: 'Reference',
        items: [
          { text: 'Configuration', link: '/reference/configuration' },
          { text: 'Build flags', link: '/reference/build-flags' },
          { text: 'Examples', link: '/examples' },
        ],
      },
    ],
    outline: [2, 3],
    search: { provider: 'local' },
    socialLinks: [{ icon: 'github', link: repo }],
    editLink: {
      pattern: `${repo}/edit/${branch}/docs/:path`,
      text: 'Edit this page on GitHub',
    },
    footer: { message: 'Released under the MIT License.' },
  },
})
