# Argos Static Site

This folder contains the static product splash page and user guide for the Argos
rescue wallet subdomain.

## Files

- `index.html`: product splash page
- `guide.html`: user guide
- `sapling-migration.html`: how to move funds out of Sapling before the proposed
  January 12, 2027 pause. It describes a proposal still being polled; recheck the
  forum thread and update the status section and dates whenever the decision moves.
- `zh/`: Simplified Chinese (`zh-Hans`) versions of `index.html`, `guide.html` and
  `sapling-migration.html`. They share `styles.css` and `assets/` from the parent
  folder. Each page links its counterpart with `hreflang` alternates and a language
  switch in the header and footer. Terms follow `docs/i18n/zh-CN-glossary.md`, shared with
  the GUI localization. When an English page changes, update its `zh/` counterpart in the
  same change.
- `styles.css`: shared site styles
- `assets/zeck-icon.svg`: blue key-glyph product icon — used directly as the site favicon and header icon
- `assets/zeck-icon.png`: legacy raster icon (no longer referenced; the `.svg` is used directly)
- `assets/sovright-logo-caption.svg`: Sovright caption wordmark used in the header
- `assets/zeck-og.png`: 1200x630 Open Graph and Twitter Card preview image
- `assets/zeck-og.svg`: editable source for the social preview image
- `CNAME`: GitHub Pages custom-domain hint for `argos.sovright.com`

## Hosting

The site is static and can be served from any CDN or static host. For GitHub
Pages, publish the `site/` directory and keep `CNAME` set to the target
subdomain. For Cloudflare Pages, Netlify, or Vercel, set the publish directory
to `site` and configure the DNS record for `argos.sovright.com`.

The platform cards in `index.html` lead to the GitHub releases page so they do
not pin an obsolete build. Link directly to versioned assets only when all
platform artifacts for that release are signed and published.
