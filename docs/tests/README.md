# Documentation localization

The existing Russian routes are canonical and remain at the site root. The
English edition lives under `docs/en/` with matching paths. The navbar
links to the same page when it is translated, or to the English documentation
index otherwise. Every current documentation route has an English counterpart. For future additions, use an explicit Russian link until the translation is ready and keep the full-parity gate failing until both exist.
The homepage may select English based on the browser's first supported language (RU or EN); other language lists default to EN and missing language information keeps RU; the
navbar's explicit language choice is stored locally. Deep links and URLs
with an explicit query or fragment are not redirected. No network request
or analytics are involved in selecting the language.

For every translation:

1. Translate prose, headings, image/diagram labels, captions and accessibility
   text faithfully; retain commands, paths, wire keys, identifiers and
   distinctions between laboratory and production verification. Do not
   duplicate shared public SVG or OpenAPI JSON files.
2. Add the same path under `docs/en/` and list it in
   `.vitepress/theme/language.mjs` (this registry contains real translations,
   not placeholder pages). Update the shared `.vitepress/navigation.mjs` task groups and both documentation
   overview pages in the same order. Each nonlanding page must appear exactly
   once in each language sidebar and once in the overview (except the overview itself). Route links to an English counterpart when available;
   otherwise label the Russian link explicitly. Verify fragment links by
   checking target headings or their stable explicit anchors.
3. Update both language files when the underlying behavior changes. Compare
   commands, security caveats, API fields, and test evidence to the source
   change; review translated diagrams in both themes and viewport sizes.

From the repo root, with locked doc dependencies installed:

```sh
node --test docs/tests/locale.test.mjs
DOCS_BASE=/stratum/ docs/node_modules/.bin/vitepress build docs
node docs/tests/check-localization.mjs
node docs/tests/check-localization.mjs --require-full
python3 tools/check-docs.py
```

The normal localization check verifies the registry against the real sources,
all original routes, English HTML language, navbar selectors and built
internal links. `--require-full` additionally fails until all source routes
have English counterparts. It is a structural gate, not a substitute for
translation review. If it fails following an update, treat the English edition as incomplete;
do not publish it as a complete bilingual site.

Test keyboard navigation, the language selector, and browser-language entry
behavior with a browser: English/Russian/default language; saved RU/EN;
storage disabled; direct links and explicit RU home; desktop/mobile and
both themes. No production resource changes, admin UI or live infrastructure
are required to test the docs.
