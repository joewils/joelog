# JoeLog Product Preview Plan

- Status: Implemented
- Date: 2026-09-27
- Scope: Public product preview with real screenshots of fictional demo collections

## Outcome

Publish `/preview` as a public, responsive gallery of actual JoeLog screens. Show the product before registration, link to account creation, and avoid presenting screenshots as an interactive demo. Keep the live demo separate. Do not publish real customer records, credentials, tokens, or compliance claims.

## Capture Set

| Screen | Route | What it shows |
| --- | --- | --- |
| Overview | `/app` | Collection summary and navigation |
| Inventory | `/app/inventory` | Searchable collection and custody status |
| Record | `/app/inventory/{recordID}` | Firearm details, documents, and history |
| Locations | `/app/locations` | Storage hierarchy and physical custody |

Capture each screen at 1440 x 900 desktop and 390 x 844 mobile, device scale factor 1. Use viewport crops rather than scaling the desktop app into a phone. The inventory and locations tables scroll horizontally on narrow screens; scroll the mobile inventory capture to the records, and check readability. Export eight PNGs in `internal/web/static/images/preview/`, named `{screen}-{desktop|mobile}.png`.

## Reproducible Capture

Run a local, disposable MariaDB instance with the demo seed, never the production database. Enable `DEMO_SITE_ENABLED`, supply `DEMO_OWNER_EMAIL` and `DEMO_OWNER_PASSWORD` from the environment, and run `seed-demo` once. Log in as the verified demo owner through `/login` in Playwright, capture the Personal collection, and select a record by its fictional `DEMO-P-` serial prefix. Never hard-code a record UUID or password. Fail loudly if authentication, seeded records, or expected screens are missing. Disable network requests to analytics during capture, wait for fonts and page content, and hide changing timestamps before taking screenshots. Review every generated image for personal data and legibility before committing it. Do not run `reset-demo` during capture.

The capture script accepts `PREVIEW_BASE_URL`, `DEMO_OWNER_EMAIL`, and `DEMO_OWNER_PASSWORD`. It does not launch the server or seed the database, so an operator can run it against a dedicated local capture instance without giving the script access to database credentials. Regenerate images when the UI changes; commit the reviewed results so the public page does not depend on a running demo.

For the fully isolated workflow, run `make preview-capture`. It builds the binaries and assets, starts a disposable MariaDB container, migrates and seeds it with a temporary random password, captures eight screenshots, then stops the local server and removes the database and object files. Docker and Playwright Chromium (`npx playwright install chromium` if needed) are required. Rebuild `bin/joeffl` after capture so the newly generated images are included in the embedded static files.

## Page

Register the public `GET /preview` route alongside existing static pages. Keep the site's existing type, colors, header, and shared legal footer. Use paired desktop/mobile screenshots with `<picture>`, meaningful alt text, short factual captions, and a registration CTA. Link from the welcome page without changing its primary registration flow. Do not feature Form 4473 or describe JoeLog as an ATF-compliant electronic record system.

## Verification

1. Run the focused web tests: unauthenticated `/preview` renders, refers to all eight assets, and keeps unknown paths at 404.
2. Generate all eight images against a disposable seeded instance. Confirm 1440 x 900 and 390 x 844 pixel dimensions, nonblank renders, no overlays/overlap, and no leaked credentials or customer data.
3. Run the public-page accessibility check, including `/preview`, and inspect the page at desktop and mobile sizes for clipped text and broken images.
4. Build embedded assets and the Go binary before deploying; `go:embed` takes the screenshots from the build, not from files added later.