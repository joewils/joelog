# Inline Attachment Viewing Plan

- Status: Implemented (phase 1, simplified)
- Date: 2026-12-21
- Scope: View record attachments (PDF, JPEG, PNG) in the browser instead of always downloading them

## Current Behavior

`GET /app/documents/{documentID}/download` ([document_handlers.go](../internal/web/document_handlers.go)) always responds with `Content-Disposition: attachment`, so every attachment link on the record page ([documents.html](../internal/web/templates/documents.html)) and the Form 4473 page ([form_4473.html](../internal/web/templates/form_4473.html)) starts a download. Relevant constraints:

- Uploads are limited to `application/pdf`, `image/jpeg`, and `image/png`, detected server-side with `http.DetectContentType`, and capped at 10 MB ([service.go](../internal/documents/service.go)).
- `documents.Service.Download` verifies size and SHA-256 integrity, denies the inspector role, and records a `document.downloaded` audit event on every fetch.
- `securityHeaders` sets `frame-ancestors 'none'` and `X-Frame-Options: DENY` on every response ([server.go](../internal/web/server.go)), so attachments cannot currently be shown in an `<iframe>` or `<object>`.
- Production binaries are built with `CGO_ENABLED=0 GOOS=freebsd GOARCH=amd64` ([DEPLOYMENT.md](../DEPLOYMENT.md)), so cgo libraries are not an option unless the build changes.

## PDF Library Research

No Go library renders a PDF *in the browser*. A Go server either serves the PDF bytes to a browser viewer or rasterizes pages to images. The options:

| Option | Type | License | Fits `CGO_ENABLED=0` FreeBSD build | Notes |
| --- | --- | --- | --- | --- |
| Browser-built-in viewer (Chrome PDFium, Firefox pdf.js, Safari PDFKit) | No dependency | n/a | Yes | Serve `inline`, show the PDF in an `<iframe>`/new tab. Desktop support is good. Android Chrome downloads instead of rendering, and iOS shows a limited inline preview. |
| [PDF.js](https://github.com/mozilla/pdf.js) (`pdfjs-dist`) | JS, vendored like htmx | Apache-2.0 | Yes (static assets) | Renders the same way in every browser, including Android. Adds about 1–3 MB of assets and a worker (`worker-src 'self'`). Must be ≥ 4.2.67 (CVE-2024-4367) and run with `isEvalSupported: false`. |
| [klippa-app/go-pdfium](https://github.com/klippa-app/go-pdfium) | Go; PDFium via cgo **or** WebAssembly (wazero) | MIT (PDFium: BSD/Apache) | Yes, in WebAssembly mode | Server-side rasterization for thumbnails or image previews. The WebAssembly mode runs PDFium sandboxed, about 2× slower than native, has a 32-bit memory ceiling, and adds several MB to the binary. Best maintained choice for pure-Go rendering. |
| [gen2brain/go-fitz](https://github.com/gen2brain/go-fitz) | Go cgo bindings to MuPDF | AGPL-3.0 | No | Rejected: AGPL obligations for a hosted service, and it requires cgo. |
| [pdfcpu/pdfcpu](https://github.com/pdfcpu/pdfcpu) | Pure Go | Apache-2.0 | Yes | No rendering. Can validate PDFs, count pages, and read metadata, so it can harden uploads or label previews. |
| [unidoc/unipdf](https://github.com/unidoc/unipdf) | Pure Go | Commercial | Yes | Can render, but requires a paid license. Rejected. |
| Poppler `pdftoppm` via `os/exec` | External binary | GPL | Depends on NFSN host packages | Process isolation is good, but it's an operational dependency on shared hosting. Rejected. |
| `rsc.io/pdf`, `ledongthuc/pdf` | Pure Go | BSD/MIT | Yes | Read and extract text only. They can't render. |

**Recommendation:** Phase 1 uses the browser's built-in viewer with no new dependencies. Phase 2 is optional: add first-page thumbnails with go-pdfium in WebAssembly mode if users want previews in the attachment grid or Android support. Consider PDF.js only if the built-in viewer's mobile gaps matter more than the added JS, the CSP changes, and the parser running in the app's origin.

## Decisions

- Viewing is not audited separately: `/view` uses `Service.Download`, so each view records `document.downloaded`.
- Inspectors remain denied, as for downloads.
- No thumbnails: attachment cards show a generic PDF or image icon. go-pdfium and PDF.js are not adopted.
- Android Chrome downloading PDFs instead of rendering them is acceptable.

## Implementation

- `GET /app/documents/{documentID}/view` shares the download handler, with `Content-Disposition: inline` instead of `attachment`. It keeps the stored, server-detected `Content-Type`, `X-Content-Type-Options: nosniff`, `Cache-Control: private, no-store`, and `X-Content-SHA256`. It doesn't advertise `Accept-Ranges`, so each view is one request.
- Attachments open in a new tab (`target="_blank" rel="noopener"`) and display in the browser's own viewer. Nothing is embedded in an app page, so the global `frame-ancestors 'none'` and `X-Frame-Options: DENY` stay unchanged.
- Inline images get a dedicated CSP: `default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`. Browser image viewers style their standalone image page with inline CSS, which the default policy blocks. PDFs keep the default policy: Chrome's viewer works under it, and Safari may apply `object-src` to PDF plugin documents.
- The record attachment cards and the Form 4473 supporting-documents list show a shared `document-icon` template, link the filename to `/view`, and keep a separate Download link.
- Known limitation: Chrome titles the viewer tab with the last URL segment ("view"), not the filename. Putting the filename in the URL would expose it in history and logs.

## Verification

1. `TestDocumentUploadAndDownloadBrowserFlow` in `internal/web/document_handlers_test.go` covers four things:
   - The record page links to `/view` in a new tab.
   - `/view` returns `inline` with the stored content type, `nosniff`, and `no-store`.
   - PDFs keep the default CSP and images get the inline-image CSP.
   - `/download` still returns `attachment`.
2. Manually checked in Chromium against `make dev`:
   - A text PDF renders in the built-in viewer, the same as a control server sending no CSP.
   - A JPEG displays with no CSP violations.
3. Not yet checked: Firefox, Safari, and mobile browsers.
