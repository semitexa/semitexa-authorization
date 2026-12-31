# Changelog

Changes to `semitexa/authorization` that a consuming application can notice. Sections are
`## <version> — <date>` (newest first); `## Unreleased` collects changes until the
next release tag. This file is machine-read by `update:changelog` and the OS
"What's new" surface — keep entries short and operator-facing.

It begins after 2026.12.30.0435; what earlier releases changed is in their tags and pull requests.

## 2026.12.31.0130 — 2026-12-31

### Added
- `lint:access` lists public pages on a path that sounds private, such as `/profile`, `/account` or `/admin`, that give no reason, and still passes. With `--path=<file>` it fails for a page declared in that file. Say why a page is public with `#[AsPublicPayload(…, reason: '…')]`, or protect it with `#[AsProtectedPayload]`. With `--json` the listed ones are under `warnings`.
