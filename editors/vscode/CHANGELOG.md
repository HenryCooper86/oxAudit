# Changelog

## 0.4.0

- Version aligned with oxAudit 0.4.0. No extension changes.

## 0.3.3

- Version aligned with oxAudit 0.3.3. No extension changes.

## 0.3.2

- Version aligned with oxAudit 0.3.2. No extension changes.

## 0.3.1

- Repeat scans skip the CISA KEV catalog download: the extension passes its
  own storage directory to `oxaudit-cli scan --cache-dir`, where the CLI keeps
  that public catalog for an hour. The extension asks the installed CLI
  whether it accepts the flag, so an older CLI scans exactly as before.
  `oxaudit.cacheCatalog` turns it off.
- Findings that the project's review policy (`.oxaudit/policy.json`) marks as
  false positive, accepted risk or suppressed are no longer shown as
  diagnostics. They never failed the CLI's build gate, and now they no longer
  appear in the editor either.

## 0.2.7

- Version aligned with oxAudit 0.2.7. No extension changes; install the
  matching CLI for that release's scanner fixes.

## 0.2.6

- Align with the corrected oxAudit release, which selects and verifies the application
  Rust SBOM. Includes the scanner precision fixes documented below.

## 0.2.5

- Align the extension version with the oxAudit 0.2.5 patch release. The CLI fixes
  Rust SQL literal/comment false positives and generic credential matches across
  alternative pattern labels; install the updated CLI to receive those fixes.

## 0.1.0

- Initial release: workspace scanning via the `oxaudit-cli` JSON output, findings as diagnostics, status bar integration, configurable CLI path / scan-on-open / max findings.
