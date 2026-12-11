## What this changes

<!-- One purpose per pull request. What changes, and why. -->

## How it was checked

<!-- Tests added or run, manual checks, benchmark results for detection changes. -->

## Checklist

- [ ] Tests cover the change (corpus fixtures for detection changes, with `node tools/build-corpus-suite.mjs` rerun)
- [ ] `npm run check`, `npm run lint`, `npm test`, `cargo fmt`, `cargo clippy` and `cargo test` pass locally
- [ ] New commands are registered in both the Tauri handler and the server dispatch
- [ ] Unknown or skipped coverage is reported as not evaluated, never as clean
- [ ] User-visible changes are noted under *Unreleased* in `CHANGELOG.md`
