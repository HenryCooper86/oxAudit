# Contributing to oxAudit

Thank you for helping. Bug reports, detection false positives and misses,
documentation fixes and pull requests are all welcome.

- **Found a security problem in oxAudit itself?** Do not open an issue. Report
  it privately as described in the [security policy](SECURITY.md).
- **A false positive or a missed finding** is a bug. The most useful report is a
  minimal file that reproduces it; it may become a [corpus](docs/corpus.md)
  fixture.
- **A larger change** (a new scan family, a new transport, a change to the
  evidence model) is easier to land after a short issue describing the plan.

## Set up

You need Node 22.22.2 and the Rust toolchain pinned in `rust-toolchain.toml`
(rustup installs it on first use). Linux also needs the Tauri/WebKitGTK
development packages; [Getting started](docs/getting-started.md) lists the
native prerequisites for each platform.

```bash
npm ci
rustup show active-toolchain
npm run tauri dev        # run the app with hot reload
npm run build            # type-check + build the frontend
cargo test --locked --manifest-path src-tauri/Cargo.toml --workspace --all-features
npm run tauri build      # produce a local bundle for this platform
```

The Cargo workspace lives in `src-tauri/`, not the repository root, so Rust
commands always take `--manifest-path src-tauri/Cargo.toml`.

## Before you open a pull request

CI runs these on Linux, macOS and Windows. Running them locally first saves a
round trip:

```bash
# Frontend
npm run check            # TypeScript, no emit
npm run lint
npm test                 # node:test unit suite and vitest component suite

# Rust
cargo fmt --manifest-path src-tauri/Cargo.toml -- --check
cargo clippy --manifest-path src-tauri/Cargo.toml --workspace --all-targets --all-features -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml --workspace --all-features

# Repository gates
node tools/check-versions.mjs           # versions agree across package.json, Cargo and Tauri
node tools/build-corpus-suite.mjs --check
node tools/check-action-pins.mjs        # workflow actions are pinned to a commit SHA
cargo run --manifest-path src-tauri/Cargo.toml --bin oxaudit-cli -- \
  benchmark --min-precision 100 --min-recall 100
```

A single test: `npx tsx --test tests/format.test.ts`,
`npx vitest run src/pages/Assistant.test.tsx -t "name"`, or
`cargo test --manifest-path src-tauri/Cargo.toml -p oxaudit-scanners <name>`.
End-to-end tests (`npm run test:e2e`) need a built frontend and
`oxaudit-server`; see `playwright.config.mjs`.

## Rules a change has to respect

The [architecture overview](docs/architecture/README.md) explains the design.
In short:

- **One engine, several transports.** Desktop commands and the headless server
  call the same `*_engine` / `*_inner` functions. A new command is registered
  in both the Tauri handler and the server dispatch; `tests/commandParity.test.ts`
  and `tests/ipcContract.test.ts` check this.
- **Absence is never proof.** A skipped file, a cancelled or failed run, or
  missing coverage is reported as not evaluated or unknown, never as clean.
- **Detection works offline.** Advisory enrichment is separate and optional.
  Only `src-tauri/src/livenet/` opens connections to user-named targets.
- **Do not rely on JSON map order.** Sort explicitly so results and digests
  match across builds.
- **Detection changes are measured.** A rule change comes with positive and
  negative fixtures in `benchmarks/corpus/`; rebuild the manifest with
  `node tools/build-corpus-suite.mjs`.
- **No GPL rules or code in the core.** oxAudit is Apache-2.0. External GPL
  tools are invoked at arm's length, never bundled or transcribed.
- **UI follows the design system.** Tokens and theme rules are in
  [docs/design-system.md](docs/design-system.md) and are tested.

## Commits and pull requests

- Keep a pull request to one purpose, and say what it changes and how you
  checked it.
- Commit subjects follow the existing style: `feat(scan): …`, `fix(gui): …`,
  `docs: …`, `test(server): …`, `bench: …`.
- User-visible changes get a line under *Unreleased* in the
  [changelog](CHANGELOG.md).

By contributing you agree that your contribution is licensed under the
[Apache License 2.0](LICENSE).

## Choosing grammars at build time

Each language grammar is an optional dependency behind a Cargo feature. The
default is every grammar, which is what a release ships; a size-constrained
build can take fewer.

```bash
cargo build --release --bin oxaudit-cli                        # all twelve
cargo build --release --bin oxaudit-cli \
  --no-default-features --features grammars-core               # the original five
cargo build --release --bin oxaudit-cli \
  --no-default-features --features grammar-python,grammar-go   # pick your own
```

Leaving a grammar out does not make oxAudit quieter about that language — it
makes it **louder**. With no grammar, nothing can prove a match sits in a
comment or a string, so every match stands and the analysis answers Unknown
rather than suppressing on a guess. The trade is precision for size, never
recall — and the corpus measures that rather than asserting it:

| Build | CLI binary | Corpus precision | Corpus recall |
|---|---|---|---|
| `default` — all twelve | 29.2 MB | 100% | 100% |
| `grammars-core` — the original five | 10.2 MB | 82.6% | **100%** |
| `--no-default-features` | 7.6 MB | text tier throughout | **100%** |

Recall does not move. Kotlin, Swift, and C# account for most of the difference;
the original five grammars cost 2.6 MB between them.

Because two binaries of the same version can therefore disagree about how
precisely they read a language, `oxaudit-cli languages` prints what is
compiled in, and `oxaudit-cli benchmark` names any grammar it is missing
rather than letting the score be read as a rule regression.

`cargo test` expects the default feature set — most of the suite asserts what a
grammar does with a language. CI checks that the reduced configurations still
compile.
