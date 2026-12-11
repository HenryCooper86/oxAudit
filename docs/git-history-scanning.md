# Git history secret scanning

`scan` answers *what is in the project now*. `history` answers the
incident-response question: **was this credential ever committed?** — including
in files deleted long ago. A key removed from the working tree is still live
until rotated and purged from history, and the first step of that response is
seeing the leak at all.

```bash
oxaudit-cli history .
```

Every blob reachable from any ref — branches, tags, and remote refs — is read
through the same hardened, read-only git plumbing the review panel uses (no
hooks, no network, no filters) and run through the same secret rules, entropy
floors, and placeholder filtering as a working-tree scan. Findings keep plain
repository-relative paths, so a leak both scanners can see is the same finding
by fingerprint, and `.oxaudit/policy.json` suppressions apply. One credential
in one file is one finding, however many revisions it survived.

Four limits, stated because they bound what the result means:

- **Reachable objects only.** Dangling objects that no ref points at are not
  enumerated; `git fsck --lost-found` is the tool for those.
- **Text blobs at the text tier.** Non-UTF-8 content is skipped, and there is
  no grammar parse, so every credential in a comment is still reported —
  history scanning errs toward recall. (Working-tree scans report
  vendor-prefixed tokens and private keys inside comments too, but suppress
  generic `password =`-style matches there.)
- **Bounded work.** Distinct blobs (100,000), per-blob size (1 MiB, raised by
  `history --max-file-size`, 256 MiB at most), total scanned bytes (256 MiB),
  and wall clock (120 s) all have budgets. Exceeding one keeps the findings
  already collected and reports `truncated` with the reason; a history that
  silently stopped early would be worse than one that says so. Oversized text
  blobs and blobs whose names are not plain UTF-8 text are counted as
  unevaluated and make the run incomplete; CLI history exits 3 for incomplete
  coverage unless a findings gate returns 1. A binary blob is skipped at any
  size. Any other name, non-ASCII included, is carried exactly by the
  NUL-delimited listing and scanned.
- **No introducing commit.** Which commit first carried a blob is not computed
  — per-object `--find-object` walks are prohibitively expensive on real
  histories, and "rotate, then purge" does not need it. `git log --all --
  <path>` finds the commit once you have the path.

`--fail-on`, `--baseline`, and `--fail-on-new` behave exactly as they do for
`scan`, so a post-purge history can be gated against the pre-purge report.
The desktop workbench runs the same engine from **History Scan**. Saved receipts
retain redacted evidence and historical `git:<object-id>!<repository-path>`
identities; they can be reopened after navigation or restart and sent to
**Export Center**. CLI history is durable only when you pass `--db`; without it,
the report uses an in-memory repository. See the
[reliability guide](project-reliability.md#saved-image-and-history-receipts)
for persistence and export limits. Rotation, not deletion, closes a leaked
credential — deleting the file never revoked anything.

## Live validation, opt-in

`--validate-secrets` sends each found credential to **its own provider** and
records whether it was accepted — the difference between an emergency and a
hygiene item.

```bash
oxaudit-cli history . --validate-secrets
```

The rules it runs under, because a tool that promises your code never leaves
your machine does not get to put your credentials on the wire casually:

- **Opt-in only.** A default scan never sends a credential anywhere.
- **Fixed endpoints.** A GitHub token validates against `api.github.com` and
  nowhere else; there is no configurable URL, so the secret cannot be aimed
  at another host by a typo or a setting. Only the HTTP status is read —
  response bodies and account identities are discarded, and nothing about the
  credential is logged. One measured exception: Slack reports a failed check
  as HTTP 200 with `{"ok": false}` in the body, so for Slack exactly that
  one boolean is read and the rest of the body is discarded like everything
  else.
- **No redirects, bounded waits.** Each check runs on a dedicated client that
  never follows a redirect — so a provider answer cannot hand the credential
  to another host — and that bounds every request in time and body size. A
  check that cannot finish stays unverified rather than guessing.
- **Honest verdicts.** `VERIFIED LIVE` means the provider authenticated it:
  rotate now. `rejected by provider` is **not** a licence to skip rotation —
  the credential may work elsewhere or be re-enabled. Unchecked stays
  unchecked: no validator exists for that credential type, or the provider
  could not answer. At most twenty credentials leave the machine per run.
- **Raw values are transient.** Credential material exists only between the
  scanner hit and the validation call; findings, reports, and logs carry
  redacted evidence only.

Two provider shapes exist. Bearer-token credentials travel as
`Authorization: Bearer …` to their one fixed endpoint: GitHub classic and
fine-grained tokens (`api.github.com/user`), GitLab PATs
(`gitlab.com/api/v4/user`), OpenAI (`api.openai.com/v1/models`), Anthropic
(`api.anthropic.com/v1/models`, with the `anthropic-version` header its API
requires), Hugging Face (`huggingface.co/api/whoami-v2`), npm tokens
(`registry.npmjs.org/-/whoami`), Stripe secret and restricted keys
(`api.stripe.com/v1/charges`), Slack tokens
(`slack.com/api/auth.test`, the body-verdict case above), Sentry user tokens
(`sentry.io/api/0/`), and Square access tokens
(`connect.squareup.com/v2/merchants`). Three more measured shapes: Figma
personal tokens travel in `X-Figma-Token` to `api.figma.com/v1/me`, Postman
and New Relic keys in `X-Api-Key`, Datadog keys in `DD-API-KEY` to Datadog's
own `/api/v1/validate` — where a rejected key answers **403**, the one
provider whose forbidden status means rejected rather than
valid-but-limited, so it is mapped by itself. Telegram is its own shape: the
token rides in the URL path (`api.telegram.org/bot<token>/getMe`), never in
a header. AWS keys are a
pair — an access key id alone is only a username — so an `aws-access-key-id`
finding is validated only when an `aws-secret-key` finding sits in the same
file within ten lines and is unambiguously its nearest key; the pair is then
Signature Version 4-signed (verified against AWS's official SigV4 test-suite
vectors) onto an STS `GetCallerIdentity` call to `sts.amazonaws.com`, the one
AWS API every valid credential may call with no permissions attached. A
verdict lands on both findings of the pair. Temporary `ASIA…` keys are
skipped — they need a session token the scanner does not pair — and an AWS
key with no secret nearby reports `unpaired` rather than guessing.

Rules deliberately left without validators, each for a reason sharper than
a TODO: Slack **webhooks** (the only check is posting a visible message into
the channel), Google **API keys** (service-scoped — a key valid for one API
fails every other, so no single endpoint returns an honest verdict), **PyPI**
tokens (they only authenticate uploads), **private keys** (proving one
live means signing for whichever service it belongs to), **Grafana**
service-account tokens (instance-scoped — the token does not name the
Grafana that minted it, so there is no fixed endpoint to ask), **Plaid**
secrets (every check endpoint is a POST with side effects), **Azure storage**
account keys (proving one live needs the account-name pairing plus Shared-
Key request signing — a future pair-validation like the AWS one), and
**Linear** keys (the endpoint could not be reached for measurement, and
unmeasured is unshipped). Stripe's regex also
matches `pk_…` publishable keys, which are public by design; those values
are never sent.

The desktop workbench exposes the same opt-in on the **History Scan** page:
a *Validate live against providers* switch, off by default, with the same
fixed endpoints, the same twenty-credential cap, and a verdict banner
(`live / rejected / no answer / not attempted`) plus per-finding badges.
