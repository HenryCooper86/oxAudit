# The headless server: the desktop GUI in a browser

`oxaudit-server` serves the same command surface the desktop app exposes
over Tauri IPC as HTTP + SSE, with the built frontend served from the same
port. Open the URL in any browser — laptop, tablet, phone — and the
workbench runs: source, dependency, binary, image, and history scanning,
reviews, rule packs, advisory databases, inventory, exports, verification,
compliance, reports, and schedules, all through the same engines as the
desktop. See [ADR 0004](architecture/adr/0004-headless-server.md) for the
design and trust model.

## Running it

```bash
# From a build of this repository:
npm run build                                   # the frontend → dist/
cargo build --release --locked --features server \
  --manifest-path src-tauri/Cargo.toml --bin oxaudit-server
./src-tauri/target/release/oxaudit-server --web-root ./dist
```

The first start generates an access token, prints it, and stores it
(`data/server-token`, chmod 600) so restarts reuse it. Open the printed
address in a browser and paste the token at the gate. A stored token that
other users can read is refused at startup, with the reason: it may have
leaked, so delete it to generate a new one or restrict it with `chmod 600`.

### Container

A release comes with a multi-architecture image (linux/amd64, linux/arm64)
carrying both `oxaudit-cli` and `oxaudit-server` with the built GUI. Its
release asset `oxaudit-container.txt` holds the reference pinned by digest;
for [v0.4.0](https://github.com/HenryCooper86/oxAudit/releases/tag/v0.4.0)
that is
`ghcr.io/henrycooper86/oxaudit@sha256:ab621b2054711c4d11327a8eaa3a2b505c04984d993fc2eeae82e534eab654b7`.
Use the digest, not a tag, and verify the image's signature as shown in the
[installation guide](getting-started.md#what-verification-proves). On
2026-12-14 that image was pulled by digest without credentials, printed
`oxaudit 0.4.0`, and its server, started on a fresh named volume, served the GUI
and refused an `/api` request without a token. v0.3.1 and v0.3.2 were published without an image.

The image's entrypoint is the CLI, so the server is one flag away. Inside the
container the server binds `0.0.0.0:8080`, serves the GUI from `/app/dist`,
and keeps all state under `/data`; it runs as the unprivileged `scanner`
user, which owns `/data` in the image, so a fresh named volume works without
preparation:

```bash
IMAGE=ghcr.io/henrycooper86/oxaudit@sha256:ab621b2054711c4d11327a8eaa3a2b505c04984d993fc2eeae82e534eab654b7
docker run -d --name oxaudit -p 127.0.0.1:8080:8080 -v oxaudit-data:/data \
  --entrypoint oxaudit-server "$IMAGE"
docker logs oxaudit        # prints the generated access token on first start
```

The token is stored in the volume (`/data/server-token`, chmod 600), so
restarts reuse it; open `http://127.0.0.1:8080` and paste it at the gate.
Publishing the port as `127.0.0.1:8080:8080` keeps the loopback default on
the host: Docker's plain `-p 8080:8080`, as in the release notes, listens on
every host interface. Paths you enter in the browser are paths inside the
container, so mount the projects to scan as further volumes (for example
`-v "$PWD:/workspace"`); see [Browser import/export](#browser-importexport).

## Remote access

Reach the server from another device only through TLS: a reverse proxy or
tunnel (Tailscale, `ssh -L`, Caddy, nginx) in front of the loopback-bound
port, as described under [Security posture](#security-posture). Opening the
workbench from a remote browser over plain HTTP is not a supported setup:
the access token and every result would cross the network unencrypted.

The server gzips the GUI's assets and `/api/invoke` responses for browsers
that accept it, so a remote workbench loads about a third of the bytes. Files
under `assets/` are named by content hash and served as immutable. The event
stream is never compressed. Compressing authenticated responses is safe here
because a request is authenticated by a bearer header the page adds itself,
not by a cookie: another site cannot make the browser send authenticated
requests whose compressed sizes it could then compare.

## Flags and environment

| Flag | Environment | Default | Meaning |
|---|---|---|---|
| `--bind` | `OXAUDIT_SERVER_BIND` | `127.0.0.1:8080` | Listen address. **Loopback by default**; in the container this defaults to `0.0.0.0:8080`. |
| `--data-dir` | `OXAUDIT_SERVER_DATA_DIR` | `~/.oxaudit-server/data` | Findings database, rule packs, schedules, caches, the generated token. Created if missing. When the server generates its token here (no `--token` or `OXAUDIT_SERVER_TOKEN`), it makes the directory owner-only (`0700` on Unix); with a token you supply, create the directory owner-only yourself. |
| `--config-dir` | `OXAUDIT_SERVER_CONFIG_DIR` | `~/.oxaudit-server/config` | `settings.json` and assistant sessions. |
| `--web-root` | `OXAUDIT_SERVER_WEB_ROOT` | none | The built frontend (`dist/`). Without it only the API is served. |
| `--token` | `OXAUDIT_SERVER_TOKEN` | generated | The access token every API call must present. |
| `--allow-live-targets` | `OXAUDIT_SERVER_ALLOW_LIVE_TARGETS=1` | off | Serve template scans against live targets, image scans that pull from a registry, and advisory updates from a source the request names. Without it the server refuses all three, because each sends traffic to a destination the token holder names. Local-path template scans, local image targets (an OCI layout directory or a docker-export tarball) and advisory updates from the default source work either way. |
| `--allow-tool-paths` | `OXAUDIT_SERVER_ALLOW_TOOL_PATHS=1` | off | Let the API change the binary-scanner settings that name programs the server runs (`binaryScannerPath`, `grypePath`, `binaryScannerRuntime`). Without it the server refuses changes to them, and refuses to reload a `settings.json` that names different programs while it runs; set them in `settings.json` in the config directory as the operator and restart the server for them to take effect. |

## Security posture

- Every `/api` request requires the access token; the browser keeps it in
  local storage and shows a gate when it is missing or rejected.
- The bind default is loopback because a server that reads arbitrary local
  paths must never be reachable by accident. For remote access, terminate
  TLS at a reverse proxy or tunnel (Tailscale, ssh -L, Caddy, nginx) and
  keep the server off the raw network.
- The token gates data, not code: the served GUI assets are the same public
  bundle anyone can download from the repository.
- Static paths are decoded before traversal checks, and symlink targets must
  remain within the configured web root; request bodies are bounded at 64 MiB.
- Template scans against live targets are refused unless the server was
  started with `--allow-live-targets`. So are two other requests that name a
  destination themselves: an image scan whose target is a registry reference
  (the server would pull the image from a registry the token holder named),
  and an advisory database update that passes a `source` (the server would
  fetch from a URL the token holder named). Each sends traffic from the
  server's own network position, so without this switch anyone holding the
  token could use the server to probe the network it sits in (internal
  hosts, cloud metadata, services bound to its loopback) or to pull from and
  fetch through hosts of their choosing. Each refusal happens before the
  request is validated or any target is parsed, any file is created or
  anything is contacted. Local-path template scans, local image targets (an
  OCI layout directory or a docker-export tarball) and advisory updates from
  the default source are not refused. The `/env.js` bootstrap tells the GUI
  whether the switch is on.
- What the token does let a holder do, spelled out: read the local paths the
  server process can read (scan targets, imports, reports) and write exports
  and reports wherever the server process can write, outside the server's
  own configuration and data directories; with `--allow-live-targets`, it
  can also make the server send traffic to targets the holder names (live
  template targets, a registry to pull from, a source to fetch advisories
  from). It cannot make the server run a program of the holder's choosing:
  binary scans run the executables the operator configured (or the standard
  tools the server finds on PATH), a request that changes `binaryScannerPath`,
  `grypePath` or `binaryScannerRuntime` is refused unless the server was
  started with `--allow-tool-paths`, and so are reloading a `settings.json`
  that names different programs and writing a file into the directories the
  server adopts at start. To configure those without the switch, edit
  `settings.json` in the config directory as the operator and restart the
  server.

## Stated limits

- The **AI assistant** is not available through the server yet; the server
  refuses those commands with a stated reason, and the desktop app or CLI
  remains the way to run AI research.
- Import paths are paths **on the server's filesystem**. Reports and exports can
  go either way: **Download** sends the file to your browser, and **Save to
  server** writes it to the path you enter, including the extension. For a
  server path the parent directory must already exist and the server process
  must be able to write there; a path inside the server's own configuration or
  data directories is refused. Saving replaces an existing file at that path.
- Events ride one SSE stream; a client that falls behind is told what it
  missed (`hub://lagged`) rather than silently resuming.

## Browser import/export

Export Center downloads exports to your browser or saves them at a path on the
server; desktop mode keeps native file dialogs. Imports read a path on the
server and nothing is uploaded. In a container, use paths visible inside the
container, with the appropriate volume mounted.

1. Enter **Report file on server**, then choose **Inspect report**. Inspect the
   format, inventory, external claims, warnings and SHA-256 before importing.
   Choose **Import separate inventory** or **Retain external claims** when the
   preview supports that action. External claims remain `external-unverified`;
   they do not overwrite local findings or reviews.
2. Editing the import path clears its approval, including changing away and
   back to the same path. Inspect it again. If the file's contents change after
   inspection, import fails with a request to preview again.
3. Select a saved run and format, then choose **Download**. To keep the file on
   the server instead, enter **Export file on server**, including its extension,
   and choose **Save to server**. The destination parent must exist and be
   writable. Saving replaces an existing file; the success status names the
   destination. The file is complete even when its preview is truncated to
   1 MiB.

Prefer absolute paths such as `/data/reports/run.json`; paths do not expand
`~` or environment variables. Missing files, malformed reports and unwritable
destinations produce visible errors. Correct the path or file and retry.
Pending actions cannot be submitted twice. Changing run, format or destination
while a desktop save dialog is pending invalidates that save; an already
submitted write retains its captured run, format and destination.

## Saved inventory

Inventory lists completed Dependency, Binary, Image, Firmware and Import runs
in pages of 50, so newer Source or History activity cannot hide old inventories.
Use the run pagination above the component list to reach older runs. Component
pages and searches are queried on the server; search covers package identity,
aliases, CPEs and advisory IDs across the whole selected inventory. Counts refer
to the full inventory and filtered result set, not just the visible page.

The first database open after upgrading builds derived inventory search indexes
under schema version 9. It preserves canonical evidence and processes the new
index backfill one stored row at a time. Large existing databases can take longer
to open during that migration. Full saved-run exports remain separate operations.
