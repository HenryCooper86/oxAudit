//! oxAudit headless server: the desktop's command surface over HTTP + SSE
//! with the browser GUI served alongside. Everything lives in
//! `oxaudit_lib::server` so the server runs the same engines the desktop
//! app and the CLI run.

use clap::Parser;
use oxaudit_lib::server::ServerConfig;

/// Serve oxAudit's scan surface to browsers over HTTP.
#[derive(Parser, Debug)]
#[command(name = "oxaudit-server", about, version)]
struct Args {
    /// Address and port to bind. Loopback by default: a server that can
    /// read arbitrary local paths should not be reachable from the network
    /// by accident — bind 0.0.0.0 deliberately (e.g. inside a container),
    /// behind a tunnel or reverse proxy that terminates TLS.
    #[arg(long, default_value_t = default_bind())]
    bind: std::net::SocketAddr,

    /// Directory for the findings database, caches, and schedules
    /// (defaults to ~/.oxaudit-server/data; containers typically mount /data
    /// here).
    #[arg(long)]
    data_dir: Option<std::path::PathBuf>,

    /// Directory for settings.json and assistant sessions
    /// (defaults to ~/.oxaudit-server/config).
    #[arg(long)]
    config_dir: Option<std::path::PathBuf>,

    /// Root of the built frontend to serve (the repository's dist/ after
    /// `npm run build`). Without it, only the API is served.
    #[arg(long)]
    web_root: Option<std::path::PathBuf>,

    /// Access token every API call must present as `Authorization: Bearer
    /// <token>`. Falls back to OXAUDIT_SERVER_TOKEN, then to a freshly
    /// generated token printed on startup and stored beside the data
    /// directory with owner-only permissions.
    #[arg(long)]
    token: Option<String>,

    /// Serve template scans against live targets. Off by default: such a
    /// scan sends traffic from the server's own network position, so any
    /// token holder could use the server to probe the network it sits in.
    /// Also enabled by OXAUDIT_SERVER_ALLOW_LIVE_TARGETS=1. Local-path
    /// template scans never need it.
    #[arg(long)]
    allow_live_targets: bool,

    /// Let the API change the binary-scanner settings that name programs the
    /// server runs (`binaryScannerPath`, `grypePath`,
    /// `binaryScannerRuntime`). Off by default: with only the token, a holder
    /// could point them at any program on the host and then make the server
    /// run it. Also enabled by OXAUDIT_SERVER_ALLOW_TOOL_PATHS=1. Desktop
    /// users configure their own paths and never need this.
    #[arg(long)]
    allow_tool_paths: bool,
}

/// `--allow-live-targets`, or `OXAUDIT_SERVER_ALLOW_LIVE_TARGETS` set to `1`
/// or `true`. Any other value leaves live targets refused.
fn allow_live_targets(args: &Args) -> bool {
    args.allow_live_targets
        || std::env::var("OXAUDIT_SERVER_ALLOW_LIVE_TARGETS")
            .map(|value| matches!(value.trim().to_ascii_lowercase().as_str(), "1" | "true"))
            .unwrap_or(false)
}

/// `--allow-tool-paths`, or `OXAUDIT_SERVER_ALLOW_TOOL_PATHS` set to `1` or
/// `true`. Any other value leaves tool paths refused.
fn allow_tool_paths(args: &Args) -> bool {
    args.allow_tool_paths
        || std::env::var("OXAUDIT_SERVER_ALLOW_TOOL_PATHS")
            .map(|value| matches!(value.trim().to_ascii_lowercase().as_str(), "1" | "true"))
            .unwrap_or(false)
}

/// The container entrypoint supplies its bind address through the
/// environment; a bare host defaults to loopback, never to the network.
fn default_bind() -> std::net::SocketAddr {
    std::env::var("OXAUDIT_SERVER_BIND")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or_else(|| "127.0.0.1:8080".parse().expect("valid default bind"))
}

fn resolve_token(args: &Args, data_dir: &std::path::Path) -> Result<String, String> {
    if let Some(token) = &args.token {
        if token.trim().is_empty() {
            return Err("--token must not be empty".into());
        }
        return Ok(token.trim().to_string());
    }
    if let Ok(token) = std::env::var("OXAUDIT_SERVER_TOKEN") {
        if !token.trim().is_empty() {
            return Ok(token.trim().to_string());
        }
    }
    // Generated tokens are persisted owner-only so the operator can look
    // the token up again after a restart without it ever appearing in a
    // shell history line.
    let token_path = data_dir.join("server-token");
    if let Some(token) = stored_token(&token_path)? {
        eprintln!(
            "Reusing the access token stored at {}",
            token_path.display()
        );
        return Ok(token);
    }
    let token = uuid::Uuid::new_v4().to_string();
    // Written through a private temporary file that is owner-only before it
    // holds the token, then renamed into place: there is no moment at which
    // the secret exists with default permissions, and a failure to protect
    // it stops the server instead of being dropped.
    oxaudit_lib::private_storage::atomic_write(&token_path, format!("{token}\n").as_bytes())
        .map_err(|error| format!("cannot store the generated token: {error}"))?;
    let permissions = if cfg!(unix) { " (chmod 600)" } else { "" };
    eprintln!(
        "Generated a new access token, stored at {}{permissions}:\n\n  {}\n",
        token_path.display(),
        token
    );
    Ok(token)
}

/// The token a previous start stored, when this start may rely on it.
///
/// On Unix the file must be readable by its owner alone — the standard the
/// findings database is held to. A token other users can read has already
/// leaked, so it is refused with the reason instead of being reused.
fn stored_token(path: &std::path::Path) -> Result<Option<String>, String> {
    let existing = match std::fs::read_to_string(path) {
        Ok(existing) => existing,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        // Not a token anyone kept: replace it with a fresh one.
        Err(error) if error.kind() == std::io::ErrorKind::InvalidData => return Ok(None),
        Err(error) => return Err(format!("cannot read the stored access token: {error}")),
    };
    let trimmed = existing.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .map_err(|error| format!("cannot inspect the stored access token: {error}"))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(format!(
                "the access token stored at {} is readable by other users (mode {:o}); it may \
                 have leaked — delete it to generate a new one, or restrict it with chmod 600",
                path.display(),
                mode & 0o777
            ));
        }
    }
    Ok(Some(trimmed.to_string()))
}

fn home_dir() -> std::path::PathBuf {
    std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from("."))
}

fn main() {
    let args = Args::parse();
    let data_dir = args
        .data_dir
        .clone()
        .or_else(|| std::env::var_os("OXAUDIT_SERVER_DATA_DIR").map(std::path::PathBuf::from))
        .unwrap_or_else(|| home_dir().join(".oxaudit-server").join("data"));
    let config_dir = args
        .config_dir
        .clone()
        .or_else(|| std::env::var_os("OXAUDIT_SERVER_CONFIG_DIR").map(std::path::PathBuf::from))
        .unwrap_or_else(|| home_dir().join(".oxaudit-server").join("config"));
    let web_root = args
        .web_root
        .clone()
        .or_else(|| std::env::var_os("OXAUDIT_SERVER_WEB_ROOT").map(std::path::PathBuf::from));
    let token = match resolve_token(&args, &data_dir) {
        Ok(token) => token,
        Err(error) => {
            eprintln!("oxaudit-server: {error}");
            std::process::exit(2);
        }
    };
    let allow_live_targets = allow_live_targets(&args);
    if allow_live_targets {
        eprintln!(
            "Template scans against live targets are allowed: anyone with the access token can make this server send traffic to targets they name."
        );
    }
    let allow_tool_paths = allow_tool_paths(&args);
    if allow_tool_paths {
        eprintln!(
            "Binary-scanner tool paths can be changed through the API: anyone with the access token can make this server run the program they name."
        );
    }
    let config = ServerConfig {
        bind: args.bind,
        data_dir,
        config_dir,
        web_root,
        token,
        allow_live_targets,
        allow_tool_paths,
    };
    if let Err(error) = oxaudit_lib::server::run(config) {
        eprintln!("oxaudit-server: {error}");
        std::process::exit(3);
    }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    fn a_stored_token_is_reused_only_when_it_is_private_to_its_owner() {
        use super::stored_token;
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("server-token");
        assert_eq!(stored_token(&path), Ok(None), "nothing stored yet");

        std::fs::write(&path, "first-token\n").expect("write");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        assert_eq!(stored_token(&path), Ok(Some("first-token".into())));

        // What a create-then-chmod write leaves behind when the chmod fails:
        // readable by others, so refused rather than reused.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let error = stored_token(&path).expect_err("a shared token is refused");
        assert!(error.contains("chmod 600"), "{error}");

        std::fs::write(&path, "   \n").expect("write");
        assert_eq!(stored_token(&path), Ok(None), "a blank file holds no token");
    }
}
