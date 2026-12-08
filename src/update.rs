use ring::digest::{Context, SHA256};
use semver::Version;
use serde::Deserialize;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tempfile::NamedTempFile;
use ureq::tls::TlsConfig;

const LATEST: &str = "https://api.github.com/repos/StasonJatham/port/releases/latest";
const DOWNLOADS: &str = "https://github.com/StasonJatham/port/releases/download";
const MAX_METADATA: u64 = 1024 * 1024;
const MAX_EXECUTABLE: u64 = 64 * 1024 * 1024;

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    size: u64,
    digest: Option<String>,
}

impl Release {
    fn newer_version(&self, current: &Version) -> io::Result<Option<Version>> {
        let version = self
            .tag_name
            .strip_prefix('v')
            .and_then(|tag| Version::parse(tag).ok())
            .filter(|version| version.pre.is_empty())
            .ok_or_else(|| io::Error::other("invalid stable Port release tag"))?;
        Ok(version.cmp_precedence(current).is_gt().then_some(version))
    }

    fn asset(&self, name: &str) -> io::Result<&Asset> {
        self.assets
            .iter()
            .find(|asset| asset.name == name)
            .ok_or_else(|| io::Error::other(format!("GitHub release is missing {name}")))
    }
}

pub(super) fn executable(cancelled: impl Fn() -> bool) -> io::Result<Option<Version>> {
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let tls = TlsConfig::builder()
        .unversioned_rustls_crypto_provider(Arc::new(provider))
        .build();
    let agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .https_only(true)
        .max_redirects(5)
        .timeout_connect(Some(Duration::from_secs(8)))
        .timeout_global(Some(Duration::from_secs(45)))
        .tls_config(tls)
        .build()
        .new_agent();
    let executable = std::env::current_exe()?.canonicalize()?;
    update_from(&agent, LATEST, DOWNLOADS, &executable, cancelled)
}

fn update_from(
    agent: &ureq::Agent,
    latest: &str,
    downloads: &str,
    executable: &Path,
    cancelled: impl Fn() -> bool,
) -> io::Result<Option<Version>> {
    let current = Version::parse(env!("CARGO_PKG_VERSION")).map_err(io::Error::other)?;
    let original = executable.metadata()?;
    let mut response = download(agent, latest, "Port release metadata")?;
    let release: Release = serde_json::from_slice(
        &response
            .body_mut()
            .with_config()
            .limit(MAX_METADATA)
            .read_to_vec()
            .map_err(io::Error::other)?,
    )?;
    let Some(version) = release.newer_version(&current)? else {
        return Ok(None);
    };

    let name = release_asset(env!("PORT_BUILD_TARGET"))
        .ok_or_else(|| io::Error::other("GitHub has no Port executable for this platform"))?;
    let asset = release.asset(name)?;
    if asset.size == 0 || asset.size > MAX_EXECUTABLE {
        return Err(io::Error::other("invalid Port release executable size"));
    }
    let lock = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(executable.with_added_extension("port-update-lock"))
        .map_err(|error| {
            io::Error::other(format!(
                "could not write beside the Port executable: {error}"
            ))
        })?;
    lock.try_lock().map_err(|error| {
        io::Error::other(format!("could not lock the Port installation: {error}"))
    })?;

    let url = format!("{downloads}/{}/{name}", release.tag_name);
    let digest = match &asset.digest {
        Some(digest) => parse_digest(digest.strip_prefix("sha256:").unwrap_or_default())?,
        None => {
            let checksum = format!("{name}.sha256");
            release.asset(&checksum)?;
            let body = download(agent, &format!("{url}.sha256"), &checksum)?
                .body_mut()
                .with_config()
                .limit(128)
                .read_to_string()
                .map_err(io::Error::other)?;
            parse_digest(body.trim())?
        }
    };
    let mut response = download(agent, &url, name)?;
    let body = response
        .body_mut()
        .with_config()
        .limit(asset.size + 1)
        .reader();
    let staged = stage(executable, body, asset.size, digest)?;
    if cancelled() {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "update cancelled",
        ));
    }
    let installed = executable.metadata()?;
    if installed.len() != original.len() || installed.modified()? != original.modified()? {
        return Err(io::Error::other("Port changed on disk during the update"));
    }
    replace(staged, executable)?;
    Ok(Some(version))
}

fn download(
    agent: &ureq::Agent,
    url: &str,
    label: &str,
) -> io::Result<ureq::http::Response<ureq::Body>> {
    let response = agent
        .get(url)
        .call()
        .map_err(|error| io::Error::other(format!("could not download {label}: {error}")))?;
    if response.status() != 200 {
        return Err(io::Error::other(format!(
            "could not download {label}: HTTP {}",
            response.status().as_u16()
        )));
    }
    Ok(response)
}

fn release_asset(target: &str) -> Option<&'static str> {
    Some(match target {
        "aarch64-apple-darwin" => "port-aarch64-apple-darwin",
        "x86_64-apple-darwin" => "port-x86_64-apple-darwin",
        "aarch64-unknown-linux-gnu" | "aarch64-unknown-linux-musl" => {
            "port-aarch64-unknown-linux-musl"
        }
        "x86_64-unknown-linux-gnu" | "x86_64-unknown-linux-musl" => {
            "port-x86_64-unknown-linux-musl"
        }
        "i686-unknown-linux-gnu" | "i686-unknown-linux-musl" => "port-i686-unknown-linux-musl",
        "armv7-unknown-linux-gnueabihf" | "armv7-unknown-linux-musleabihf" => {
            "port-armv7-unknown-linux-musleabihf"
        }
        "x86_64-pc-windows-gnu" | "x86_64-pc-windows-msvc" => "port-x86_64-pc-windows-msvc.exe",
        "i686-pc-windows-gnu" | "i686-pc-windows-msvc" => "port-i686-pc-windows-msvc.exe",
        _ => return None,
    })
}

fn parse_digest(hex: &str) -> io::Result<[u8; 32]> {
    let invalid = || io::Error::other("invalid Port release SHA-256 checksum");
    if hex.len() != 64 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(invalid());
    }
    let mut checksum = [0; 32];
    for (index, byte) in checksum.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..][..2], 16).map_err(|_| invalid())?;
    }
    Ok(checksum)
}

fn stage(
    executable: &Path,
    mut body: impl Read,
    size: u64,
    expected: [u8; 32],
) -> io::Result<NamedTempFile> {
    let dir = executable
        .parent()
        .ok_or_else(|| io::Error::other("Port has no install directory"))?;
    let mut staged = NamedTempFile::new_in(dir)?;
    let mut digest = Context::new(&SHA256);
    let mut remaining = size;
    let mut buffer = [0; 32 * 1024];
    loop {
        let count = body.read(&mut buffer)?;
        remaining = remaining
            .checked_sub(count as u64)
            .ok_or_else(|| io::Error::other("Port release executable exceeds its expected size"))?;
        if count == 0 {
            break;
        }
        staged.write_all(&buffer[..count])?;
        digest.update(&buffer[..count]);
    }
    if remaining != 0 {
        return Err(io::Error::other("Port release executable is incomplete"));
    }
    if digest.finish().as_ref() != expected {
        return Err(io::Error::other(
            "Port release executable failed SHA-256 verification",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = executable.metadata()?.permissions().mode();
        staged
            .as_file()
            .set_permissions(fs::Permissions::from_mode(mode & 0o777))?;
    }
    staged.as_file().sync_all()?;
    Ok(staged)
}

#[cfg(not(windows))]
fn replace(staged: NamedTempFile, executable: &Path) -> io::Result<()> {
    staged.persist(executable)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::process::Command;

    #[test]
    fn skips_old_releases_and_rejects_invalid_tags() {
        let current = Version::new(1, 10, 0);
        for tag_name in ["v1.9.9", "v1.10.0", "v1.10.0+build"] {
            let release = Release {
                tag_name: tag_name.into(),
                assets: vec![],
            };
            assert!(release.newer_version(&current).unwrap().is_none());
        }
        for tag_name in ["../../v1.11.0", "v1.11.0-rc.1"] {
            let release = Release {
                tag_name: tag_name.into(),
                assets: vec![],
            };
            assert!(release.newer_version(&current).is_err());
        }
        assert!(release_asset("arm-unknown-linux-musleabihf").is_none());
    }

    #[test]
    fn verifies_release_before_replacing_executable() {
        let Some(asset) = release_asset(env!("PORT_BUILD_TARGET")) else {
            return;
        };
        let current = Version::parse(env!("CARGO_PKG_VERSION")).unwrap();
        let version = Version::new(current.major + 1, 0, 0);
        let sha = ring::digest::digest(&SHA256, b"verified binary");
        let hex = sha
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        for (api_digest, intact, bytes) in [
            (true, false, b"modified binary".as_slice()),
            (true, true, b"verified binary".as_slice()),
            (false, true, b"verified binary".as_slice()),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let executable = dir.path().join("port");
            fs::write(&executable, b"old binary").unwrap();
            let path = format!("/download/v{version}/{asset}");
            let metadata = serde_json::json!({
                "tag_name": format!("v{version}"),
                "assets": [
                    {"name": asset, "size": bytes.len(), "digest": api_digest.then(|| format!("sha256:{hex}"))},
                    {"name": format!("{asset}.sha256"), "size": 65}
                ]
            });
            let mut replies = vec![("/latest".to_owned(), metadata.to_string().into_bytes())];
            if !api_digest {
                replies.push((format!("{path}.sha256"), format!("{hex}\n").into_bytes()));
            }
            replies.push((path, bytes.to_vec()));
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let base = format!("http://{}", listener.local_addr().unwrap());
            let server = std::thread::spawn(move || {
                for (path, body) in replies {
                    let (mut socket, _) = listener.accept().unwrap();
                    let mut lines = BufReader::new(&socket).lines();
                    assert_eq!(
                        lines.next().unwrap().unwrap(),
                        format!("GET {path} HTTP/1.1")
                    );
                    assert!(lines.any(|line| line.unwrap().is_empty()));
                    write!(
                        socket,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                    .unwrap();
                    socket.write_all(&body).unwrap();
                }
            });
            let agent = ureq::Agent::config_builder()
                .proxy(None)
                .timeout_global(Some(Duration::from_secs(3)))
                .build()
                .new_agent();
            let result = update_from(
                &agent,
                &format!("{base}/latest"),
                &format!("{base}/download"),
                &executable,
                || false,
            );
            if intact {
                assert_eq!(result.unwrap(), Some(version.clone()));
                assert_eq!(fs::read(&executable).unwrap(), bytes);
            } else {
                assert!(result.unwrap_err().to_string().contains("failed SHA-256"));
                assert_eq!(fs::read(&executable).unwrap(), b"old binary");
            }
            server.join().unwrap();
        }
    }

    #[test]
    fn replaces_a_running_binary() {
        const CHILD: &str = "PORT_UPDATE_TEST_CHILD";
        const TEST: &str = "update::tests::replaces_a_running_binary";
        const BYTES: &[u8] = b"new executable";
        let executable = std::env::current_exe().unwrap().canonicalize().unwrap();
        if std::env::var_os(CHILD).is_some_and(|path| path == executable.as_os_str()) {
            let digest: [u8; 32] = ring::digest::digest(&SHA256, BYTES)
                .as_ref()
                .try_into()
                .unwrap();
            let staged = stage(&executable, BYTES, BYTES.len() as u64, digest).unwrap();
            replace(staged, &executable).unwrap();
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let copy = dir
            .path()
            .join(format!("port{}", std::env::consts::EXE_SUFFIX));
        fs::copy(executable, &copy).unwrap();
        let output = Command::new(&copy)
            .args(["--exact", TEST])
            .env(CHILD, copy.canonicalize().unwrap())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(fs::read(copy).unwrap(), BYTES);
    }
}

#[cfg(windows)]
fn replace(staged: NamedTempFile, executable: &Path) -> io::Result<()> {
    use windows_sys::Win32::Foundation::{ERROR_SHARING_VIOLATION, ERROR_USER_MAPPED_FILE};

    let staged = match staged.persist(executable) {
        Ok(_) => return Ok(()),
        Err(error)
            if error.error.kind() == io::ErrorKind::PermissionDenied
                || error.error.raw_os_error().is_some_and(|code| {
                    matches!(
                        code as u32,
                        ERROR_SHARING_VIOLATION | ERROR_USER_MAPPED_FILE
                    )
                }) =>
        {
            error.file
        }
        Err(error) => return Err(error.error),
    };
    let backup = executable.with_added_extension("port-old");
    match fs::remove_file(&backup) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    fs::rename(executable, &backup)?;
    if let Err(failure) = staged.persist(executable) {
        fs::rename(&backup, executable).map_err(|error| {
            io::Error::other(format!(
                "{failure}; could not restore the executable: {error}. Previous executable: {}",
                backup.display()
            ))
        })?;
        return Err(failure.error);
    }
    let _ = fs::remove_file(backup);
    Ok(())
}
