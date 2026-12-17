use anyhow::{Context, Result, bail, ensure};
use reqwest::{Client, redirect::Policy};
use semver::Version;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    env::{
        self,
        consts::{ARCH, EXE_SUFFIX, OS},
    },
    fs::File,
    io::{self, Read},
    path::Path,
    process::Command,
    time::Duration,
};

const LATEST: &str = "https://api.github.com/repos/adornhq/devtools/releases/latest";
const DOWNLOAD: &str = "https://github.com/adornhq/devtools/releases/download";
const MAX_ARCHIVE: u64 = 64 * 1024 * 1024;
const MAX_BINARY: u64 = 128 * 1024 * 1024;

#[cfg(test)]
mod tests;

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    size: u64,
    digest: Option<String>,
}

impl Release {
    fn version(&self) -> Result<Version> {
        let version = self
            .tag_name
            .strip_prefix('v')
            .and_then(|v| Version::parse(v).ok())
            .context("Invalid Adorn release tag")?;
        ensure!(
            !self.draft && !self.prerelease && version.pre.is_empty() && version.build.is_empty(),
            "Expected a stable Adorn release"
        );
        Ok(version)
    }
}

fn archive_name() -> Result<String> {
    let suffix = match (OS, ARCH) {
        ("macos", "aarch64" | "x86_64") => "apple-darwin.tar.gz",
        ("linux", "aarch64" | "x86_64") if cfg!(target_env = "gnu") => "unknown-linux-gnu.tar.gz",
        ("windows", "x86_64") if cfg!(target_env = "msvc") => "pc-windows-msvc.zip",
        _ => bail!("No Adorn updates available for this build of {OS} on {ARCH}"),
    };
    Ok(format!("adorn-cli-{ARCH}-{suffix}"))
}

fn client() -> Result<Client> {
    // Release requests never use the authenticated platform client or its origin overrides.
    Ok(Client::builder()
        .user_agent(concat!("adorn/", env!("CARGO_PKG_VERSION")))
        .https_only(true)
        .referer(false)
        .timeout(Duration::from_secs(90))
        .redirect(Policy::custom(|attempt| {
            if attempt.previous().len() <= 3
                && attempt.url().host_str() == Some("release-assets.githubusercontent.com")
            {
                attempt.follow()
            } else {
                attempt.error("Unexpected release redirect")
            }
        }))
        .build()?)
}

pub async fn run(check: bool, json: bool) -> Result<()> {
    let client = client()?;
    if !json {
        eprintln!("Checking for updates…");
    }
    let release: Release = client
        .get(LATEST)
        .send()
        .await
        .context("Could not reach GitHub to check for updates")?
        .error_for_status()?
        .json()
        .await
        .context("Invalid GitHub release metadata")?;
    let current = Version::parse(env!("CARGO_PKG_VERSION"))?;
    let latest = release.version()?;
    let mut status = Status::compare(&current, &latest);
    if status == Status::UpdateAvailable && !check {
        if !json {
            eprintln!("Updating Adorn from {current} to {latest}…");
        }
        let name = archive_name()?;
        let asset = release
            .assets
            .iter()
            .find(|a| a.name == name)
            .with_context(|| format!("Release v{latest} is missing {name}"))?;
        let url = format!("{DOWNLOAD}/v{latest}/{name}");
        let bytes = download(&client, &url, asset).await?;
        install(&bytes, &latest)?;
        status = Status::Updated;
    }
    if json {
        return crate::write_json(
            io::stdout(),
            json!({
                "status": status, "currentVersion": current.to_string(), "latestVersion": latest.to_string()
            }),
        );
    }
    match status {
        Status::UpToDate => println!("✓ Adorn is up to date ({current})"),
        Status::UpdateAvailable => println!("Update available: {current} → {latest}"),
        Status::Updated => println!("✓ Adorn updated to {latest}"),
    }
    Ok(())
}

#[derive(Debug, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    UpToDate,
    UpdateAvailable,
    Updated,
}

impl Status {
    fn compare(current: &Version, latest: &Version) -> Self {
        if latest.cmp_precedence(current).is_gt() {
            Self::UpdateAvailable
        } else {
            Self::UpToDate
        }
    }
}

async fn download(client: &Client, url: &str, asset: &Asset) -> Result<Vec<u8>> {
    let digest = asset
        .digest
        .as_deref()
        .and_then(|s| s.strip_prefix("sha256:"))
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .context("Missing or invalid release SHA-256 digest")?;
    ensure!(
        (1..=MAX_ARCHIVE).contains(&asset.size),
        "Invalid release archive size"
    );
    let mut response = client
        .get(url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .context("Could not download the Adorn release archive")?;
    let mut bytes = Vec::with_capacity(asset.size as usize);
    while let Some(chunk) = response
        .chunk()
        .await
        .context("Incomplete Adorn download")?
    {
        ensure!(
            (bytes.len() + chunk.len()) as u64 <= asset.size,
            "Oversized release archive"
        );
        bytes.extend_from_slice(&chunk);
    }
    ensure!(
        bytes.len() as u64 == asset.size
            && format!("{:x}", Sha256::digest(&bytes)).eq_ignore_ascii_case(digest),
        "Adorn download failed SHA-256 verification"
    );
    Ok(bytes)
}

fn install(bytes: &[u8], version: &Version) -> Result<()> {
    let exe = env::current_exe()?.canonicalize()?;
    let stage = tempfile::tempdir_in(exe.parent().context("Missing install directory")?).context(
        "Cannot write to the Adorn install directory. Use the original installer to upgrade.",
    )?;
    let next = stage.path().join(format!("adorn{EXE_SUFFIX}"));
    extract(bytes, &next).context("Could not extract the Adorn executable")?;
    let mut command = Command::new(&next);
    command.env_clear();
    #[cfg(windows)]
    if let Some(root) = env::var_os("SystemRoot") {
        command.env("SystemRoot", root);
    }
    let output = command
        .arg("--version")
        .output()
        .context("Could not run the downloaded executable")?;
    ensure!(
        output.status.success()
            && String::from_utf8_lossy(&output.stdout).trim() == format!("adorn {version}"),
        "Downloaded Adorn executable failed its version check"
    );
    self_replace::self_replace(next)
        .context("Could not replace Adorn. Rerun the installer to upgrade.")
}

// Read only the expected regular file. Never use archive paths as destinations.
fn write_binary(reader: impl Read, path: &Path) -> Result<()> {
    let mut file = File::create_new(path)?;
    let size = io::copy(&mut reader.take(MAX_BINARY + 1), &mut file)?;
    ensure!((1..=MAX_BINARY).contains(&size), "Invalid executable size");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(std::fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

#[cfg(unix)]
fn extract(bytes: &[u8], path: &Path) -> Result<()> {
    let name = archive_name()?;
    let expected = Path::new(name.trim_end_matches(".tar.gz")).join("adorn");
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(bytes));
    for entry in archive.entries()? {
        let entry = entry?;
        if entry.header().entry_type().is_file() && entry.path()?.as_ref() == expected {
            return write_binary(entry, path);
        }
    }
    bail!("Missing adorn executable")
}

#[cfg(windows)]
fn extract(bytes: &[u8], path: &Path) -> Result<()> {
    let mut archive = zip::ZipArchive::new(io::Cursor::new(bytes))?;
    let entry = archive.by_name("adorn.exe")?;
    ensure!(entry.is_file(), "Missing adorn.exe executable");
    write_binary(entry, path)
}
