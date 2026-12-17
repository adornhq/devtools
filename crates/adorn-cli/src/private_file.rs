//! Apply user-only permissions before writing any sensitive bytes.
use std::{fs::File, path::Path};

pub fn protect(
    #[cfg_attr(not(unix), allow(unused_variables))] file: &File,
    #[cfg_attr(not(windows), allow(unused_variables))] path: &Path,
) -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use std::{fs, os::unix::fs::PermissionsExt};
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(windows)]
    {
        // Remove inherited permissions before putting credentials in this file, even
        // if ADORN_CONFIG_DIR is outside the user's private profile.
        use anyhow::{Context, ensure};
        use std::{env, path::PathBuf, process::Command};
        let windows = PathBuf::from(env::var_os("SystemRoot").context("Missing SystemRoot.")?)
            .join("System32");
        let user = Command::new(windows.join("whoami.exe"))
            .args(["/user", "/fo", "csv", "/nh"])
            .output()?;
        let user = std::str::from_utf8(&user.stdout)?.trim();
        let sid = user
            .rsplit(',')
            .next()
            .unwrap_or_default()
            .trim_matches('"');
        ensure!(
            sid.starts_with("S-1-") && sid[2..].bytes().all(|b| b == b'-' || b.is_ascii_digit()),
            "Cannot determine Windows user."
        );
        let permissions = Command::new(windows.join("icacls.exe"))
            .arg(path)
            .args(["/inheritance:r", "/grant:r", &format!("*{sid}:F")])
            .output()?;
        ensure!(
            permissions.status.success(),
            "Cannot secure credential file."
        );
    }
    Ok(())
}
