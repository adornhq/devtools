//! The index contains only platform metadata and a reference to an immutable credential.
//! Its namespace includes both origins, so a local API can never select a production token.
use std::collections::BTreeMap;
use std::env;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use adorn_api::Client;
use anyhow::{Context, Result, anyhow, bail, ensure};
use directories::ProjectDirs;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;

#[derive(Deserialize, Serialize, Default)]
struct Index {
    active: Option<String>,
    grants: BTreeMap<String, Grant>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Platform {
    pub platform_uid: String,
    name: String,
    is_sandbox: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Grant {
    name: String,
    is_sandbox: bool,
    expires_at: u64,
    backend: Backend,
    fingerprint: String,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
enum Backend {
    Keyring,
    File,
}

pub(super) struct Store {
    dir: PathBuf,
    scope: String,
    index: Index,
    // Serialize mutations across CLI invocations, including remote revocation.
    _lock: File,
}

fn private_dir(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    let metadata = path.symlink_metadata()?;
    ensure!(metadata.is_dir(), "Invalid Adorn config directory.");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "Adorn config directory must be private (mode 0700)."
        );
    }
    Ok(())
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = NamedTempFile::new_in(path.parent().context("Invalid config path.")?)?;
    crate::private_file::protect(file.as_file(), file.path())?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    Ok(())
}

fn read_private(path: &Path) -> Result<String> {
    let metadata = path.symlink_metadata()?;
    ensure!(metadata.is_file(), "Invalid Adorn credential file.");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "Adorn credentials must be private (mode 0600)."
        );
    }
    Ok(fs::read_to_string(path)?)
}

impl Store {
    pub fn read(client: &Client) -> Result<Self> {
        Self::open(client, false)
    }

    pub fn edit(client: &Client) -> Result<Self> {
        Self::open(client, true)
    }

    fn open(client: &Client, write: bool) -> Result<Self> {
        let root = match env::var_os("ADORN_CONFIG_DIR").filter(|s| !s.is_empty()) {
            Some(path) => PathBuf::from(path),
            None => ProjectDirs::from("com", "Adorn", "adorn")
                .context("Cannot locate the user config directory. Set ADORN_CONFIG_DIR.")?
                .config_dir()
                .to_owned(),
        };
        Self::load(root, client.issuer(), client.origin(), write)
    }

    fn load(root: PathBuf, issuer: &str, api: &str, write: bool) -> Result<Self> {
        let scope = format!("{:x}", Sha256::digest(format!("{issuer}\n{api}")));
        let dir = root.join(&scope);
        private_dir(&dir)?;
        let lock = File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(dir.join("lock"))?;
        if write {
            lock.try_lock()
        } else {
            lock.try_lock_shared()
        }
        .context("Another Adorn command is updating credentials. Retry shortly.")?;
        let path = dir.join("sessions.json");
        let index = if path.try_exists()? {
            serde_json::from_str(&read_private(&path)?)
                .map_err(|_| anyhow!("Invalid Adorn session index."))?
        } else {
            Index::default()
        };
        Ok(Self {
            dir,
            scope,
            index,
            _lock: lock,
        })
    }

    fn save(&self) -> Result<()> {
        write_private(
            &self.dir.join("sessions.json"),
            &serde_json::to_vec_pretty(&self.index)?,
        )
    }

    pub fn selected<'a>(&'a self, platform: Option<&'a str>) -> Result<&'a str> {
        platform
            .or(self.index.active.as_deref())
            .context("No active platform. Run `adorn auth login` or `adorn switch <platform-uid>`.")
    }

    fn grant(&self, uid: &str) -> Result<&Grant> {
        self.index
            .grants
            .get(uid)
            .context("No approval for this platform. Run `adorn auth login`.")
    }

    pub fn live_expiry(&self, uid: &str) -> Result<u64> {
        let expiry = self.grant(uid)?.expires_at;
        ensure!(
            expiry > super::now(),
            "Session expired. Run `adorn auth login`."
        );
        Ok(expiry)
    }

    pub fn list(&self) -> Value {
        let now = super::now();
        Value::Array(
            self.index
                .grants
                .iter()
                .map(|(uid, grant)| {
                    json!({
                        "platformUid": uid,
                        "name": grant.name,
                        "isSandbox": grant.is_sandbox,
                        "active": self.index.active.as_ref() == Some(uid),
                        "expiresAt": grant.expires_at,
                        "expired": grant.expires_at <= now,
                    })
                })
                .collect(),
        )
    }

    pub fn activate(&mut self, uid: &str) -> Result<()> {
        self.live_expiry(uid)?;
        self.index.active = Some(uid.to_owned());
        self.save()
    }

    // Never accept a filesystem path or keychain account directly from the index.
    fn slot(&self, uid: &str, grant: &Grant) -> String {
        format!(
            "{:x}",
            Sha256::digest(format!("{}\n{uid}\n{}", self.scope, grant.fingerprint))
        )
    }

    pub fn token(&self, uid: &str) -> Result<SecretString> {
        let grant = self.grant(uid)?;
        let slot = self.slot(uid, grant);
        // A keychain outage must never select an older credential from disk.
        let token: SecretString = match grant.backend {
            Backend::Keyring => keyring::Entry::new("Adorn CLI", &slot)
                .and_then(|entry| entry.get_password())
                .map_err(|_| anyhow!("Cannot access the saved Adorn credential. Unlock your OS keychain and retry."))?,
            Backend::File => read_private(&self.dir.join(slot)).context("Cannot read saved Adorn credential.")?,
        }.into();
        ensure!(
            fingerprint(&token) == grant.fingerprint,
            "Saved Adorn credential changed unexpectedly."
        );
        Ok(token)
    }

    pub fn previous(&self, uid: &str) -> Result<Option<SecretString>> {
        if self
            .index
            .grants
            .get(uid)
            .is_some_and(|grant| grant.expires_at > super::now())
        {
            return self.token(uid).map(Some);
        }
        Ok(None)
    }

    // Write the new secret under its own name before revoking the previous grant.
    // If revocation fails, discard only the new slot and leave the index intact.
    pub fn stage(&self, platform: Platform, expiry: u64, token: &SecretString) -> Result<Grant> {
        let force_file = match env::var("ADORN_CREDENTIAL_STORE").as_deref() {
            Ok("file") => true,
            Ok("auto" | "") | Err(env::VarError::NotPresent) => false,
            _ => bail!("ADORN_CREDENTIAL_STORE must be auto or file."),
        };
        self.stage_in(platform, expiry, token, force_file)
    }

    fn stage_in(
        &self,
        platform: Platform,
        expiry: u64,
        token: &SecretString,
        force_file: bool,
    ) -> Result<Grant> {
        let uid = platform.platform_uid;
        let mut grant = Grant {
            name: platform.name,
            is_sandbox: platform.is_sandbox,
            expires_at: expiry,
            fingerprint: fingerprint(token),
            backend: Backend::Keyring,
        };
        let slot = self.slot(&uid, &grant);
        if force_file
            || keyring::Entry::new("Adorn CLI", &slot)
                .and_then(|entry| entry.set_password(token.expose_secret()))
                .is_err()
        {
            eprintln!(
                "WARNING: Your Adorn OAuth token will be stored in a private plaintext file."
            );
            write_private(&self.dir.join(slot), token.expose_secret().as_bytes())?;
            grant.backend = Backend::File;
        }
        Ok(grant)
    }

    pub fn commit(&mut self, uid: String, grant: Grant) -> Result<()> {
        let previous = self.index.grants.insert(uid.clone(), grant);
        self.index.active = Some(uid.clone());
        if let Err(error) = self.save() {
            self.erase(&uid, self.grant(&uid)?)?;
            return Err(error);
        }
        if let Some(previous) = previous
            && previous.fingerprint != self.grant(&uid)?.fingerprint
            && self.erase(&uid, &previous).is_err()
        {
            eprintln!(
                "WARNING: The expired or revoked credential could not be removed from local storage."
            );
        }
        Ok(())
    }

    pub fn erase(&self, uid: &str, grant: &Grant) -> Result<()> {
        let slot = self.slot(uid, grant);
        match grant.backend {
            Backend::Keyring => keyring::Entry::new("Adorn CLI", &slot)
                .and_then(|entry| entry.delete_credential())
                .map_err(|_| anyhow!("Cannot clear the saved credential from the OS keychain.")),
            Backend::File => Ok(fs::remove_file(self.dir.join(slot))?),
        }
    }

    pub fn remove(&mut self, uid: &str) -> Result<()> {
        let grant = self
            .index
            .grants
            .remove(uid)
            .context("No approval for this platform.")?;
        if self.index.active.as_deref() == Some(uid) {
            self.index.active = None;
        }
        self.save()?;
        self.erase(uid, &grant)
    }
}

fn fingerprint(token: &SecretString) -> String {
    format!("{:x}", Sha256::digest(token.expose_secret().as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn platform(uid: &str) -> Platform {
        Platform {
            platform_uid: uid.into(),
            name: "Example".into(),
            is_sandbox: uid == "sandbox",
        }
    }

    fn save(store: &mut Store, uid: &str, expiry: u64, token: &SecretString) -> Result<()> {
        let grant = store.stage_in(platform(uid), expiry, token, true)?;
        store.commit(uid.to_owned(), grant)
    }

    #[test]
    fn approvals_are_scoped_by_origin_and_removal_never_selects_another_platform() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let open = |issuer, api| Store::load(dir.path().into(), issuer, api, true);
        let token: SecretString = "cli_token".into();
        let mut store = open("issuer", "api")?;
        let expiry = super::super::now() + 600;
        save(&mut store, "live", expiry, &token)?;
        save(&mut store, "sandbox", expiry, &"cli_sandbox".into())?;
        assert_eq!(store.selected(None)?, "sandbox");
        assert_eq!(store.selected(Some("live"))?, "live");
        assert!(store.activate("missing").is_err());
        assert_eq!(store.selected(None)?, "sandbox");
        store.activate("live")?;
        drop(store);
        assert!(
            open("issuer2", "api")?
                .list()
                .as_array()
                .unwrap()
                .is_empty()
        );
        assert!(
            open("issuer", "api2")?
                .list()
                .as_array()
                .unwrap()
                .is_empty()
        );
        let mut store = open("issuer", "api")?;
        assert_eq!(store.selected(None)?, "live");
        assert_eq!(store.token("live")?.expose_secret(), token.expose_secret());
        let index = read_private(&store.dir.join("sessions.json"))?;
        assert!(!index.contains("cli_token"));
        let path = store.dir.join(store.slot("live", store.grant("live")?));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(path.metadata()?.permissions().mode() & 0o777, 0o600);
        }
        store.remove("live")?;
        assert!(!path.exists());
        assert!(store.selected(None).is_err());
        assert_eq!(store.token("sandbox")?.expose_secret(), "cli_sandbox");
        Ok(())
    }

    #[test]
    fn unsuccessful_revocation_can_discard_only_the_staged_token() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut store = Store::load(dir.path().into(), "issuer", "api", true)?;
        let expiry = super::super::now() + 600;
        save(&mut store, "live", expiry, &"cli_original".into())?;
        let fresh = store.stage_in(platform("live"), expiry, &"cli_next".into(), true)?;
        store.erase("live", &fresh)?;
        assert_eq!(store.token("live")?.expose_secret(), "cli_original");
        assert!(!store.dir.join(store.slot("live", &fresh)).exists());
        Ok(())
    }

    #[test]
    fn modified_credentials_and_expired_grants_fail_closed() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut store = Store::load(dir.path().into(), "issuer", "api", true)?;
        save(&mut store, "sandbox", 1, &"cli_expired".into())?;
        assert_eq!(store.list()[0]["expired"], true);
        assert!(store.activate("sandbox").is_err());
        let path = store
            .dir
            .join(store.slot("sandbox", store.grant("sandbox")?));
        fs::write(&path, "cli_unexpected")?;
        assert!(store.token("sandbox").is_err());
        save(
            &mut store,
            "sandbox",
            super::super::now() + 60,
            &"cli_fresh".into(),
        )?;
        assert!(!path.exists());
        assert_eq!(store.token("sandbox")?.expose_secret(), "cli_fresh");
        Ok(())
    }
}
