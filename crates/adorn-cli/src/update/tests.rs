use super::*;
use std::fs;
use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};

#[test]
fn only_offer_newer_stable_versions() {
    let mut release = Release {
        tag_name: "v0.10.0".into(),
        draft: false,
        prerelease: false,
        assets: vec![],
    };
    let latest = release.version().unwrap();
    for (current, expected) in [
        ("0.9.9", Status::UpdateAvailable),
        ("0.10.0", Status::UpToDate),
        ("0.10.0+local", Status::UpToDate),
        ("1.0.0", Status::UpToDate),
    ] {
        assert_eq!(
            Status::compare(&Version::parse(current).unwrap(), &latest),
            expected
        );
    }
    release.draft = true;
    assert!(release.version().is_err());
    release.draft = false;
    release.prerelease = true;
    assert!(release.version().is_err());
    release.prerelease = false;
    for tag in [
        "0.1.1",
        "v0.1.2-rc.1",
        "v1.2.3+dev",
        "v1.2.3/other",
        "v01.2.3",
    ] {
        release.tag_name = tag.into();
        assert!(release.version().is_err());
    }
}

#[tokio::test]
async fn reject_missing_digests_truncated_corrupt_and_failed_downloads() {
    let server = MockServer::start().await;
    let url = server.uri();
    let client = Client::new();
    let mut asset = Asset {
        name: archive_name().unwrap(),
        size: 4,
        digest: None,
    };
    assert!(download(&client, &url, &asset).await.is_err());
    asset.digest = Some(format!("sha256:{:x}", Sha256::digest(b"good")));
    for (code, data) in [
        (404, "good"),
        (200, "bad!"),
        (200, "goo"),
        (200, "good!"),
        (200, "good"),
    ] {
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(code).set_body_bytes(data))
            .expect(1)
            .mount(&server)
            .await;
        let result = download(&client, &url, &asset).await;
        if code == 200 && data == "good" {
            assert_eq!(result.unwrap(), b"good");
        } else {
            assert!(result.is_err());
        }
        server.reset().await;
    }
}

#[test]
fn invalid_archive_cannot_install() {
    let dir = tempfile::tempdir().unwrap();
    let destination = dir.path().join("adorn");
    assert!(extract(b"invalid", &destination).is_err());
    assert!(!destination.exists());
}

// The release smoke test runs inside a disposable copy of this test harness.
// Use the actual cargo-dist archive so archive layout and OS file locks are covered.
#[test]
#[ignore = "requires the native cargo-dist archive"]
fn replace_from_native_archive() -> Result<()> {
    let exe = env::current_exe()?.canonicalize()?;
    let filename = format!("adorn{EXE_SUFFIX}");
    if exe.file_name().unwrap() == filename.as_str() {
        let archive = fs::read(archive_name()?)?;
        let version = Version::parse(env!("CARGO_PKG_VERSION"))?;
        let before = fs::read(&exe)?;
        let wrong_version = Version::new(version.major + 1, 0, 0);
        assert!(
            install(&archive, &wrong_version)
                .unwrap_err()
                .to_string()
                .contains("version check")
        );
        assert_eq!(fs::read(&exe)?, before);
        return install(&archive, &version);
    }

    let dir = tempfile::tempdir()?;
    let copy = dir.path().join(filename);
    fs::copy(exe, &copy)?;
    let status = Command::new(&copy)
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/distrib"))
        .args([
            "--ignored",
            "--exact",
            "update::tests::replace_from_native_archive",
        ])
        .status()?;
    ensure!(status.success(), "Native self-update failed");
    let result = Command::new(copy).arg("--version").output()?;
    assert!(result.status.success());
    assert_eq!(
        String::from_utf8(result.stdout)?.trim(),
        concat!("adorn ", env!("CARGO_PKG_VERSION"))
    );
    Ok(())
}
