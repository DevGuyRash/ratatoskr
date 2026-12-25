//! DEC-B1, APX-I and SEC-22.7 through actual Git history and release staging.
use std::path::Path;
use std::process::Command;
use xtask::{license, workspace::Package};

fn git(root: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(root)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .args([
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=/dev/null",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap().trim().into()
}

#[test]
fn dco_grandfathers_only_the_baseline_and_checks_author_trailers() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    git(root, &["init", "-q"]);
    git(root, &["config", "user.name", "Fixture Author"]);
    git(root, &["config", "user.email", "fixture@example.invalid"]);
    git(root, &["commit", "--allow-empty", "-m", "legacy history"]);
    let base = git(root, &["rev-parse", "HEAD"]);
    assert!(license::dco(root, &base).unwrap().is_empty());
    git(
        root,
        &["commit", "--allow-empty", "--signoff", "-m", "contribution"],
    );
    assert!(license::dco(root, &base).unwrap().is_empty());
    git(root, &["commit", "--allow-empty", "-m", "missing signoff"]);
    let bad = git(root, &["rev-parse", "HEAD"]);
    let problems = license::dco(root, &base).unwrap();
    assert_eq!(problems.len(), 1);
    assert!(problems[0].contains(&bad));
    git(
        root,
        &[
            "commit",
            "--allow-empty",
            "-m",
            "quoted\n\nSigned-off-by: Fixture Author <fixture@example.invalid>\n\nThis is only a quote.",
        ],
    );
    assert_eq!(license::dco(root, &base).unwrap().len(), 2);
    git(
        root,
        &[
            "commit",
            "--allow-empty",
            "-m",
            "wrong author\n\nSigned-off-by: Someone Else <other@example.invalid>",
        ],
    );
    assert_eq!(license::dco(root, &base).unwrap().len(), 3);
    assert!(license::dco(root, "0000000000000000000000000000000000000000").is_err());
    let future = git(root, &["rev-parse", "HEAD"]);
    git(root, &["checkout", "--detach", &base]);
    assert!(
        license::dco(root, &future)
            .unwrap_err()
            .contains("not an ancestor")
    );
    git(root, &["checkout", "--orphan", "unrelated"]);
    git(root, &["commit", "--allow-empty", "-m", "separate root"]);
    assert!(
        license::dco(root, &base)
            .unwrap_err()
            .contains("not an ancestor")
    );
}

#[test]
fn exact_license_is_required_and_both_license_texts_are_staged() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir(root.join("member")).unwrap();
    let package = Package {
        name: "member".into(),
        manifest_path: root.join("member/Cargo.toml"),
        deps: vec![],
        roots: vec![],
    };
    std::fs::write(
        root.join("Cargo.toml"),
        "[workspace.package]\nlicense = 'Apache-2.0 OR MIT'\n",
    )
    .unwrap();
    std::fs::write(
        &package.manifest_path,
        "[package]\nlicense.workspace = true\n",
    )
    .unwrap();
    for name in ["LICENSE-APACHE", "LICENSE-MIT"] {
        std::fs::write(root.join(name), format!("license text: {name}\n")).unwrap();
    }
    let packages = [package];
    let out = root.join("release");
    license::stage(root, &packages, &out).unwrap();
    let dependency = out.join("vendor/fixture-1.0.0");
    std::fs::create_dir_all(dependency.join("legal")).unwrap();
    std::fs::write(
        dependency.join("Cargo.toml"),
        "[package]\nname='fixture'\nversion='1.0.0'\n",
    )
    .unwrap();
    let archive = root.join("release.tar");
    let missing = license::archive(root, &packages, &out, &archive).unwrap_err();
    assert!(missing.contains("THIRD-PARTY-NOTICES.txt"), "{missing}");
    assert!(!archive.exists());
    std::fs::write(out.join("THIRD-PARTY-NOTICES.txt"), "").unwrap();
    assert!(license::archive(root, &packages, &out, &archive).is_err());
    std::fs::write(out.join("THIRD-PARTY-NOTICES.txt"), "fixture notices").unwrap();
    std::fs::write(dependency.join("legal/LICENSE"), "fixture license text").unwrap();
    license::archive(root, &packages, &out, &archive).unwrap();
    let original = std::fs::read(&archive).unwrap();
    std::fs::File::options()
        .write(true)
        .open(dependency.join("legal/LICENSE"))
        .unwrap()
        .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(123456))
        .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            dependency.join("legal/LICENSE"),
            std::fs::Permissions::from_mode(0o600),
        )
        .unwrap();
    }
    license::archive(root, &packages, &out, &archive).unwrap();
    assert_eq!(
        original,
        std::fs::read(&archive).unwrap(),
        "release tar must ignore mtimes"
    );
    assert!(license::archive(root, &packages, &out, &out.join("nested.tar")).is_err());
    for name in ["LICENSE-APACHE", "LICENSE-MIT"] {
        assert_eq!(
            std::fs::read(root.join(name)).unwrap(),
            std::fs::read(out.join(name)).unwrap()
        );
        let extracted = Command::new(std::env::var_os("TAR").unwrap_or_else(|| "tar".into()))
            .env_remove("TAR_OPTIONS")
            .stdin(std::fs::File::open(&archive).unwrap())
            .arg("--extract")
            .arg("--to-stdout")
            .arg("--file=-")
            .arg(format!("./{name}"))
            .output()
            .unwrap();
        assert!(extracted.status.success());
        assert_eq!(extracted.stdout, std::fs::read(root.join(name)).unwrap());
    }
    std::fs::write(&packages[0].manifest_path, "[package]\nlicense = 'MIT'\n").unwrap();
    assert!(license::check(root, &packages).unwrap()[0].contains("member"));
    assert!(license::stage(root, &packages, &root.join("bad-release")).is_err());
    assert!(license::archive(root, &packages, &out, &root.join("bad.tar")).is_err());
    std::fs::write(
        &packages[0].manifest_path,
        "[package]\nlicense.workspace = true\n",
    )
    .unwrap();
    std::fs::write(
        root.join("Cargo.toml"),
        "[workspace.package]\nlicense = 'MIT OR Apache-2.0'\n",
    )
    .unwrap();
    assert!(license::check(root, &packages).unwrap()[0].contains("exactly"));
    std::fs::remove_file(root.join("LICENSE-MIT")).unwrap();
    assert!(
        license::check(root, &packages)
            .unwrap()
            .iter()
            .any(|p| p.contains("LICENSE-MIT"))
    );
}

#[cfg(unix)]
#[test]
fn own_license_symlinks_cannot_copy_host_contents_into_a_release() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(
        root.join("Cargo.toml"),
        "[workspace.package]\nlicense='Apache-2.0 OR MIT'\n",
    )
    .unwrap();
    std::fs::write(root.join("LICENSE-APACHE"), "apache text").unwrap();
    let host = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(host.path(), "host-only content").unwrap();
    std::os::unix::fs::symlink(host.path(), root.join("LICENSE-MIT")).unwrap();
    assert!(
        license::check(root, &[])
            .unwrap()
            .iter()
            .any(|e| e.contains("LICENSE-MIT must be a regular file"))
    );
    assert!(license::stage(root, &[], &root.join("stage")).is_err());
    assert!(!root.join("stage/LICENSE-MIT").exists());
}

#[cfg(unix)]
#[test]
fn release_staging_refuses_destination_and_notice_symlinks() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    std::fs::write(
        dir.join("Cargo.toml"),
        "[workspace.package]\nlicense='Apache-2.0 OR MIT'\n",
    )
    .unwrap();
    for name in ["LICENSE-APACHE", "LICENSE-MIT"] {
        std::fs::write(dir.join(name), "license text").unwrap();
    }
    let staging = dir.join("staging");
    std::fs::create_dir(&staging).unwrap();
    let host = dir.join("host");
    std::fs::write(&host, "untouched").unwrap();
    std::os::unix::fs::symlink(&host, staging.join("LICENSE-MIT")).unwrap();
    assert!(
        license::stage(dir, &[], &staging)
            .unwrap_err()
            .contains("symlink")
    );
    assert_eq!(std::fs::read_to_string(&host).unwrap(), "untouched");
    std::fs::remove_file(staging.join("LICENSE-MIT")).unwrap();
    std::os::unix::fs::symlink(&host, staging.join("THIRD-PARTY-NOTICES.txt")).unwrap();
    assert!(
        license::archive(dir, &[], &staging, &dir.join("release.tar"))
            .unwrap_err()
            .contains("complete notice set")
    );
}
