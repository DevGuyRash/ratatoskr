//! PRD §7.8 "Onboarding", §20.1: the installer that macOS and Windows open, made from the archive
//! that `package` made there. On Linux the package is one already.
//!
//! An installer says when it was made, and gets a signature of its own, so no two are the same
//! bytes. What is in it is the archive's: whoever signs a release takes it apart and compares.
//! Both put a component in a directory of its own that only an administrator can write to, with
//! `bin` and `share` side by side as the programs expect, and put `bin` on everybody's path.
//! Sources: `docs/notes/platform-installers.md`.
use crate::{inventory::Metadata, package, supply};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Where macOS has a component, and the file by which `path_helper` finds its programs.
fn macos(component: &str) -> (String, String) {
    (
        format!("Library/Ratatoskr/{component}"),
        format!("private/etc/paths.d/org.ratatoskr.{component}"),
    )
}

/// The component of `archive`, if `package` made it on a machine like this one.
fn component<'a>(
    graph: &'a Metadata,
    archive: &Path,
) -> Result<(&'static package::Component, &'a str), String> {
    let name = archive.file_name().and_then(|name| name.to_str());
    for component in package::COMPONENTS {
        let version = package::version(graph, component)?;
        if name == Some(component.archive(version).as_str()) {
            return Ok((component, version));
        }
    }
    Err(format!(
        "{} is not a current package for this system",
        archive.display()
    ))
}

/// Make the installer of the component in `archive`, and return its path in `output`.
pub fn make(graph: &Metadata, archive: &Path, output: &Path) -> Result<PathBuf, String> {
    if !cfg!(any(target_os = "macos", windows)) {
        return Err("an installer is made on macOS or on Windows".into());
    }
    let (component, version) = component(graph, archive)?;
    std::fs::create_dir_all(output).map_err(|e| e.to_string())?;
    let work = tempfile::tempdir_in(output).map_err(|e| e.to_string())?;
    let tree = work.path().join("tree");
    std::fs::create_dir(&tree).map_err(|e| e.to_string())?;
    let tar = std::env::var_os("TAR").unwrap_or_else(|| "tar".into());
    supply::run(
        Command::new(tar)
            .stdin(std::fs::File::open(archive).map_err(|e| e.to_string())?)
            .current_dir(&tree)
            .args(["-xzpf", "-"]),
    )?;
    let made = output.join(component.installer(version));
    if cfg!(windows) {
        supply::run(&mut wix(component.name, version, &tree.join("usr"), &made)?)?;
    } else {
        let root = work.path().join("root");
        lay_out(component.name, &tree.join("usr"), &root)?;
        supply::run(&mut pkgbuild(component.name, version, &root, &made))?;
    }
    Ok(made)
}

/// Lay `usr` of a component's archive out below `root` as macOS is to have it.
pub fn lay_out(component: &str, usr: &Path, root: &Path) -> Result<(), String> {
    let (programs, path) = macos(component);
    let (programs, path) = (root.join(programs), root.join(path));
    for directory in [programs.parent(), path.parent()].into_iter().flatten() {
        std::fs::create_dir_all(directory).map_err(|e| e.to_string())?;
    }
    std::fs::rename(usr, &programs).map_err(|e| e.to_string())?;
    std::fs::write(&path, format!("/Library/Ratatoskr/{component}/bin\n"))
        .map_err(|e| e.to_string())?;
    // The package carries the modes, whatever this account's are for new files.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
                .map_err(|e| e.to_string())
        };
        mode(&path, 0o644)?;
        for made in [programs.as_path(), path.as_path()] {
            for directory in made
                .ancestors()
                .skip(1)
                .take_while(|at| at.starts_with(root))
            {
                mode(directory, 0o755)?;
            }
        }
    }
    Ok(())
}

/// Everything in it belongs to root, which is what `pkgbuild` recommends and does by itself.
fn pkgbuild(component: &str, version: &str, root: &Path, made: &Path) -> Command {
    let mut command = Command::new("/usr/bin/pkgbuild");
    command
        .arg("--root")
        .arg(root)
        .args(["--identifier", &format!("org.ratatoskr.{component}")])
        .args(["--version", version])
        .args(["--install-location", "/"])
        .arg(made);
    command
}

fn wix(component: &str, version: &str, usr: &Path, made: &Path) -> Result<Command, String> {
    // By these Windows knows a later version as the same product, and the entry on the path as the
    // same part of it. They never change.
    let (product, path) = match component {
        "ratatoskr" => (
            "deb8a33b-087f-4bc5-af1d-b077d936e949",
            "b22b733c-4629-4342-8fea-3f17bc6dea70",
        ),
        "ratatoskr-broker" => (
            "a02e1fd1-13a6-4c0e-95d2-6b596fe94241",
            "1ba49343-abf8-45c8-8c16-4ac64f07263e",
        ),
        "ratatoskr-gateway" => (
            "3f189b2c-f343-4ef8-89de-22f425aba3c4",
            "58693ad9-e774-47ca-bdcb-48c11e6ec52e",
        ),
        "ratatoskr-calls" => (
            "ec537d93-8766-4edb-8dfb-c78e77cf318e",
            "bd66deed-1a50-423f-bc2a-e4bddf8734f7",
        ),
        "ratatoskr-library" => (
            "55f9aa7d-051b-4118-8d65-0e4372d303ff",
            "e5e8889e-43be-48c6-aa68-04383b845649",
        ),
        other => return Err(format!("{other} has no Windows product code")),
    };
    let architecture = match std::env::consts::ARCH {
        "x86_64" => "x64",
        "aarch64" => "arm64",
        other => return Err(format!("no Windows installer for {other}")),
    };
    let mut command = Command::new("wix");
    command
        .args(["build", "-arch", architecture, "-pdbtype", "none"])
        .args(["-d", &format!("Component={component}")])
        .args(["-d", &format!("Version={version}")])
        .args(["-d", &format!("Product={product}")])
        .args(["-d", &format!("Path={path}")])
        .arg("-bindpath")
        .arg(format!("Usr={}", usr.display()))
        .arg("-out")
        .arg(made)
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/installer.wxs"));
    Ok(command)
}
