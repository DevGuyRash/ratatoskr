//! A test witness for a server’s transparency log and journals (§7.6, §18.1).
use serde_json::json;
use std::{os::unix::fs::PermissionsExt, path::Path, process::Command};

pub fn configure(
    mut configure: Command,
    directory: &Path,
    name: &str,
    certificate: &rtk_testkit::ServerCert,
) -> Vec<u8> {
    let file = |name: &str| directory.join(name);
    let address = format!("127.0.0.1:{}", rtk_testkit::free_port());
    let about = json!({
        "name": name, "operator": name, "infrastructure": name,
        "endpoint": format!("https://{address}"),
        "independence": {
            "controlling_entity": name, "administrators": [format!("{name} admin")],
            "hosting_account": format!("{name} account"),
            "state_backend": format!("{name} disk"),
            "infrastructure": [format!("{name} site")]
        }
    });
    std::fs::write(file("about.json"), about.to_string()).unwrap();
    configure.current_dir(directory);
    configure.args(["witness-configure", "--state-dir"]);
    configure.arg(file("witness"));
    configure.args([
        "--declaration",
        "about.json",
        "--connection",
        "connection.toml",
    ]);
    configure.args(["--listen", &address]);
    for (index, link) in certificate.chain().iter().enumerate() {
        let link_file = file(&format!("chain{index}.der"));
        std::fs::write(&link_file, link.as_ref()).unwrap();
        configure.arg("--certificate").arg(link_file);
    }
    let configured = configure.output().unwrap();
    let said = String::from_utf8_lossy(&configured.stderr);
    assert!(configured.status.success(), "{said}");
    let key = file("witness/witness/tls-key.der");
    std::fs::write(&key, certificate.key_der().secret_der()).unwrap();
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    configured.stdout
}
