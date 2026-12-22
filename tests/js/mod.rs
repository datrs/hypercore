use std::{path::Path, process::Command, sync::Once};

fn install() {
    let status = Command::new("npm")
        .current_dir("tests/js")
        .args(["install"])
        .status()
        .expect("Unable to run npm install");
    assert_eq!(
        Some(0),
        status.code(),
        "npm install did not run successfully. Do you have npm installed and a network connection?"
    );
}

static INSTALL: Once = Once::new();

/// `tests/js/node_modules`, installing it first if any package in `tests/js/package.json` is
/// missing.
pub fn node_modules() -> String {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let node_modules = format!("{manifest_dir}/tests/js/node_modules");
    INSTALL.call_once(|| {
        let installed = ["hypercore", "hypercore-v11"]
            .iter()
            .all(|package| Path::new(&node_modules).join(package).exists());
        if !installed {
            install();
        }
    });
    node_modules
}
