use std::{fs, path::Path};

fn main() {
    // The screens are built by `npm run build`. Without them, put a note in
    // their place, so that cargo works on the workspace without Node.
    let page = Path::new("dist/index.html");
    if !page.exists() {
        fs::create_dir_all("dist").expect("cannot create dist");
        fs::write(
            page,
            "<p>The screens are not built. In crates/plico-gui run: npm install && npm run build</p>",
        )
        .expect("cannot write dist/index.html");
    }
    println!("cargo:rerun-if-changed=dist");
    tauri_build::build();
}
