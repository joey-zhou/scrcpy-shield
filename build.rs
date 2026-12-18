#![forbid(unsafe_code)]

use std::fs;
use std::path::Path;

fn main() {
    println!("cargo:rerun-if-changed=web/dist");
    let dist_dir = Path::new("web/dist");
    // Ensure fresh clones compile with rust-embed before `npm --prefix web run build` is executed.
    if !dist_dir.exists() {
        let _ = fs::create_dir_all(dist_dir);
    }
}
