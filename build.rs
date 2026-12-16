use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/padtune.rc");
    println!("cargo:rerun-if-changed=assets/padtune.ico");
    println!("cargo:rerun-if-changed=assets/padtune_64.rgba");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let rc_path = manifest_dir.join("assets").join("padtune.rc");
    let res_obj = out_dir.join("padtune_res.o");

    let windres_candidates = [
        env::var("WINDRES").ok(),
        Some("x86_64-w64-mingw32-windres".to_string()),
        Some("windres".to_string()),
    ];

    let mut compiled = false;
    let mut last_err = String::new();
    for cand in windres_candidates.into_iter().flatten() {
        let status = Command::new(&cand)
            .arg("-I")
            .arg(manifest_dir.join("assets"))
            .arg("-i")
            .arg(&rc_path)
            .arg("-O")
            .arg("coff")
            .arg("-o")
            .arg(&res_obj)
            .status();

        match status {
            Ok(s) if s.success() => {
                compiled = true;
                break;
            }
            Ok(s) => {
                last_err = format!("{cand} exited with status {s}");
            }
            Err(e) => {
                last_err = format!("failed to spawn {cand}: {e}");
            }
        }
    }

    if !compiled {
        panic!("Failed to compile Windows icon resource assets/padtune.rc: {last_err}");
    }

    println!("cargo:rustc-link-arg={}", res_obj.display());
}
