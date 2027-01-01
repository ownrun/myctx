use std::env;
use std::error::Error;
use std::fs;
use std::path::PathBuf;

const STUB_JS: &str = "export default async function __wbg_init() {\n  throw new Error('Web console bundle not built; run trunk build --locked --release in crates/myctx-console');\n}\n";
const STUB_WASM: &[u8] = b"\0asm\x01\x00\x00\x00";
const STUB_CSS: &str = "/* Web console bundle not built; run trunk build --locked --release in crates/myctx-console */\n";

fn main() -> Result<(), Box<dyn Error>> {
    println!("cargo:rerun-if-env-changed=MYCTX_REQUIRE_WEB_DIST");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let dist_dir = manifest_dir.join("../myctx-console/dist");
    let js_path = dist_dir.join("myctx-console.js");
    let wasm_path = dist_dir.join("myctx-console_bg.wasm");
    let css_path = dist_dir.join("style.css");

    println!("cargo:rerun-if-changed={}", dist_dir.display());
    println!("cargo:rerun-if-changed={}", js_path.display());
    println!("cargo:rerun-if-changed={}", wasm_path.display());
    println!("cargo:rerun-if-changed={}", css_path.display());

    if js_path.is_file() && wasm_path.is_file() && css_path.is_file() {
        println!("cargo:rustc-env=MYCTX_WEB_JS_PATH={}", js_path.display());
        println!(
            "cargo:rustc-env=MYCTX_WEB_WASM_PATH={}",
            wasm_path.display()
        );
        println!("cargo:rustc-env=MYCTX_WEB_CSS_PATH={}", css_path.display());
        return Ok(());
    }

    let profile = env::var("PROFILE").unwrap_or_default();
    let require_dist = match env::var("MYCTX_REQUIRE_WEB_DIST") {
        Ok(value) => match value.trim() {
            "" => profile == "release",
            "1" | "true" | "TRUE" | "yes" | "YES" => true,
            "0" | "false" | "FALSE" | "no" | "NO" => false,
            other => {
                return Err(format!(
                    "invalid MYCTX_REQUIRE_WEB_DIST value {other:?}; expected 0/1/true/false/yes/no"
                )
                .into());
            }
        },
        Err(env::VarError::NotPresent) => profile == "release",
        Err(err) => return Err(err.into()),
    };

    if require_dist {
        return Err(format!(
            "missing WebAssembly console bundle in {}; run trunk build --locked --release in crates/myctx-console before building (or set MYCTX_REQUIRE_WEB_DIST=0 for headless benchmarks)",
            dist_dir.display()
        )
        .into());
    }

    println!(
        "cargo:warning=no web console in {}, so the server shows a placeholder page (run trunk build --locked --release in crates/myctx-console for the real console)",
        dist_dir.display()
    );
    let out_dir = PathBuf::from(env::var("OUT_DIR")?).join("web-dist-stub");
    fs::create_dir_all(&out_dir)?;

    let stub_js = out_dir.join("myctx-console.js");
    let stub_wasm = out_dir.join("myctx-console_bg.wasm");
    let stub_css = out_dir.join("style.css");
    fs::write(&stub_js, STUB_JS)?;
    fs::write(&stub_wasm, STUB_WASM)?;
    fs::write(&stub_css, STUB_CSS)?;

    println!("cargo:rustc-env=MYCTX_WEB_JS_PATH={}", stub_js.display());
    println!(
        "cargo:rustc-env=MYCTX_WEB_WASM_PATH={}",
        stub_wasm.display()
    );
    println!("cargo:rustc-env=MYCTX_WEB_CSS_PATH={}", stub_css.display());
    Ok(())
}
