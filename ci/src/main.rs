use std::{env, fs};

use anyhow::{Result, bail};

mod repository;
mod routing;

fn main() -> Result<()> {
    match env::args().nth(1).as_deref() {
        Some("plan") => {
            let filters = env::var("MATCHED_FILTERS")?;
            let matches = if filters.is_empty() {
                Default::default()
            } else {
                serde_json::from_str(&filters)?
            };
            let (run, full) = routing::plan(matches);
            println!("run={}", serde_json::to_string(&run)?);
            println!("full={full}");
        }
        Some("gate") => {
            let needs = serde_json::from_str(&env::var("NEEDS")?)?;
            let summary = if routing::verify(&needs)? {
                "Release bundle verified. Dispatch Release while this commit is current on main."
            } else {
                "Verification only. A release requires full main CI on an untagged version."
            };
            fs::write(env::var("GITHUB_STEP_SUMMARY")?, summary)?;
        }
        Some("characters") => repository::characters()?,
        Some("npm") => repository::npm()?,
        _ => bail!("Usage: myctx-ci <plan|gate|characters|npm>"),
    }
    Ok(())
}
