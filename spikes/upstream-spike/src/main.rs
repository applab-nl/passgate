// SPDX-License-Identifier: GPL-3.0-or-later
fn main() -> anyhow::Result<()> {
    let cfg = pass::auth::config::ClientConfig::new(std::env::temp_dir().join("passgate-spike"), "passgate")?;
    eprintln!("base dir: {}", cfg.base_dir.display());
    Ok(())
}
