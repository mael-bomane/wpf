use std::{
    fs,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

const ORG: &str = "wpf";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// Path to the SQLite database.
    pub db_path: PathBuf,
    /// Cgroup path to attach the connect4/connect6 enforcer to.
    /// Defaults to the unified v2 root so every process inherits enforcement.
    pub cgroup_path: PathBuf,
    /// Refresh interval for the TUI (ms). Rendering is coalesced to this tick.
    pub tick_ms: u64,
    /// Maximum in-memory connection rows kept for the live view.
    pub live_capacity: usize,
    /// Enable reverse-DNS enrichment.
    pub dns_enabled: bool,
    /// Theme override — accent colour index (0..=15).
    pub theme_accent: u8,
}

impl Default for Config {
    fn default() -> Self {
        let data_dir = data_dir_default();
        Self {
            db_path: data_dir.join("wpf.db"),
            cgroup_path: PathBuf::from("/sys/fs/cgroup"),
            tick_ms: 250,
            live_capacity: 4096,
            dns_enabled: true,
            theme_accent: 4, // blue
        }
    }
}

pub fn data_dir_default() -> PathBuf {
    dirs::data_dir()
        .unwrap_or_else(|| PathBuf::from("/var/lib"))
        .join(ORG)
}

pub fn config_path_default() -> PathBuf {
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("/etc"))
        .join(ORG)
        .join("config.toml")
}

impl Config {
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let path = path.map(Path::to_path_buf).unwrap_or_else(config_path_default);
        match fs::read_to_string(&path) {
            Ok(s) => toml_like::from_str(&s).map_err(|e| Error::Config(e.to_string())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
        }
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        if let Some(p) = self.db_path.parent() {
            fs::create_dir_all(p)?;
        }
        Ok(())
    }

    pub fn save(&self, path: Option<&Path>) -> Result<()> {
        let path = path.map(Path::to_path_buf).unwrap_or_else(config_path_default);
        if let Some(p) = path.parent() {
            fs::create_dir_all(p)?;
        }
        let s = toml_like::to_string(self).map_err(|e| Error::Config(e.to_string()))?;
        fs::write(path, s)?;
        Ok(())
    }

    // CLI overrides.
    pub fn override_db(&mut self, p: Option<PathBuf>) {
        if let Some(p) = p {
            self.db_path = p;
        }
    }
}

/// Tiny "TOML-ish" implementation — avoids a dep on `toml` for such a small
/// schema. Keys are `snake_case = "value"` one per line, `#` comments.
mod toml_like {
    use std::fmt::Write;

    use super::{Config, PathBuf};

    pub fn from_str(s: &str) -> std::result::Result<Config, String> {
        let mut cfg = Config::default();
        for (i, line) in s.lines().enumerate() {
            let line = line.split('#').next().unwrap().trim();
            if line.is_empty() {
                continue;
            }
            let (k, v) = line.split_once('=').ok_or_else(|| format!("line {}: missing '='", i + 1))?;
            let k = k.trim();
            let v = v.trim().trim_matches('"').trim();
            match k {
                "db_path" => cfg.db_path = PathBuf::from(v),
                "cgroup_path" => cfg.cgroup_path = PathBuf::from(v),
                "tick_ms" => cfg.tick_ms = v.parse().map_err(|e: std::num::ParseIntError| e.to_string())?,
                "live_capacity" => cfg.live_capacity = v.parse().map_err(|e: std::num::ParseIntError| e.to_string())?,
                "dns_enabled" => cfg.dns_enabled = matches!(v, "true" | "1" | "yes"),
                "theme_accent" => cfg.theme_accent = v.parse().map_err(|e: std::num::ParseIntError| e.to_string())?,
                _ => {} // forward-compat: ignore unknowns
            }
        }
        Ok(cfg)
    }

    pub fn to_string(cfg: &Config) -> std::result::Result<String, String> {
        let mut out = String::new();
        writeln!(&mut out, "# wpf config").ok();
        writeln!(&mut out, "db_path       = \"{}\"", cfg.db_path.display()).ok();
        writeln!(&mut out, "cgroup_path   = \"{}\"", cfg.cgroup_path.display()).ok();
        writeln!(&mut out, "tick_ms       = {}", cfg.tick_ms).ok();
        writeln!(&mut out, "live_capacity = {}", cfg.live_capacity).ok();
        writeln!(&mut out, "dns_enabled   = {}", cfg.dns_enabled).ok();
        writeln!(&mut out, "theme_accent  = {}", cfg.theme_accent).ok();
        Ok(out)
    }
}
