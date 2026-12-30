//! Standard paths for local Aster commands.
use std::{
    ffi::OsStr,
    path::{Path, PathBuf},
};

/// Explicit user or system layout. Effective UID never selects the layout.
#[derive(Clone, Copy, Debug, Default)]
pub struct Paths {
    system: bool,
}

impl Paths {
    pub const fn new(system: bool) -> Self {
        Self { system }
    }

    pub fn config_file(self) -> Result<PathBuf, String> {
        if self.system {
            return Ok("/etc/aster/agent.json".into());
        }
        Ok(xdg_root("XDG_CONFIG_HOME", ".config")?.join("aster/agent.json"))
    }

    pub fn peers_directory(self) -> Result<PathBuf, String> {
        Ok(self.config_file()?.with_file_name("peers.d"))
    }

    pub fn data_directory(self) -> Result<PathBuf, String> {
        if self.system {
            return Ok("/var/lib/aster".into());
        }
        Ok(xdg_root("XDG_DATA_HOME", ".local/share")?.join("aster"))
    }

    pub fn keys_directory(self) -> Result<PathBuf, String> {
        Ok(self.data_directory()?.join("keys"))
    }
    pub fn identity_file(self) -> Result<PathBuf, String> {
        Ok(self.keys_directory()?.join("identity.key"))
    }
    pub fn token_file(self) -> Result<PathBuf, String> {
        Ok(self.keys_directory()?.join("api-token"))
    }
    pub fn node_directory(self) -> Result<PathBuf, String> {
        Ok(self.data_directory()?.join("node"))
    }
    pub fn client_directory(self) -> Result<PathBuf, String> {
        Ok(self.data_directory()?.join("asterctl"))
    }
    pub fn mission_directory(self, name: &str) -> Result<PathBuf, String> {
        validate_mission_name(name)?;
        Ok(self.data_directory()?.join("missions").join(name))
    }
}

pub fn validate_mission_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || Path::new(name).file_name() != Some(OsStr::new(name))
        || name.contains(std::path::MAIN_SEPARATOR)
    {
        return Err("mission name must be one nonempty path component".into());
    }
    Ok(())
}

fn xdg_root(variable: &str, fallback: &str) -> Result<PathBuf, String> {
    resolve_root(
        std::env::var_os(variable).as_deref(),
        std::env::var_os("HOME").as_deref(),
        fallback,
    )
}

fn resolve_root(
    xdg: Option<&OsStr>,
    home: Option<&OsStr>,
    fallback: &str,
) -> Result<PathBuf, String> {
    if let Some(value) = xdg.filter(|value| Path::new(value).is_absolute()) {
        return Ok(value.into());
    }
    home.filter(|value| !value.is_empty())
        .map(|value| Path::new(value).join(fallback))
        .ok_or_else(|| "set an absolute XDG root or HOME to locate Aster files".into())
}

#[cfg(test)]
#[path = "tests/paths.rs"]
mod tests;
