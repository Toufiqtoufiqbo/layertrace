use std::fs;
use std::io;
use std::path::Path;
use std::time::UNIX_EPOCH;

/// Filesystem metadata captured for a root artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileMetadata {
    pub size: u64,
    pub modified_unix: Option<u64>,
    pub readonly: bool,
}

impl FileMetadata {
    /// Read metadata without following symbolic links.
    pub fn from_path(path: &Path) -> io::Result<Self> {
        let metadata = fs::symlink_metadata(path)?;
        let modified_unix = metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map(|duration| duration.as_secs());
        Ok(Self {
            size: metadata.len(),
            modified_unix,
            readonly: metadata.permissions().readonly(),
        })
    }
}
