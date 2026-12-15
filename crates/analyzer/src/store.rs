use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use layertrace_core::sha256_hex;
use layertrace_layer_engine::{
    ArtifactSink, ArtifactStoreError, ArtifactStoreStats, StoredArtifact,
};

/// Content-addressed artifact store backed by the case directory.
///
/// Artifacts are named only by their SHA-256 digest, never by an archive entry
/// name, which structurally prevents path traversal. Writes go through a
/// temporary file followed by a rename so a crash cannot leave a half-written
/// artifact under a valid digest name.
#[derive(Debug)]
pub struct DiskArtifactSink {
    artifacts_dir: PathBuf,
    total_bytes: u64,
    unique_artifacts: u64,
    duplicates: u64,
    max_total: u64,
    max_single: u64,
}

impl DiskArtifactSink {
    pub fn new(
        artifacts_dir: impl Into<PathBuf>,
        max_total: u64,
        max_single: u64,
    ) -> std::io::Result<Self> {
        let artifacts_dir = artifacts_dir.into();
        fs::create_dir_all(&artifacts_dir)?;
        Ok(Self {
            artifacts_dir,
            total_bytes: 0,
            unique_artifacts: 0,
            duplicates: 0,
            max_total,
            max_single,
        })
    }

    pub fn artifacts_dir(&self) -> &Path {
        &self.artifacts_dir
    }
}

impl ArtifactSink for DiskArtifactSink {
    fn store(&mut self, bytes: &[u8]) -> Result<StoredArtifact, ArtifactStoreError> {
        let size = bytes.len() as u64;
        if size > self.max_single {
            return Err(ArtifactStoreError::TooLarge {
                size,
                limit: self.max_single,
            });
        }
        let sha256 = sha256_hex(bytes);
        let final_path = self.artifacts_dir.join(&sha256);
        if final_path.is_file() {
            self.duplicates += 1;
            return Ok(StoredArtifact { sha256, size });
        }
        let new_total = self.total_bytes.saturating_add(size);
        if new_total > self.max_total {
            return Err(ArtifactStoreError::BudgetExceeded {
                requested: size,
                limit: self.max_total,
            });
        }

        // Exclusive random temp file: a predictable name in the artifact
        // directory could be pre-created as a symlink by a local attacker.
        let mut temp = tempfile::Builder::new()
            .prefix(".tmp-")
            .tempfile_in(&self.artifacts_dir)?;
        temp.write_all(bytes)?;
        temp.flush()?;
        temp.persist(&final_path).map_err(|error| error.error)?;
        self.total_bytes = new_total;
        self.unique_artifacts += 1;
        Ok(StoredArtifact { sha256, size })
    }

    fn contains(&self, sha256: &str) -> bool {
        self.artifacts_dir.join(sha256).is_file()
    }

    fn stats(&self) -> ArtifactStoreStats {
        ArtifactStoreStats {
            unique_artifacts: self.unique_artifacts,
            total_bytes: self.total_bytes,
            duplicates: self.duplicates,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stores_content_addressed_and_deduplicates() {
        let directory = tempfile::tempdir().unwrap();
        let mut sink =
            DiskArtifactSink::new(directory.path().join("artifacts"), 1024, 1024).unwrap();
        let first = sink.store(b"hello").unwrap();
        let second = sink.store(b"hello").unwrap();
        assert_eq!(first.sha256, second.sha256);
        assert_eq!(first.sha256, sha256_hex(b"hello"));
        assert!(sink.contains(&first.sha256));
        assert_eq!(sink.stats().unique_artifacts, 1);
        assert_eq!(sink.stats().duplicates, 1);
        assert_eq!(sink.stats().total_bytes, 5);
        let stored = fs::read(sink.artifacts_dir().join(&first.sha256)).unwrap();
        assert_eq!(stored, b"hello");
        // No temporary files left behind.
        let leftovers: Vec<_> = fs::read_dir(sink.artifacts_dir())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().starts_with(".tmp-"))
            .collect();
        assert!(leftovers.is_empty());
    }

    #[test]
    fn enforces_limits() {
        let directory = tempfile::tempdir().unwrap();
        let mut sink = DiskArtifactSink::new(directory.path().join("artifacts"), 8, 8).unwrap();
        assert!(matches!(
            sink.store(&[0u8; 9]),
            Err(ArtifactStoreError::TooLarge { .. })
        ));
        sink.store(b"12345").unwrap();
        assert!(matches!(
            sink.store(b"1234"),
            Err(ArtifactStoreError::BudgetExceeded { .. })
        ));
        assert_eq!(sink.stats().total_bytes, 5);
    }
}
