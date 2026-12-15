use std::path::{Path, PathBuf};

use layertrace_core::{AnalysisLimits, Diagnostic};
use walkdir::WalkDir;

use crate::model::InputKind;

/// Files selected for analysis, plus what was skipped and why.
#[derive(Debug, Default)]
pub struct CollectedInput {
    pub files: Vec<PathBuf>,
    pub seen: u64,
    pub skipped: u64,
    pub diagnostics: Vec<Diagnostic>,
}

/// Enumerate the input without following symbolic links.
///
/// Directory traversal is sorted by filename so layer numbering and evidence
/// ordering are reproducible. Symbolic links are never followed: they could
/// escape the scanned subtree or form loops.
pub fn collect_input(input: &Path, kind: InputKind, limits: &AnalysisLimits) -> CollectedInput {
    match kind {
        InputKind::File => CollectedInput {
            files: vec![input.to_path_buf()],
            seen: 1,
            skipped: 0,
            diagnostics: Vec::new(),
        },
        InputKind::Directory => collect_directory(input, limits),
    }
}

fn collect_directory(input: &Path, limits: &AnalysisLimits) -> CollectedInput {
    let mut collected = CollectedInput::default();
    for entry in WalkDir::new(input)
        .follow_links(false)
        .sort_by_file_name()
        .into_iter()
    {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                collected.diagnostics.push(Diagnostic::warning(
                    "INPUT_WALK_ERROR",
                    format!("could not read directory entry: {error}"),
                ));
                collected.skipped += 1;
                continue;
            }
        };
        if entry.depth() == 0 {
            continue;
        }
        let file_type = entry.file_type();
        if file_type.is_symlink() {
            collected.diagnostics.push(Diagnostic::info(
                "SYMLINK_SKIPPED",
                format!("symbolic link not followed: {}", entry.path().display()),
            ));
            collected.skipped += 1;
            continue;
        }
        if !file_type.is_file() {
            continue;
        }
        collected.seen += 1;
        if collected.files.len() as u64 >= limits.max_files_per_scan {
            if !collected
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "LIMIT_FILES_PER_SCAN")
            {
                collected.diagnostics.push(Diagnostic::warning(
                    "LIMIT_FILES_PER_SCAN",
                    format!(
                        "directory contains more than {} files; only the first {} were scanned",
                        limits.max_files_per_scan, limits.max_files_per_scan
                    ),
                ));
            }
            continue;
        }
        collected.files.push(entry.into_path());
    }
    collected
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn file_input_is_returned_as_is() {
        let collected = collect_input(
            Path::new("some/file.bin"),
            InputKind::File,
            &AnalysisLimits::default(),
        );
        assert_eq!(collected.files, vec![PathBuf::from("some/file.bin")]);
        assert_eq!(collected.seen, 1);
    }

    #[test]
    fn directory_scan_is_sorted_and_bounded() {
        let directory = tempfile::tempdir().unwrap();
        for name in ["b.txt", "a.txt", "c.txt"] {
            fs::write(directory.path().join(name), b"x").unwrap();
        }
        fs::create_dir(directory.path().join("sub")).unwrap();
        fs::write(directory.path().join("sub/d.txt"), b"x").unwrap();

        let limits = AnalysisLimits {
            max_files_per_scan: 10,
            ..AnalysisLimits::default()
        };
        let collected = collect_input(directory.path(), InputKind::Directory, &limits);
        let names: Vec<String> = collected
            .files
            .iter()
            .map(|path| {
                path.strip_prefix(directory.path())
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect();
        assert_eq!(names, ["a.txt", "b.txt", "c.txt", "sub/d.txt"]);

        let limits = AnalysisLimits {
            max_files_per_scan: 2,
            ..AnalysisLimits::default()
        };
        let collected = collect_input(directory.path(), InputKind::Directory, &limits);
        assert_eq!(collected.files.len(), 2);
        assert_eq!(collected.seen, 4, "seen counts every regular file");
        assert_eq!(collected.skipped, 0);
        assert!(
            collected
                .diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "LIMIT_FILES_PER_SCAN")
        );
    }
}
