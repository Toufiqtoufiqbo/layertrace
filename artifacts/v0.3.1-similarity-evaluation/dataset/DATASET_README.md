# V0.3.1 Real-World Benign Dataset

This dataset is an evaluation-only set of **83 real open-source executable
binaries** (218,378,108 bytes) from **19 upstream projects**, stored outside
the repository at `D:\v031-corpus\samples` (downloads/extraction under
`D:\v031-corpus\downloads` and `D:\v031-corpus\extract`; nothing executable is
committed to Git or copied into `artifacts/`). No sample was executed during
collection or evaluation; the engine only reads bytes and parses headers.

## Sources and counts

| Source kind | Files | Provenance |
|---|---:|---|
| GitHub official release assets | 40 | 7 projects × 2 x86_64 versions (ripgrep, fd, bat, delta, zoxide, hyperfine, jq); PE/ELF/Mach-O where published (delta has no x86_64 Mach-O asset). Ripgrep and jq downloads verified against release SHA-256 sidecars / `sha256sum.txt`. |
| Debian official packages | 22 | deb.debian.org bookworm + bullseye `main/binary-amd64`; packages coreutils, grep, sed, gzip, tar, findutils, binutils-x86-64-linux-gnu. Every `.deb` SHA-256 verified against release `Packages.gz`. |
| Local installed open-source binaries | 16 | Existing Git for Windows 2.56.1(2) (`usr\bin` + `cmd\git.exe`; versions from `etc\package-versions.txt`) and WinLibs GCC 16.2.0 POSIX UCRT (`gcc`, binutils tools). No binaries downloaded from untrusted sources; no package installation was needed. |
| Controlled builds | 5 | One authored CC0-1.0 C source (`dataset/controlled/controlled_source.c`, SHA-256 `d82c5983...`) compiled with GCC 16.2.0 using flags `-O0 -g`, `-O2`, `-Os`, `-O2 -s`, `-O2 -fno-ident -Wl,--gc-sections`. |

Total formats: **PE 35, ELF 36, Mach-O 12**. Projects: ripgrep, fd, bat,
jq, delta, zoxide, hyperfine, coreutils, grep, sed, gzip, tar, findutils,
binutils, bash, gawk, gcc, git, controlled-build.

Extraction helper: official `7zr.exe` (7-Zip 26.04) downloaded to
`D:\v031-corpus\tools\7zr.exe`, SHA-256
`256feca8e274e5da655e2a284fabafd9f554365eb164862089dacd4e8276d282`, used
only to decompress `data.tar.xz` from Debian `.deb` archives; system `tar.exe`
extracted tar/zip archives; MinGW `ar.exe` extracted `.deb` ar containers.

## Splits (project-level, no leakage)

| Split | Files | Projects | Formats |
|---|---:|---|---|
| development | 34 | ripgrep, hyperfine, coreutils, sed, gzip, controlled-build | PE 14, ELF 16, Mach-O 4 |
| calibration | 22 | fd, zoxide, grep, tar, findutils, bash, gawk | PE 8, ELF 10, Mach-O 4 |
| test (held-out) | 27 | bat, jq, delta, binutils, gcc, git | PE 13, ELF 10, Mach-O 4 |

`ground-truth/split-leakage-audit.json` verifies: 83 unique SHA-256 hashes,
0 duplicate sample hashes, 0 projects crossing splits; all same-origin
projects are fully confined to one split. No weights or thresholds were
selected using the test split.

## Manifest fields

`dataset-manifest.json` contains for every sample: `sample_id`, `split`,
`project`, `origin_group`, `source_kind`, `source_version`,
`format_expected`, `architecture_expected`, `storage_relative_path`,
`sha256`, `size_bytes`, `license`, `license_url`, `license_evidence`,
`compiler_toolchain`, `build_flags`, `provenance_url`,
`source_archive_or_package_sha256`, `original_local_reference`, `notes`,
plus post-fingerprint fields (`parser_support_status`, `detected_format`,
`architecture`, `machine_type`, `bits`, `endianness`, `parser_notes`,
`diagnostic_codes`, `raw_fingerprint_sha256`,
`normalized_fingerprint_sha256`, `content_chunk_count`).

Records:

- `dataset-manifest.json` — enriched per-sample manifest.
- `dataset-fingerprints.json` — full fingerprint summary output.
- `provenance-records.json` — source URLs/local references and evidence.
- `license-records.json` — per-sample license/evidence records.
- `dataset-samples.sha256` — SHA-256 manifest by sample id and relative path.
- `dataset-summary.json` — counts by format/split/project/source kind.
- `controlled/controlled_source.c` — authored source for controlled builds.

## License summary

All files are from projects with clear open-source licenses: GPL-3.0-or-later
(28), Apache-2.0 OR MIT (18), MIT (16), Unlicense OR MIT (6), CC0-1.0 (5),
GPL-3.0-or-later with LGPL component/GNU docs notes (6 for binutils/sed),
GPL-2.0-only (1, Git), GPL-3.0-or-later WITH GCC-exception-3.1 (1, gcc).
Detailed per-sample entries and evidence (Debian copyright member hashes,
Git for Windows LICENSE/package metadata, GitHub license file URLs) are in
`license-records.json`. External binaries are kept only on local storage for
evaluation and are not redistributed in the repository. No malware, private
keys, credentials, or personal-path samples were included.

## Notes / constraints

- Two `findutils` Debian packages' machine-readable copyright file lists
  `Files: * License: GFDL-NIV-1.3+`; the record notes upstream program
  GPL-3.0-or-later and docs GFDL-1.3-or-later. `binutils-x86-64-linux-gnu`
  has no own copyright file; the record notes the Debian source package
  binutils license split (GPL programs / LGPL libraries / GFDL docs).
- Source versions and compiler toolchains are recorded from release tags,
  Debian package metadata, or installed package metadata; exact compiler
  version/flags for prebuilt releases are not declared by projects and are
  recorded as unknown rather than guessed.
