//! Independent ZIP structural validation.
//!
//! LayerTrace reads archives through `zip::ZipArchive` (never
//! `ZipStreamReader` or the `extract` helpers). `ZipArchive` trusts the central
//! directory, so a hostile archive can declare one name, size, compression
//! method, CRC or ZIP64 value centrally and something else in the local header
//! or data descriptor.
//!
//! This module is a small, fully bounds-checked parser of its own:
//! EOCD and ZIP64 EOCD, the central directory, local headers, ZIP64 extended
//! information and data descriptors. It reports disagreements as
//! [`ConsistencyIssue`]s; it never allocates based on untrusted sizes and never
//! panics on malformed input.

use std::collections::{BTreeMap, BTreeSet};

pub const LOCAL_SIGNATURE: &[u8; 4] = b"PK\x03\x04";
pub const CENTRAL_SIGNATURE: &[u8; 4] = b"PK\x01\x02";
pub const EOCD_SIGNATURE: &[u8; 4] = b"PK\x05\x06";
pub const ZIP64_EOCD_SIGNATURE: &[u8; 4] = b"PK\x06\x06";
pub const ZIP64_LOCATOR_SIGNATURE: &[u8; 4] = b"PK\x06\x07";
pub const DATA_DESCRIPTOR_SIGNATURE: u32 = 0x0807_4b50;

const LOCAL_HEADER_LEN: usize = 30;
const CENTRAL_HEADER_LEN: usize = 46;
const EOCD_LEN: usize = 22;
const ZIP64_EOCD_LOCATOR_LEN: usize = 20;
const ZIP64_EOCD_LEN: usize = 56;
const DATA_DESCRIPTOR_FLAG: u16 = 0x0008;
const ZIP64_EXTRA_ID: u16 = 0x0001;

/// One disagreement between independent views of the same ZIP metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsistencyIssue {
    pub field: &'static str,
    pub local: String,
    pub central: String,
}

fn issue(
    field: &'static str,
    local: impl Into<String>,
    central: impl Into<String>,
) -> ConsistencyErrorBuilder {
    ConsistencyErrorBuilder {
        field,
        local: local.into(),
        central: central.into(),
    }
}

/// Tiny builder so `issue(...)` reads like the final struct.
struct ConsistencyErrorBuilder {
    field: &'static str,
    local: String,
    central: String,
}

impl From<ConsistencyErrorBuilder> for ConsistencyIssue {
    fn from(builder: ConsistencyErrorBuilder) -> Self {
        Self {
            field: builder.field,
            local: builder.local,
            central: builder.central,
        }
    }
}

/// One central-directory entry as parsed independently.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CentralEntry {
    pub index: usize,
    pub name: Vec<u8>,
    pub flags: u16,
    pub compression: u16,
    pub crc32: u32,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    /// Absolute offset of the local header (archive prefix offset applied).
    pub local_header_offset: u64,
    pub disk_start: u16,
    pub zip64: bool,
}

/// Result of independently parsing the EOCD and central directory.
#[derive(Debug, Clone, Default)]
pub struct ArchiveStructure {
    pub entries: Vec<CentralEntry>,
    pub issues: Vec<ConsistencyIssue>,
    pub truncated: bool,
    pub zip64: bool,
    /// Bytes prepended before the archive (self-extracting stubs).
    pub archive_offset: u64,
    pub declared_entries: u64,
}

/// Local file header fields, with ZIP64 values resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalHeaderView {
    pub flags: u16,
    pub compression: u16,
    pub crc32: u32,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub name: Vec<u8>,
    pub header_start: u64,
    /// Offset of the entry data (right after name + extra).
    pub data_start: u64,
    pub uses_data_descriptor: bool,
    pub zip64_sizes: bool,
    pub issues: Vec<ConsistencyIssue>,
}

// ---------------------------------------------------------------- readers ---

fn read_u16(data: &[u8], offset: usize) -> Option<u16> {
    let raw = data.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([raw[0], raw[1]]))
}

fn read_u32(data: &[u8], offset: usize) -> Option<u32> {
    let raw = data.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

fn read_u64(data: &[u8], offset: usize) -> Option<u64> {
    let raw = data.get(offset..offset.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ]))
}

fn read_slice(data: &[u8], offset: usize, len: usize) -> Option<&[u8]> {
    data.get(offset..offset.checked_add(len)?)
}

fn read_width(data: &[u8], offset: usize, width: usize) -> Option<u64> {
    if width == 8 {
        read_u64(data, offset)
    } else {
        read_u32(data, offset).map(u64::from)
    }
}

fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

// ------------------------------------------------------ central directory ---

/// Locate the end-of-central-directory record, preferring one whose comment
/// length exactly reaches the end of the file.
fn find_eocd(data: &[u8]) -> Option<usize> {
    if data.len() < EOCD_LEN {
        return None;
    }
    let search_start = data.len().saturating_sub(EOCD_LEN + 65_535);
    let mut fallback = None;
    for candidate in (search_start..=data.len() - EOCD_LEN).rev() {
        if data.get(candidate..candidate + 4) != Some(EOCD_SIGNATURE.as_slice()) {
            continue;
        }
        let comment_len = read_u16(data, candidate + 20).unwrap_or(0) as usize;
        if candidate + EOCD_LEN + comment_len == data.len() {
            return Some(candidate);
        }
        if fallback.is_none() {
            fallback = Some(candidate);
        }
    }
    fallback
}

/// Parse the central directory independently of the ZIP library.
///
/// At most `max_entries` entries are parsed; the rest is reported as
/// truncated. All offsets are checked against the buffer length.
pub fn parse_central_directory(data: &[u8], max_entries: usize) -> ArchiveStructure {
    let mut structure = ArchiveStructure::default();
    let Some(eocd) = find_eocd(data) else {
        structure
            .issues
            .push(issue("end_of_central_directory", "missing", "required").into());
        return structure;
    };

    let mut total_entries = read_u16(data, eocd + 10).unwrap_or(0) as u64;
    let mut cd_size = read_u32(data, eocd + 12).unwrap_or(0) as u64;
    let mut cd_offset = read_u32(data, eocd + 16).unwrap_or(0) as u64;
    let comment_len = read_u16(data, eocd + 20).unwrap_or(0) as usize;
    if eocd + EOCD_LEN + comment_len != data.len() {
        structure.issues.push(
            issue(
                "eocd_comment_length",
                comment_len.to_string(),
                "reaches end of file",
            )
            .into(),
        );
    }

    // The central directory ends where the ZIP64 EOCD record (or the EOCD)
    // begins. This reference lets us derive the archive prefix offset, which is
    // how self-extracting archives are handled.
    let mut reference = eocd as u64;
    let needs_zip64 =
        total_entries == 0xFFFF || cd_size == u32::MAX as u64 || cd_offset == u32::MAX as u64;
    let locator = eocd
        .checked_sub(ZIP64_EOCD_LOCATOR_LEN)
        .filter(|offset| read_slice(data, *offset, 4) == Some(ZIP64_LOCATOR_SIGNATURE));

    if let Some(locator) = locator {
        let zip64_eocd_offset = read_u64(data, locator + 8).unwrap_or(0) as usize;
        if read_slice(data, zip64_eocd_offset, 4) == Some(ZIP64_EOCD_SIGNATURE) {
            structure.zip64 = true;
            let record_size = read_u64(data, zip64_eocd_offset + 4).unwrap_or(0);
            if record_size < 44 {
                structure
                    .issues
                    .push(issue("zip64_eocd_size", record_size.to_string(), "at least 44").into());
            }
            if let (Some(entries), Some(size), Some(offset)) = (
                read_u64(data, zip64_eocd_offset + 32),
                read_u64(data, zip64_eocd_offset + 40),
                read_u64(data, zip64_eocd_offset + 48),
            ) {
                total_entries = entries;
                cd_size = size;
                cd_offset = offset;
                reference = zip64_eocd_offset as u64;
            } else {
                structure.issues.push(
                    issue(
                        "zip64_eocd_truncated",
                        "short record",
                        ZIP64_EOCD_LEN.to_string(),
                    )
                    .into(),
                );
            }
            let disk = read_u32(data, zip64_eocd_offset + 16).unwrap_or(0);
            let cd_disk = read_u32(data, zip64_eocd_offset + 20).unwrap_or(0);
            if disk != 0 || cd_disk != 0 {
                structure.issues.push(
                    issue(
                        "multi_disk_archive",
                        format!("disk {disk}/{cd_disk}"),
                        "single disk",
                    )
                    .into(),
                );
            }
        } else {
            structure
                .issues
                .push(issue("zip64_eocd_unreadable", "bad signature", "PK\x06\x06").into());
        }
    } else if needs_zip64 {
        structure.issues.push(
            issue(
                "zip64_sentinel_without_locator",
                "0xFFFF/0xFFFFFFFF fields",
                "ZIP64 locator",
            )
            .into(),
        );
    }
    structure.declared_entries = total_entries;

    // archive_offset = actual central-directory end - declared size - offset.
    let computed = reference as i128 - cd_size as i128 - cd_offset as i128;
    let archive_offset = if computed < 0 {
        structure.issues.push(
            issue(
                "central_directory_offset_inconsistent",
                computed.to_string(),
                ">= 0",
            )
            .into(),
        );
        0
    } else {
        computed as u64
    };
    structure.archive_offset = archive_offset;

    let cd_start = cd_offset.saturating_add(archive_offset);
    let cd_end = cd_start.saturating_add(cd_size);
    if cd_end > data.len() as u64 {
        structure.issues.push(
            issue(
                "central_directory_out_of_bounds",
                cd_end.to_string(),
                data.len().to_string(),
            )
            .into(),
        );
    }

    let wanted = total_entries.min(max_entries as u64) as usize;
    if total_entries > max_entries as u64 {
        structure.truncated = true;
        structure.issues.push(
            issue(
                "entry_limit",
                total_entries.to_string(),
                max_entries.to_string(),
            )
            .into(),
        );
    }

    let mut cursor = usize::try_from(cd_start).unwrap_or(usize::MAX);
    for index in 0..wanted {
        if read_slice(data, cursor, 4) != Some(CENTRAL_SIGNATURE) {
            structure
                .issues
                .push(issue("central_entry_signature", "invalid", "PK\x01\x02").into());
            break;
        }
        let Some(name_len) = read_u16(data, cursor + 28) else {
            structure.issues.push(
                issue(
                    "central_entry_truncated",
                    "short header",
                    CENTRAL_HEADER_LEN.to_string(),
                )
                .into(),
            );
            break;
        };
        let name_len = name_len as usize;
        let extra_len = read_u16(data, cursor + 30).unwrap_or(0) as usize;
        let comment_len = read_u16(data, cursor + 32).unwrap_or(0) as usize;
        let Some(total) = CENTRAL_HEADER_LEN
            .checked_add(name_len)
            .and_then(|value| value.checked_add(extra_len))
            .and_then(|value| value.checked_add(comment_len))
        else {
            structure
                .issues
                .push(issue("central_entry_overflow", "length overflow", "bounded").into());
            break;
        };
        if read_slice(data, cursor, total).is_none() {
            structure
                .issues
                .push(issue("central_entry_truncated", total.to_string(), "within file").into());
            break;
        }

        let name = read_slice(data, cursor + CENTRAL_HEADER_LEN, name_len)
            .unwrap_or_default()
            .to_vec();
        let extra =
            read_slice(data, cursor + CENTRAL_HEADER_LEN + name_len, extra_len).unwrap_or_default();
        let flags = read_u16(data, cursor + 8).unwrap_or(0);
        let compression = read_u16(data, cursor + 10).unwrap_or(0);
        let crc32 = read_u32(data, cursor + 16).unwrap_or(0);
        let mut compressed_size = read_u32(data, cursor + 20).unwrap_or(0) as u64;
        let mut uncompressed_size = read_u32(data, cursor + 24).unwrap_or(0) as u64;
        let mut disk_start = read_u16(data, cursor + 34).unwrap_or(0);
        let mut local_header_offset = read_u32(data, cursor + 42).unwrap_or(0) as u64;

        let (values, mut entry_issues) = zip64_values(extra);
        let mut value_index = 0usize;
        let mut take = |sentinel: bool| -> Option<u64> {
            if !sentinel {
                return None;
            }
            let value = values.get(value_index).copied();
            value_index += 1;
            value
        };
        if uncompressed_size == u32::MAX as u64 {
            match take(true) {
                Some(value) => uncompressed_size = value,
                None => entry_issues.push(
                    issue(
                        "zip64_extra_missing_uncompressed_size",
                        "absent",
                        "required",
                    )
                    .into(),
                ),
            }
        }
        if compressed_size == u32::MAX as u64 {
            match take(true) {
                Some(value) => compressed_size = value,
                None => entry_issues.push(
                    issue("zip64_extra_missing_compressed_size", "absent", "required").into(),
                ),
            }
        }
        if local_header_offset == u32::MAX as u64 {
            match take(true) {
                Some(value) => local_header_offset = value,
                None => entry_issues
                    .push(issue("zip64_extra_missing_local_offset", "absent", "required").into()),
            }
        }
        if disk_start == 0xFFFF {
            match take(true) {
                Some(value) => disk_start = value.min(u16::MAX as u64) as u16,
                None => entry_issues
                    .push(issue("zip64_extra_missing_disk", "absent", "required").into()),
            }
        }
        if value_index < values.len() {
            entry_issues.push(
                issue(
                    "zip64_extra_ambiguous",
                    format!("{} unused values", values.len() - value_index),
                    "only sentinel fields",
                )
                .into(),
            );
        }
        if flags & 0x0001 != 0 {
            entry_issues.push(issue("encryption", "enabled", "unsupported by validator").into());
        }
        if flags & 0x0040 != 0 {
            entry_issues.push(issue("strong_encryption", "enabled", "unsupported").into());
        }
        if disk_start != 0 {
            entry_issues
                .push(issue("disk_start", disk_start.to_string(), "0 (single disk)").into());
        }

        structure.entries.push(CentralEntry {
            index,
            name,
            flags,
            compression,
            crc32,
            compressed_size,
            uncompressed_size,
            local_header_offset: local_header_offset.saturating_add(archive_offset),
            disk_start,
            zip64: structure.zip64
                || uncompressed_size > u32::MAX as u64
                || compressed_size > u32::MAX as u64,
        });
        structure.issues.extend(entry_issues);
        cursor = cursor.saturating_add(total);
    }

    // Duplicate and ambiguous metadata.
    let mut name_counts: BTreeMap<&[u8], usize> = BTreeMap::new();
    for entry in &structure.entries {
        *name_counts.entry(entry.name.as_slice()).or_insert(0) += 1;
    }
    for (name, count) in name_counts {
        if count > 1 {
            structure.issues.push(
                issue(
                    "duplicate_entry_name",
                    format!("{count} x {}", lossy(name)),
                    "unique names",
                )
                .into(),
            );
        }
    }
    let mut offsets = BTreeSet::new();
    for entry in &structure.entries {
        if !offsets.insert(entry.local_header_offset) {
            structure.issues.push(
                issue(
                    "duplicate_local_header_offset",
                    entry.local_header_offset.to_string(),
                    "unique offsets",
                )
                .into(),
            );
        }
    }

    if !structure.truncated {
        let consumed = (cursor as u64).saturating_sub(cd_start);
        if consumed != cd_size {
            structure.issues.push(
                issue(
                    "central_directory_size_mismatch",
                    consumed.to_string(),
                    cd_size.to_string(),
                )
                .into(),
            );
        }
    }

    structure
}

/// Collect the 8-byte values of the first ZIP64 extra field plus issues about
/// truncation, duplication and ambiguity.
fn zip64_values(extra: &[u8]) -> (Vec<u64>, Vec<ConsistencyIssue>) {
    let mut values = Vec::new();
    let mut issues = Vec::new();
    let mut cursor = 0usize;
    let mut seen = false;
    while cursor < extra.len() {
        if extra.len() - cursor < 4 {
            issues.push(
                issue(
                    "extra_field_truncated",
                    (extra.len() - cursor).to_string(),
                    "4",
                )
                .into(),
            );
            break;
        }
        let id = u16::from_le_bytes([extra[cursor], extra[cursor + 1]]);
        let len = u16::from_le_bytes([extra[cursor + 2], extra[cursor + 3]]) as usize;
        let Some(field) = read_slice(extra, cursor + 4, len) else {
            issues.push(
                issue(
                    "extra_field_truncated",
                    len.to_string(),
                    "within extra field",
                )
                .into(),
            );
            break;
        };
        if id == ZIP64_EXTRA_ID {
            if seen {
                issues.push(issue("zip64_extra_duplicate", "second field", "one field").into());
            }
            seen = true;
            if field.len() % 8 != 0 {
                issues.push(
                    issue(
                        "zip64_extra_length",
                        field.len().to_string(),
                        "multiple of 8",
                    )
                    .into(),
                );
            }
            for chunk in field.chunks_exact(8) {
                let mut raw = [0u8; 8];
                raw.copy_from_slice(chunk);
                values.push(u64::from_le_bytes(raw));
            }
        }
        cursor = cursor.saturating_add(4).saturating_add(len);
    }
    (values, issues)
}

// ------------------------------------------------------------ local header ---

/// Parse the local file header at `header_start` (bounds-checked).
pub fn read_local_header(data: &[u8], header_start: u64) -> Option<LocalHeaderView> {
    let start = usize::try_from(header_start).ok()?;
    let header = read_slice(data, start, LOCAL_HEADER_LEN)?;
    if header.get(0..4)? != LOCAL_SIGNATURE {
        return None;
    }
    let flags = read_u16(data, start + 6)?;
    let compression = read_u16(data, start + 8)?;
    let crc32 = read_u32(data, start + 14)?;
    let compressed_32 = read_u32(data, start + 18)?;
    let uncompressed_32 = read_u32(data, start + 22)?;
    let name_len = read_u16(data, start + 26)? as usize;
    let extra_len = read_u16(data, start + 28)? as usize;
    let name = read_slice(data, start + LOCAL_HEADER_LEN, name_len)?.to_vec();
    let extra = read_slice(data, start + LOCAL_HEADER_LEN + name_len, extra_len)?;
    let data_start = start
        .checked_add(LOCAL_HEADER_LEN)?
        .checked_add(name_len)?
        .checked_add(extra_len)? as u64;

    let mut issues = Vec::new();
    let mut compressed_size = compressed_32 as u64;
    let mut uncompressed_size = uncompressed_32 as u64;
    let zip64_sizes = compressed_32 == u32::MAX || uncompressed_32 == u32::MAX;
    if zip64_sizes {
        let (values, extra_issues) = zip64_values(extra);
        issues.extend(extra_issues);
        let mut value_index = 0usize;
        if uncompressed_32 == u32::MAX {
            match values.get(value_index) {
                Some(value) => {
                    uncompressed_size = *value;
                    value_index += 1;
                }
                None => issues.push(
                    issue(
                        "zip64_extra_missing_uncompressed_size",
                        "absent",
                        "required",
                    )
                    .into(),
                ),
            }
        }
        if compressed_32 == u32::MAX {
            match values.get(value_index) {
                Some(value) => {
                    compressed_size = *value;
                    value_index += 1;
                }
                None => issues.push(
                    issue("zip64_extra_missing_compressed_size", "absent", "required").into(),
                ),
            }
        }
        if value_index < values.len() {
            issues.push(
                issue(
                    "zip64_extra_ambiguous",
                    format!("{} unused values", values.len() - value_index),
                    "only sentinel fields",
                )
                .into(),
            );
        }
    }

    Some(LocalHeaderView {
        flags,
        compression,
        crc32,
        compressed_size,
        uncompressed_size,
        name,
        header_start,
        data_start,
        uses_data_descriptor: flags & DATA_DESCRIPTOR_FLAG != 0,
        zip64_sizes,
        issues,
    })
}

/// Compare the independently parsed central entry with the values exposed by
/// the ZIP library. Any issue here means two parsers disagree about the same
/// archive.
#[allow(clippy::too_many_arguments)]
pub fn compare_with_library_view(
    central: &CentralEntry,
    name: &[u8],
    compression: Option<u16>,
    crc32: u32,
    compressed_size: u64,
    uncompressed_size: u64,
    header_start: u64,
) -> Vec<ConsistencyIssue> {
    let mut issues = Vec::new();
    if central.name != name {
        issues.push(issue("central_name", lossy(&central.name), lossy(name)).into());
    }
    if let Some(compression) = compression {
        if central.compression != compression {
            issues.push(
                issue(
                    "central_compression_method",
                    central.compression.to_string(),
                    compression.to_string(),
                )
                .into(),
            );
        }
    }
    if central.crc32 != crc32 {
        issues.push(
            issue(
                "central_crc32",
                format!("{:08x}", central.crc32),
                format!("{crc32:08x}"),
            )
            .into(),
        );
    }
    if central.compressed_size != compressed_size {
        issues.push(
            issue(
                "central_compressed_size",
                central.compressed_size.to_string(),
                compressed_size.to_string(),
            )
            .into(),
        );
    }
    if central.uncompressed_size != uncompressed_size {
        issues.push(
            issue(
                "central_uncompressed_size",
                central.uncompressed_size.to_string(),
                uncompressed_size.to_string(),
            )
            .into(),
        );
    }
    if central.local_header_offset != header_start {
        issues.push(
            issue(
                "central_local_header_offset",
                central.local_header_offset.to_string(),
                header_start.to_string(),
            )
            .into(),
        );
    }
    issues
}

/// Validate a local header against its central entry, including the optional
/// data descriptor.
pub fn validate_entry(
    data: &[u8],
    central: &CentralEntry,
    local: &LocalHeaderView,
) -> Vec<ConsistencyIssue> {
    let mut issues = local.issues.clone();
    if local.name != central.name {
        issues.push(issue("name", lossy(&local.name), lossy(&central.name)).into());
    }
    if local.compression != central.compression {
        issues.push(
            issue(
                "compression_method",
                local.compression.to_string(),
                central.compression.to_string(),
            )
            .into(),
        );
    }
    if local.flags != central.flags {
        issues.push(
            issue(
                "flags",
                format!("0x{:04x}", local.flags),
                format!("0x{:04x}", central.flags),
            )
            .into(),
        );
    }
    if !local.uses_data_descriptor {
        if local.crc32 != central.crc32 {
            issues.push(
                issue(
                    "crc32",
                    format!("{:08x}", local.crc32),
                    format!("{:08x}", central.crc32),
                )
                .into(),
            );
        }
        if local.compressed_size != central.compressed_size {
            issues.push(
                issue(
                    "compressed_size",
                    local.compressed_size.to_string(),
                    central.compressed_size.to_string(),
                )
                .into(),
            );
        }
        if local.uncompressed_size != central.uncompressed_size {
            issues.push(
                issue(
                    "uncompressed_size",
                    local.uncompressed_size.to_string(),
                    central.uncompressed_size.to_string(),
                )
                .into(),
            );
        }
    }
    if central.flags & DATA_DESCRIPTOR_FLAG != 0 {
        issues.extend(validate_data_descriptor(data, central, local));
    } else if local.uses_data_descriptor {
        issues.push(
            issue(
                "data_descriptor_flag",
                "set in local header",
                "unset in central directory",
            )
            .into(),
        );
    }
    issues
}

/// Outcome of reading a data descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DescriptorParse {
    Truncated { available: usize },
    Parsed(DescriptorValues),
}

/// Values stored in a data descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DescriptorValues {
    pub has_signature: bool,
    pub crc32: u32,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
}

/// Parse a data descriptor at `offset`. The 4-byte signature is optional.
pub fn parse_data_descriptor(data: &[u8], offset: usize, width: usize) -> DescriptorParse {
    let body = 4 + width * 2;
    let available = data.len().saturating_sub(offset);
    if available < body {
        return DescriptorParse::Truncated { available };
    }
    let first = read_u32(data, offset).unwrap_or(0);
    let has_signature = first == DATA_DESCRIPTOR_SIGNATURE;
    let start = offset + if has_signature { 4 } else { 0 };
    if data.len().saturating_sub(start) < body {
        return DescriptorParse::Truncated { available };
    }
    let crc32 = read_u32(data, start).unwrap_or(0);
    let compressed_size = read_width(data, start + 4, width).unwrap_or(0);
    let uncompressed_size = read_width(data, start + 4 + width, width).unwrap_or(0);
    DescriptorParse::Parsed(DescriptorValues {
        has_signature,
        crc32,
        compressed_size,
        uncompressed_size,
    })
}

fn validate_data_descriptor(
    data: &[u8],
    central: &CentralEntry,
    local: &LocalHeaderView,
) -> Vec<ConsistencyIssue> {
    let mut issues = Vec::new();
    let Some(offset) = local.data_start.checked_add(central.compressed_size) else {
        issues.push(issue("data_descriptor_offset", "overflow", "within the file").into());
        return issues;
    };
    let offset = usize::try_from(offset).unwrap_or(usize::MAX);
    let width = if local.zip64_sizes
        || central.zip64
        || central.compressed_size > u32::MAX as u64
        || central.uncompressed_size > u32::MAX as u64
    {
        8
    } else {
        4
    };
    match parse_data_descriptor(data, offset, width) {
        DescriptorParse::Truncated { available } => issues.push(
            issue(
                "data_descriptor_truncated",
                available.to_string(),
                (4 + width * 2).to_string(),
            )
            .into(),
        ),
        DescriptorParse::Parsed(values) => {
            let matches = values.crc32 == central.crc32
                && values.compressed_size == central.compressed_size
                && values.uncompressed_size == central.uncompressed_size;
            if !matches && values.has_signature {
                // The first word could be a CRC that happens to equal the
                // signature. Try the signature-less interpretation.
                if let DescriptorParse::Parsed(alternative) =
                    parse_data_descriptor(data, offset + 4, width)
                {
                    let alternative_matches = alternative.crc32 == central.crc32
                        && alternative.compressed_size == central.compressed_size
                        && alternative.uncompressed_size == central.uncompressed_size;
                    if alternative_matches {
                        issues.push(
                            issue(
                                "data_descriptor_signature_ambiguous",
                                "0x08074b50 interpreted as signature",
                                "could be the CRC value",
                            )
                            .into(),
                        );
                        return issues;
                    }
                }
            }
            if values.crc32 != central.crc32 {
                issues.push(
                    issue(
                        "data_descriptor_crc32",
                        format!("{:08x}", values.crc32),
                        format!("{:08x}", central.crc32),
                    )
                    .into(),
                );
            }
            if values.compressed_size != central.compressed_size {
                issues.push(
                    issue(
                        "data_descriptor_compressed_size",
                        values.compressed_size.to_string(),
                        central.compressed_size.to_string(),
                    )
                    .into(),
                );
            }
            if values.uncompressed_size != central.uncompressed_size {
                issues.push(
                    issue(
                        "data_descriptor_uncompressed_size",
                        values.uncompressed_size.to_string(),
                        central.uncompressed_size.to_string(),
                    )
                    .into(),
                );
            }
        }
    }
    issues
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local_header(
        flags: u16,
        compression: u16,
        crc: u32,
        sizes: (u32, u32),
        name: &[u8],
    ) -> Vec<u8> {
        let mut header = Vec::new();
        header.extend_from_slice(LOCAL_SIGNATURE);
        header.extend_from_slice(&20u16.to_le_bytes());
        header.extend_from_slice(&flags.to_le_bytes());
        header.extend_from_slice(&compression.to_le_bytes());
        header.extend_from_slice(&0u16.to_le_bytes());
        header.extend_from_slice(&0u16.to_le_bytes());
        header.extend_from_slice(&crc.to_le_bytes());
        header.extend_from_slice(&sizes.0.to_le_bytes());
        header.extend_from_slice(&sizes.1.to_le_bytes());
        header.extend_from_slice(&(name.len() as u16).to_le_bytes());
        header.extend_from_slice(&0u16.to_le_bytes());
        header.extend_from_slice(name);
        header
    }

    fn central_entry(name: &[u8], crc: u32, sizes: (u64, u64), offset: u64) -> CentralEntry {
        CentralEntry {
            index: 0,
            name: name.to_vec(),
            flags: 0,
            compression: 8,
            crc32: crc,
            compressed_size: sizes.0,
            uncompressed_size: sizes.1,
            local_header_offset: offset,
            disk_start: 0,
            zip64: false,
        }
    }

    #[test]
    fn local_header_fields_are_parsed() {
        let data = local_header(0, 8, 0xAABB, (10, 20), b"a.txt");
        let view = read_local_header(&data, 0).unwrap();
        assert_eq!(view.name, b"a.txt");
        assert_eq!(view.compressed_size, 10);
        assert_eq!(view.uncompressed_size, 20);
        assert_eq!(view.crc32, 0xAABB);
        assert_eq!(view.data_start, 35);
        assert!(view.issues.is_empty());
    }

    #[test]
    fn local_zip64_sentinels_are_resolved() {
        let mut data = local_header(0, 8, 0, (u32::MAX, u32::MAX), b"a.txt");
        // Append a ZIP64 extra field: id 1, len 16, uncompressed then compressed.
        data.extend_from_slice(&1u16.to_le_bytes());
        data.extend_from_slice(&16u16.to_le_bytes());
        data.extend_from_slice(&5u64.to_le_bytes()); // uncompressed
        data.extend_from_slice(&6u64.to_le_bytes()); // compressed
        // Fix name/extra lengths.
        data[26..28].copy_from_slice(&5u16.to_le_bytes());
        data[28..30].copy_from_slice(&20u16.to_le_bytes());
        let view = read_local_header(&data, 0).unwrap();
        assert!(view.zip64_sizes);
        assert_eq!(view.uncompressed_size, 5);
        assert_eq!(view.compressed_size, 6);
        assert!(view.issues.is_empty(), "{:?}", view.issues);
    }

    #[test]
    fn truncated_zip64_extra_is_reported() {
        let mut data = local_header(0, 8, 0, (u32::MAX, u32::MAX), b"a.txt");
        data.extend_from_slice(&1u16.to_le_bytes());
        data.extend_from_slice(&8u16.to_le_bytes());
        data.extend_from_slice(&5u64.to_le_bytes()); // only uncompressed
        data[26..28].copy_from_slice(&5u16.to_le_bytes());
        data[28..30].copy_from_slice(&12u16.to_le_bytes());
        let view = read_local_header(&data, 0).unwrap();
        assert_eq!(view.uncompressed_size, 5);
        assert!(
            view.issues
                .iter()
                .any(|issue| issue.field == "zip64_extra_missing_compressed_size")
        );
    }

    #[test]
    fn every_local_field_can_be_reported() {
        let data = local_header(0, 8, 0xAABB, (10, 20), b"a.txt");
        let local = read_local_header(&data, 0).unwrap();
        let central = CentralEntry {
            compression: 0,
            flags: 1,
            ..central_entry(b"b.txt", 0xCCDD, (11, 21), 0)
        };
        let issues = validate_entry(&data, &central, &local);
        let fields: Vec<&str> = issues.iter().map(|issue| issue.field).collect();
        assert_eq!(
            fields,
            [
                "name",
                "compression_method",
                "flags",
                "crc32",
                "compressed_size",
                "uncompressed_size"
            ]
        );
    }

    #[test]
    fn library_view_mismatches_are_reported() {
        let central = central_entry(b"a.txt", 1, (2, 3), 4);
        assert!(compare_with_library_view(&central, b"a.txt", Some(8), 1, 2, 3, 4).is_empty());
        let issues = compare_with_library_view(&central, b"b.txt", Some(0), 9, 8, 7, 6);
        let fields: Vec<&str> = issues.iter().map(|issue| issue.field).collect();
        assert_eq!(
            fields,
            [
                "central_name",
                "central_compression_method",
                "central_crc32",
                "central_compressed_size",
                "central_uncompressed_size",
                "central_local_header_offset"
            ]
        );
    }

    #[test]
    fn data_descriptor_with_and_without_signature() {
        let mut data = Vec::new();
        data.extend_from_slice(&DATA_DESCRIPTOR_SIGNATURE.to_le_bytes());
        data.extend_from_slice(&0x1122_3344u32.to_le_bytes());
        data.extend_from_slice(&100u32.to_le_bytes());
        data.extend_from_slice(&200u32.to_le_bytes());
        match parse_data_descriptor(&data, 0, 4) {
            DescriptorParse::Parsed(values) => {
                assert!(values.has_signature);
                assert_eq!(values.crc32, 0x1122_3344);
                assert_eq!(values.compressed_size, 100);
                assert_eq!(values.uncompressed_size, 200);
            }
            other => panic!("{other:?}"),
        }

        let without = &data[4..];
        match parse_data_descriptor(without, 0, 4) {
            DescriptorParse::Parsed(values) => {
                assert!(!values.has_signature);
                assert_eq!(values.crc32, 0x1122_3344);
            }
            other => panic!("{other:?}"),
        }

        assert!(matches!(
            parse_data_descriptor(&data[..8], 0, 4),
            DescriptorParse::Truncated { .. }
        ));
    }

    #[test]
    fn data_descriptor_mismatches_are_reported() {
        let mut file = local_header(0x0008, 8, 0, (0, 0), b"a.txt");
        file.extend_from_slice(b"payload!");
        let descriptor_at = file.len();
        file.extend_from_slice(&DATA_DESCRIPTOR_SIGNATURE.to_le_bytes());
        file.extend_from_slice(&0xAAAAu32.to_le_bytes());
        file.extend_from_slice(&8u32.to_le_bytes());
        file.extend_from_slice(&8u32.to_le_bytes());

        let local = read_local_header(&file, 0).unwrap();
        let central = CentralEntry {
            flags: 0x0008,
            compressed_size: 8,
            uncompressed_size: 8,
            crc32: 0xAAAA,
            ..central_entry(b"a.txt", 0xAAAA, (8, 8), 0)
        };
        assert!(validate_entry(&file, &central, &local).is_empty());

        let wrong = CentralEntry {
            crc32: 0xBBBB,
            compressed_size: 9,
            uncompressed_size: 10,
            ..central.clone()
        };
        let fields: Vec<&str> = validate_entry(&file, &wrong, &local)
            .iter()
            .map(|issue| issue.field)
            .collect();
        assert!(fields.contains(&"data_descriptor_crc32"));
        assert!(fields.contains(&"data_descriptor_compressed_size"));
        assert!(fields.contains(&"data_descriptor_uncompressed_size"));

        // Truncate the descriptor.
        let truncated = &file[..descriptor_at + 6];
        let local = read_local_header(truncated, 0).unwrap();
        assert!(
            validate_entry(truncated, &central, &local)
                .iter()
                .any(|issue| issue.field == "data_descriptor_truncated")
        );
    }

    #[test]
    fn truncated_or_wrong_signature_local_header_is_none() {
        assert!(read_local_header(b"PK\x03", 0).is_none());
        assert!(read_local_header(b"PK\x01\x02", 0).is_none());
        assert!(read_local_header(&local_header(0, 8, 0, (0, 0), b"x"), u64::MAX).is_none());
    }

    #[test]
    fn central_parser_rejects_garbage() {
        let structure = parse_central_directory(b"not a zip", 16);
        assert!(structure.entries.is_empty());
        assert!(!structure.issues.is_empty());

        let structure = parse_central_directory(b"", 16);
        assert!(structure.entries.is_empty());
        assert!(!structure.issues.is_empty());
    }
}
