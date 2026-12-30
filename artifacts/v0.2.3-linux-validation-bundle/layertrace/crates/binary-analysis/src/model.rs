use std::collections::BTreeMap;

use layertrace_core::{Confidence, Diagnostic};
use serde::{Deserialize, Serialize};

use crate::strings::StringsReport;

/// Executable format recognized in an artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BinaryFormat {
    Pe,
    Elf,
    MachO,
    None,
}

/// Complete static analysis of one artifact.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BinaryAnalysis {
    pub artifact_sha256: String,
    pub format: BinaryFormat,
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pe: Option<PeInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elf: Option<ElfInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macho: Option<MachOInfo>,
    pub sections: Vec<SectionInfo>,
    pub imports: Vec<ImportLibrary>,
    pub exports: Vec<ExportSymbol>,
    pub strings: StringsReport,
    pub indicators: Vec<Indicator>,
    pub diagnostics: Vec<Diagnostic>,
}

impl BinaryAnalysis {
    pub fn new(artifact_sha256: String) -> Self {
        Self {
            artifact_sha256,
            format: BinaryFormat::None,
            summary: String::new(),
            pe: None,
            elf: None,
            macho: None,
            sections: Vec::new(),
            imports: Vec::new(),
            exports: Vec::new(),
            strings: StringsReport::default(),
            indicators: Vec::new(),
            diagnostics: Vec::new(),
        }
    }

    /// Fill `summary` from the parsed structures when a parser did not.
    pub fn finish_summary(&mut self) {
        if !self.summary.is_empty() {
            return;
        }
        let imported_functions: usize = self
            .imports
            .iter()
            .map(|library| library.functions.len())
            .sum();
        self.summary = match self.format {
            BinaryFormat::Pe => match &self.pe {
                Some(pe) => format!(
                    "{} ({}) with {} sections, {} imported libraries ({} functions), {} exports",
                    if pe.is_64_bit { "PE32+" } else { "PE32" },
                    pe.machine_name,
                    self.sections.len(),
                    self.imports.len(),
                    imported_functions,
                    self.exports.len()
                ),
                None => "PE header could not be parsed".into(),
            },
            BinaryFormat::Elf => match &self.elf {
                Some(elf) => format!(
                    "{} {} {} with {} sections, {} needed libraries, {} exports",
                    elf.class,
                    elf.type_name,
                    elf.machine_name,
                    self.sections.len(),
                    elf.needed_libraries.len(),
                    self.exports.len()
                ),
                None => "ELF header could not be parsed".into(),
            },
            BinaryFormat::MachO => match &self.macho {
                Some(macho) => format!(
                    "Mach-O {} {} with {} sections, {} linked libraries",
                    macho.file_type_name,
                    macho.cpu_name,
                    self.sections.len(),
                    macho.dylibs.len()
                ),
                None => "Mach-O header could not be parsed".into(),
            },
            BinaryFormat::None => "no executable format recognized".into(),
        };
    }
}

/// PE-specific header information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeInfo {
    pub machine: u16,
    pub machine_name: String,
    pub is_64_bit: bool,
    pub timestamp: u32,
    pub characteristics: u16,
    pub characteristic_flags: Vec<String>,
    pub subsystem: u16,
    pub subsystem_name: String,
    pub dll_characteristics: u16,
    pub entry_point_rva: u32,
    pub image_base: u64,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub number_of_sections: u16,
    pub number_of_rva_and_sizes: u32,
    pub data_directories: Vec<DataDirectory>,
    pub overlay_size: u64,
    pub is_dll: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub export_module: Option<String>,
}

/// One PE data directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataDirectory {
    pub index: u32,
    pub name: String,
    pub virtual_address: u32,
    pub size: u32,
}

/// ELF-specific header information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElfInfo {
    pub class: String,
    pub endianness: String,
    pub os_abi: String,
    pub e_type: u16,
    pub type_name: String,
    pub machine: u16,
    pub machine_name: String,
    pub entry_point: u64,
    pub program_header_count: u16,
    pub section_header_count: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interpreter: Option<String>,
    pub needed_libraries: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub soname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runpath: Option<String>,
}

/// Mach-O-specific header information.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MachOInfo {
    pub is_64_bit: bool,
    pub endianness: String,
    pub cpu_type: u32,
    pub cpu_name: String,
    pub file_type: u32,
    pub file_type_name: String,
    pub number_of_commands: u32,
    pub flags: u32,
    pub fat_architectures: Vec<FatArch>,
    pub dylibs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_point: Option<u64>,
    pub encrypted: bool,
}

/// One architecture inside a Mach-O universal binary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FatArch {
    pub cpu_type: u32,
    pub cpu_name: String,
    pub offset: u64,
    pub size: u64,
}

/// Common section description across formats.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SectionInfo {
    pub name: String,
    pub virtual_address: u64,
    pub virtual_size: u64,
    pub file_offset: u64,
    pub file_size: u64,
    pub entropy: f64,
    pub executable: bool,
    pub writable: bool,
    pub readable: bool,
}

/// Imported library and (optionally) its imported function names.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ImportLibrary {
    pub library: String,
    pub functions: Vec<String>,
    pub truncated: bool,
}

/// One exported symbol.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportSymbol {
    pub name: String,
    pub ordinal: u32,
    /// RVA for PE, virtual address for ELF/Mach-O.
    pub address: u64,
}

/// A heuristic signal. The confidence says how strongly it is supported;
/// indicators are never presented as proof.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Indicator {
    pub code: String,
    pub description: String,
    pub confidence: Confidence,
}

/// Convenience alias for ordered string counters.
pub type CategoryCounts = BTreeMap<String, u64>;
