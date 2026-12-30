#![no_main]
//! Fuzz the independent ZIP structure validator: EOCD/ZIP64 EOCD, central
//! directory, local headers, ZIP64 extras and data descriptors.

use layertrace_layer_engine::zip_consistency::{
    parse_central_directory, read_local_header, validate_entry,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let structure = parse_central_directory(data, 64);
    for central in &structure.entries {
        if let Some(local) = read_local_header(data, central.local_header_offset) {
            let _ = validate_entry(data, central, &local);
        }
        // Also probe descriptors at arbitrary declared offsets.
        if let Some(offset) = central.local_header_offset.checked_add(central.compressed_size) {
            let _ = layertrace_layer_engine::zip_consistency::parse_data_descriptor(
                data,
                offset as usize,
                if central.zip64 { 8 } else { 4 },
            );
        }
    }
});
