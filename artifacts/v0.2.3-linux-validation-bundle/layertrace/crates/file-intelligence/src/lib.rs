//! File intelligence: identify content by its binary signature rather than its
//! extension, hash it, and cross-check the declared extension against reality.

pub mod detection;
pub mod extension;
pub mod kind;
pub mod magic;
pub mod metadata;

pub use detection::{FileTypeDetection, detect};
pub use extension::{ExtensionAssessment, assess_extension, extension_of};
pub use kind::FileKind;
pub use metadata::FileMetadata;
