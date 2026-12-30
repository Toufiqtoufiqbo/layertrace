use crate::types::ToolInfo;

/// Human-facing tool name.
pub const TOOL_NAME: &str = "LayerTrace";

/// Version of the analyzed build. All evidence records carry this value.
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Version of the JSON report schema.
pub const REPORT_SCHEMA_VERSION: &str = "layertrace.report.v1";

/// Identity of the running tool.
pub fn tool_info() -> ToolInfo {
    ToolInfo {
        name: TOOL_NAME.to_string(),
        version: TOOL_VERSION.to_string(),
    }
}
