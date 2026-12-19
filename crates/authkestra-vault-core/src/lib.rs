mod detector;
mod fixes;

// V1 domain models: the canonical public API. Legacy modules stay reachable
// behind aliases until Phases 2–4 replace them.
pub mod models;

mod scanner;
mod store;

pub use fixes::{
    FixError, FixResult, apply_gitignore_fix, harden_claude_permissions, preview_gitignore_fix,
};
pub use models::{Finding, FindingCategory, FixAction, FixPreview, ScanConfig, Severity};
pub use scanner::{ScanError, ScanOptions, scan};
pub use store::{FindingStore, StoreError};

// Transitional legacy exports while the pre-plan modules are migrated.
pub use detector::{Finding as LegacyFinding, Severity as LegacySeverity};
pub use fixes::FixPreview as LegacyFixPreview;
