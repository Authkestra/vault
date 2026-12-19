mod detector;
pub mod fixes;

// V1 domain models: the canonical public API. Legacy modules stay reachable
// behind aliases until Phases 2–4 replace them.
pub mod git;
pub mod keyring_store;
pub mod models;
pub mod rules;
pub mod scanner;
pub mod store;

pub use fixes::{
    FixError, FixResult, LegacyFixPreview, apply_fix, apply_gitignore_fix,
    harden_claude_permissions, preview_fix, preview_gitignore_fix,
};
pub use keyring_store::KeyringError;
pub use models::{Finding, FindingCategory, FixAction, FixPreview, ScanConfig, Severity};
pub use scanner::{ScanError, ScanOptions, scan};
pub use store::{FindingStore, StoreError, default_db_path};

// Transitional legacy exports while the pre-plan modules are migrated.
pub use detector::{Finding as LegacyFinding, Severity as LegacySeverity};
