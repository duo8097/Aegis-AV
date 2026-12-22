//! Detection aggregation and YARA integration.

pub mod bootstrap;
pub mod engine;
pub mod yara;

pub use bootstrap::{default_engine, BootstrapError};
pub use engine::{DetectionEngine, DetectionError, Detector, EngineOutcome, ScanInput};
pub use yara::{YaraDetector, YaraError, YaraLimits};
