//! Composition root for the default detection engine.
//!
//! Wires the signature, YARA and heuristic detectors together. It fails closed:
//! any detector that cannot be initialized aborts the scan instead of quietly
//! producing a clean verdict.

use std::path::{Path, PathBuf};

use aegis_common::{Confidence, Config, Detection, DetectionSource};
use aegis_heuristics::pe::{self, PeError};
use aegis_signatures::{DatabaseManifest, Signature, SignatureStore, SqliteSignatureStore};
use thiserror::Error;

use crate::engine::{DetectionEngine, DetectionError, Detector, ScanInput};
use crate::yara::{YaraDetector, YaraError, YaraLimits};

/// Errors from building the default engine.
#[derive(Debug, Error)]
pub enum BootstrapError {
    /// The signature database could not be opened.
    #[error("signature database: {0}")]
    Signature(#[from] aegis_signatures::SignatureError),
    /// The signature manifest is missing, so the database cannot be trusted.
    #[error("signature manifest not found at {0}; refusing to trust the database")]
    ManifestMissing(PathBuf),
    /// YARA rules could not be loaded.
    #[error("YARA: {0}")]
    Yara(#[from] YaraError),
    /// A detector could not be initialized.
    #[error("detector initialization failed: {0}")]
    Detector(String),
}

/// Sidecar manifest path for a signature database: `<database>.manifest`.
#[must_use]
pub fn sidecar_manifest_path(database: &Path) -> PathBuf {
    let mut path = database.as_os_str().to_owned();
    path.push(".manifest");
    PathBuf::from(path)
}

/// Build the engine used by `aegis scan`.
///
/// The signature database and its sidecar manifest (`<database>.manifest`) must
/// exist; a missing or mismatched pair is an error, not an empty detector. YARA
/// rules are loaded when `yara_rules_dir` is set.
///
/// # Errors
/// Returns [`BootstrapError`] if a detector cannot be initialized. Callers must
/// treat this as a runtime error, never as a clean scan.
pub fn default_engine(config: &Config) -> Result<DetectionEngine, BootstrapError> {
    let mut engine = DetectionEngine::new();

    let database_path = config.signature_db_path();
    let manifest_path = sidecar_manifest_path(&database_path);
    if !manifest_path.is_file() {
        return Err(BootstrapError::ManifestMissing(manifest_path));
    }
    let manifest = DatabaseManifest::from_file(&manifest_path)?;
    let store = SqliteSignatureStore::open_verified(&database_path, &manifest)?;
    engine.register(Box::new(HashSignatureDetector::new(store)));

    if let Some(rules_dir) = config.yara_rules_path() {
        engine.register(Box::new(YaraDetector::load(
            &rules_dir,
            YaraLimits::default(),
        )?));
    }

    engine.register(Box::new(HeuristicDetector));

    Ok(engine)
}

/// Matches the whole-file SHA-256 digest against the native signature store.
struct HashSignatureDetector<S> {
    store: S,
}

impl<S: SignatureStore> HashSignatureDetector<S> {
    fn new(store: S) -> Self {
        Self { store }
    }
}

impl<S: SignatureStore + Send + Sync> Detector for HashSignatureDetector<S> {
    fn name(&self) -> &'static str {
        "hash-signatures"
    }

    fn requires_data(&self) -> bool {
        false
    }

    fn detect(&self, input: &ScanInput<'_>) -> Result<Vec<Detection>, DetectionError> {
        match self.store.lookup(&input.sha256) {
            Ok(Some(signature)) => Ok(vec![detection_from_signature(&signature)]),
            Ok(None) => Ok(Vec::new()),
            Err(error) => Err(DetectionError::Detector(format!(
                "signature lookup failed: {error}"
            ))),
        }
    }
}

fn detection_from_signature(signature: &Signature) -> Detection {
    Detection {
        rule_id: format!("hash:{}", signature.name),
        name: signature.name.clone(),
        severity: signature.severity,
        confidence: signature.confidence,
        source: DetectionSource::Hash,
        description: format!("SHA-256 matched a signature from {}", signature.source),
    }
}

/// Runs static heuristics over PE metadata.
struct HeuristicDetector;

impl Detector for HeuristicDetector {
    fn name(&self) -> &'static str {
        "pe-heuristics"
    }

    fn detect(&self, input: &ScanInput<'_>) -> Result<Vec<Detection>, DetectionError> {
        match pe::analyze(input.data) {
            Ok(hits) => Ok(hits.into_iter().map(detection_from_hit).collect()),
            // Not a PE file: PE heuristics have nothing to inspect.
            Err(PeError::NotPe(_)) => Ok(Vec::new()),
            Err(error) => Err(DetectionError::Detector(format!(
                "PE analysis failed: {error}"
            ))),
        }
    }
}

fn detection_from_hit(hit: pe::HeuristicHit) -> Detection {
    Detection {
        rule_id: hit.rule_id.to_owned(),
        name: hit.name.to_owned(),
        severity: hit.severity,
        confidence: Confidence::new(hit.confidence),
        source: DetectionSource::Heuristic,
        description: hit.description,
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use aegis_common::{ScanStatus, Severity, Sha256Digest, Verdict};
    use aegis_signatures::{SignatureDatabaseBuilder, SignatureRecord};
    use sha2::{Digest as _, Sha256};
    use tempfile::tempdir;

    use super::*;

    /// EICAR, assembled from fragments so no complete test string is committed.
    const EICAR: &str = concat!(
        "X5O!P%@AP[4\\P",
        "ZX54(P^)7CC)7}$EICAR-",
        "STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    );

    fn digest_of(data: &[u8]) -> Sha256Digest {
        let digest = Sha256::digest(data);
        let mut bytes = [0u8; Sha256Digest::LENGTH];
        bytes.copy_from_slice(&digest);
        Sha256Digest::from_bytes(bytes)
    }

    fn config_in(dir: &Path) -> Config {
        Config {
            signature_db: Some(dir.join("signatures.db")),
            yara_rules_dir: None,
            ..Config::default()
        }
    }

    /// Build a database and its sidecar manifest for `config`.
    fn build_database(config: &Config, records: Vec<SignatureRecord>) {
        let database = config.signature_db_path();
        let manifest = sidecar_manifest_path(&database);
        let mut builder = SignatureDatabaseBuilder::new("test-1", "tests");
        for record in records {
            builder.insert(record).expect("insert signature");
        }
        builder
            .build_with_manifest(&database, &manifest)
            .expect("build signature database");
    }

    fn eicar_input() -> (ScanInput<'static>, Sha256Digest) {
        let sha256 = digest_of(EICAR.as_bytes());
        (
            ScanInput {
                path: Path::new("eicar.com"),
                data: EICAR.as_bytes(),
                sha256,
            },
            sha256,
        )
    }

    #[test]
    fn missing_signature_database_fails_closed() {
        let dir = tempdir().expect("temp dir");
        let config = config_in(dir.path());
        assert!(matches!(
            default_engine(&config),
            Err(BootstrapError::ManifestMissing(_))
        ));
    }

    #[test]
    fn tampered_database_is_rejected() {
        let dir = tempdir().expect("temp dir");
        let config = config_in(dir.path());
        build_database(&config, Vec::new());

        let database = config.signature_db_path();
        let mut bytes = std::fs::read(&database).expect("read database");
        bytes.push(0);
        std::fs::write(&database, bytes).expect("write tampered database");

        assert!(matches!(
            default_engine(&config),
            Err(BootstrapError::Signature(_))
        ));
    }

    #[test]
    fn hash_signature_yields_malicious() {
        let dir = tempdir().expect("temp dir");
        let config = config_in(dir.path());
        let (input, sha256) = eicar_input();

        build_database(
            &config,
            vec![SignatureRecord {
                sha256,
                name: "EICAR-Test-File".to_owned(),
                severity: Severity::High,
                confidence: Confidence::new(90),
                source: "tests".to_owned(),
                first_seen: None,
                last_verified: None,
            }],
        );

        let engine = default_engine(&config).expect("engine builds");
        let outcome = engine.scan(&input);
        assert_eq!(outcome.status, ScanStatus::Complete);
        assert_eq!(outcome.verdict, Verdict::Malicious);
        assert_eq!(outcome.detections.len(), 1);
        assert_eq!(outcome.detections[0].source, DetectionSource::Hash);
    }

    #[test]
    fn yara_rule_yields_malicious() {
        let dir = tempdir().expect("temp dir");
        let rules_dir = dir.path().join("rules");
        std::fs::create_dir_all(&rules_dir).expect("create rules dir");
        std::fs::write(
            rules_dir.join("eicar.yar"),
            r#"rule eicar_test {
                meta:
                    severity = "high"
                    confidence = 90
                    description = "EICAR test string"
                strings:
                    $a = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
                condition:
                    $a
            }"#,
        )
        .expect("write rule");

        let config = Config {
            yara_rules_dir: Some(rules_dir),
            ..config_in(dir.path())
        };
        // An empty signature database is still a valid database.
        build_database(&config, Vec::new());

        let (input, _) = eicar_input();
        let engine = default_engine(&config).expect("engine builds");
        let outcome = engine.scan(&input);
        assert_eq!(outcome.verdict, Verdict::Malicious);
        assert!(outcome
            .detections
            .iter()
            .any(|detection| detection.source == DetectionSource::Yara));
    }

    #[test]
    fn benign_file_is_clean() {
        let dir = tempdir().expect("temp dir");
        let config = config_in(dir.path());
        build_database(&config, Vec::new());

        let data = b"harmless fixture";
        let input = ScanInput {
            path: Path::new("harmless.txt"),
            data,
            sha256: digest_of(data),
        };
        let engine = default_engine(&config).expect("engine builds");
        let outcome = engine.scan(&input);
        assert_eq!(outcome.status, ScanStatus::Complete);
        assert_eq!(outcome.verdict, Verdict::Clean);
    }
}
