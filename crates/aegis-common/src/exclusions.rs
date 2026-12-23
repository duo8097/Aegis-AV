//! Scan exclusions.
//!
//! Patterns are globs matched against normalized absolute paths, never bare
//! file names. The exclusions workstream owns the matching implementation;
//! Phase 0 fixes the interface.

use std::path::Path;

use thiserror::Error;

/// Error returned for an invalid exclusion pattern.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ExclusionError {
    /// The pattern is empty.
    #[error("exclusion pattern must not be empty")]
    Empty,
    /// The pattern is not a valid glob.
    #[error("invalid exclusion pattern `{pattern}`: {message}")]
    Invalid {
        /// The rejected pattern.
        pattern: String,
        /// Parser message.
        message: String,
    },
    /// The pattern is so broad that it would disable scanning.
    #[error("exclusion pattern `{0}` is too broad")]
    TooBroad(String),
}

/// Validate one exclusion pattern.
///
/// # Errors
/// Returns [`ExclusionError`] when the pattern is empty, is not a valid glob,
/// or matches everything.
pub fn validate_pattern(pattern: &str) -> Result<(), ExclusionError> {
    let trimmed = pattern.trim();
    if trimmed.is_empty() {
        return Err(ExclusionError::Empty);
    }
    globset::Glob::new(trimmed).map_err(|error| ExclusionError::Invalid {
        pattern: pattern.to_owned(),
        message: error.to_string(),
    })?;
    if matches!(trimmed, "*" | "**" | "**/*" | "*/*") {
        return Err(ExclusionError::TooBroad(pattern.to_owned()));
    }
    Ok(())
}

/// A compiled set of exclusion patterns.
#[derive(Debug, Default)]
pub struct ExclusionSet {
    patterns: Vec<String>,
}

impl ExclusionSet {
    /// Compile patterns, rejecting invalid or dangerously broad ones.
    ///
    /// # Errors
    /// Returns [`ExclusionError`] if any pattern is invalid.
    pub fn compile(patterns: &[String]) -> Result<Self, ExclusionError> {
        for pattern in patterns {
            validate_pattern(pattern)?;
        }
        Ok(Self {
            patterns: patterns.to_vec(),
        })
    }

    /// Return the first pattern matching `path`, if any.
    ///
    /// Matching is case-insensitive on Windows and checks both the requested
    /// and the canonicalized form of the path.
    #[must_use]
    pub fn matched_pattern(&self, path: &Path) -> Option<&str> {
        let _ = path;
        None
    }

    /// Whether `path` is excluded.
    #[must_use]
    pub fn is_excluded(&self, path: &Path) -> bool {
        self.matched_pattern(path).is_some()
    }

    /// The patterns in this set.
    #[must_use]
    pub fn patterns(&self) -> &[String] {
        &self.patterns
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn obvious_patterns_are_rejected() {
        assert_eq!(validate_pattern(""), Err(ExclusionError::Empty));
        assert!(matches!(
            validate_pattern("**"),
            Err(ExclusionError::TooBroad(_))
        ));
        assert!(matches!(
            validate_pattern("["),
            Err(ExclusionError::Invalid { .. })
        ));
    }

    #[test]
    fn normal_patterns_pass() {
        validate_pattern(r"C:\ProgramData\Vendor\*").expect("a normal pattern is valid");
        validate_pattern(r"**\node_modules\**").expect("a normal pattern is valid");
    }
}
