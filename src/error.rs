// Copyright 2026 WritersLogic. All rights reserved.
// Licensed under the Apache License, Version 2.0 or the MIT license,
// at your option.

use std::fmt;

/// Errors from locating a wrapper or validating an unstructured-text hard
/// binding.
///
/// # Wrapper location outcomes (C2PA 2.5)
///
/// The specification (2.5, A.8) defines no validation status code for wrapper
/// location. A candidate whose magic number does not match, or whose structure
/// cannot be fully decoded, "is not a valid wrapper and shall be ignored", and a
/// validator that finds more than one valid wrapper "shall treat the asset as
/// if no manifests were located".
///
/// [`Error::NotFound`] and [`Error::MultipleWrappers`] therefore both satisfy
/// [`Error::is_no_manifest_located`], and neither carries a status code.
/// [`wrapper::extract`](crate::wrapper::extract) ignores undecodable candidates
/// and returns [`Error::NotFound`] when no valid wrapper remains.
/// [`Error::CorruptedWrapper`] is retained for the opt-in `checksum-v2`
/// extension and for [`wrapper::decode_exact`](crate::wrapper::decode_exact),
/// where a failed decode is reported rather than ignored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// No valid `C2PATextManifestWrapper` was located. Candidates that do not
    /// decode are ignored, so this also covers text whose only candidates are
    /// malformed.
    NotFound,
    /// A selector run failed to decode as a wrapper.
    ///
    /// Not produced by [`wrapper::extract`](crate::wrapper::extract), which
    /// ignores such candidates as 2.5 requires. Reported by the `checksum-v2`
    /// extension (a failed checksum) and by
    /// [`wrapper::decode_exact`](crate::wrapper::decode_exact). Carries no
    /// specification status code; 2.5 removed `manifest.text.corruptedWrapper`.
    CorruptedWrapper,
    /// More than one valid wrapper was located. 2.5 requires the asset to be
    /// treated as if no manifests were located, so this classifies as
    /// [`Error::is_no_manifest_located`] and carries no status code; 2.5 removed
    /// `manifest.text.multipleWrappers`.
    MultipleWrappers,
    /// The payload exceeds the `u32` `manifestLength` field of the wrapper frame.
    PayloadTooLarge(usize),
    /// A padding gap that is not expressible as `3a + 4b`, i.e. 1, 2 or 5. The
    /// margin of 6 in the deterministic target keeps real wrappers clear of
    /// these, so this indicates a hand-built target length.
    UnrepresentableGap(usize),
    /// The exclusion ranges are malformed: out of order, overlapping, extending
    /// past the end of the asset, splitting a UTF-8 sequence, or not matching
    /// the byte range of the located wrapper.
    MalformedExclusion,
    /// The recomputed data hash did not match the value in the assertion.
    HashMismatch,
    /// A hash algorithm identifier outside the C2PA allowed list was requested.
    UnsupportedAlgorithm(String),
}

impl Error {
    /// The registered C2PA validation status code for this error, or `None` when
    /// the condition carries no status code.
    pub fn code(&self) -> Option<&'static str> {
        Some(match self {
            // 2.5 defines no status code for wrapper location; the asset is
            // treated as if no manifests were located.
            Self::NotFound | Self::CorruptedWrapper | Self::MultipleWrappers => return None,
            // Embed-time input errors, not validation outcomes.
            Self::PayloadTooLarge(_) | Self::UnrepresentableGap(_) => return None,
            Self::MalformedExclusion => "assertion.dataHash.malformed",
            Self::HashMismatch => "assertion.dataHash.mismatch",
            Self::UnsupportedAlgorithm(_) => "algorithm.unsupported",
        })
    }

    /// Whether the asset must be treated as if no manifests were located: no
    /// valid wrapper, an undecodable one, or more than one valid wrapper
    /// (C2PA 2.5, A.8). Callers surfacing provenance state map this to
    /// "unsigned"; the remaining errors concern a located manifest or the
    /// caller's input.
    pub fn is_no_manifest_located(&self) -> bool {
        matches!(
            self,
            Self::NotFound | Self::CorruptedWrapper | Self::MultipleWrappers
        )
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => write!(f, "no C2PA text manifest wrapper found"),
            Self::CorruptedWrapper => {
                write!(f, "wrapper candidate detected but it did not fully decode")
            }
            Self::MultipleWrappers => write!(f, "more than one valid wrapper found"),
            Self::PayloadTooLarge(n) => {
                write!(
                    f,
                    "payload of {n} bytes exceeds the u32 manifestLength field"
                )
            }
            Self::UnrepresentableGap(n) => {
                write!(
                    f,
                    "a padding gap of {n} bytes is not expressible as 3a + 4b"
                )
            }
            Self::MalformedExclusion => write!(f, "data hash exclusion range is malformed"),
            Self::HashMismatch => write!(f, "data hash does not match the asset content"),
            Self::UnsupportedAlgorithm(a) => write!(f, "unsupported hash algorithm: {a}"),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::*;

    fn all() -> Vec<Error> {
        vec![
            Error::NotFound,
            Error::CorruptedWrapper,
            Error::MultipleWrappers,
            Error::PayloadTooLarge(1 << 33),
            Error::UnrepresentableGap(5),
            Error::MalformedExclusion,
            Error::HashMismatch,
            Error::UnsupportedAlgorithm("sha1".into()),
        ]
    }

    #[test]
    fn display_composes_into_a_sentence_for_every_variant() {
        for e in all() {
            let s = e.to_string();
            assert!(!s.is_empty(), "{e:?} rendered empty");
            // Messages are embedded in larger sentences, so they must not start
            // with a capital or end with a period.
            assert!(!s.ends_with('.'), "{e:?} ends with a period: {s}");
            let first = s.chars().next().expect("checked non-empty above");
            assert!(!first.is_uppercase(), "{e:?} starts uppercase: {s}");
        }
    }

    #[test]
    fn display_carries_the_offending_value() {
        assert!(Error::UnsupportedAlgorithm("sha1".into())
            .to_string()
            .contains("sha1"));
        assert!(Error::PayloadTooLarge(4294967296)
            .to_string()
            .contains("4294967296"));
    }

    #[test]
    fn wrapper_outcomes_carry_no_status_code() {
        // 2.5 removed manifest.text.corruptedWrapper and
        // manifest.text.multipleWrappers from the registry.
        for e in [Error::CorruptedWrapper, Error::MultipleWrappers] {
            assert_eq!(e.code(), None, "{e:?}");
        }
    }

    #[test]
    fn every_code_is_a_registered_identifier() {
        for e in all() {
            if let Some(code) = e.code() {
                assert!(
                    matches!(
                        code,
                        "assertion.dataHash.malformed"
                            | "assertion.dataHash.mismatch"
                            | "algorithm.unsupported"
                    ),
                    "{e:?} reports an unregistered code: {code}"
                );
            }
        }
    }

    #[test]
    fn wrapper_location_outcomes_mean_no_manifest_located() {
        for e in [
            Error::NotFound,
            Error::CorruptedWrapper,
            Error::MultipleWrappers,
        ] {
            assert!(e.is_no_manifest_located(), "{e:?}");
        }
    }

    #[test]
    fn binding_failures_are_not_no_manifest_located() {
        // A located manifest that fails its binding is "invalid", never "unsigned".
        for e in [
            Error::MalformedExclusion,
            Error::HashMismatch,
            Error::UnsupportedAlgorithm("sha1".into()),
        ] {
            assert!(!e.is_no_manifest_located(), "{e:?} misclassified");
            assert!(e.code().is_some(), "{e:?} should report a code");
        }
    }
}
