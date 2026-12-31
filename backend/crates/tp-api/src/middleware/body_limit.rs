//! Request-body ceilings.
//!
//! One default and three documented exceptions (design-api.md §1.2). They are
//! constants rather than configuration because they are part of the published
//! API contract: a client that gets `413` needs to know the number from the
//! docs, not from the instance it happens to be talking to.

/// Every route unless it says otherwise. 1 MiB.
pub const DEFAULT: usize = 1024 * 1024;

/// `POST /leads/bulk` — the import path. 10 MiB.
pub const BULK_JSON: usize = 10 * 1024 * 1024;

/// Multipart CSV import. 50 MiB.
pub const CSV_UPLOAD: usize = 50 * 1024 * 1024;

/// A message attachment. 25 MiB — the smallest common provider ceiling, so a
/// message this product accepts is one a provider will also accept.
pub const ATTACHMENT: usize = 25 * 1024 * 1024;

/// Largest expansion ratio a compressed request body may have.
///
/// A 1 KiB gzip stream that expands to 1 GiB is a decompression bomb, and the
/// body-limit layer alone does not catch it because it counts compressed bytes.
pub const MAX_DECOMPRESSION_RATIO: usize = 20;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ceilings_are_the_documented_numbers() {
        assert_eq!(DEFAULT, 1_048_576);
        assert_eq!(BULK_JSON, 10_485_760);
        assert_eq!(CSV_UPLOAD, 52_428_800);
        assert_eq!(ATTACHMENT, 26_214_400);
    }

    #[test]
    fn every_exception_is_larger_than_the_default() {
        for exception in [BULK_JSON, CSV_UPLOAD, ATTACHMENT] {
            assert!(exception > DEFAULT);
        }
    }

    #[test]
    fn the_attachment_ceiling_matches_the_smallest_common_provider_limit() {
        // 25 MiB. Accepting more would produce a message this product stores
        // happily and no provider will send.
        assert_eq!(ATTACHMENT, 25 * 1024 * 1024);
    }
}
