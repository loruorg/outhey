//! The signed token every public endpoint verifies **before** it touches the
//! database.
//!
//! # Why it lives here
//!
//! Minting is HKDF plus HMAC over a [`Keyring`], and nothing else: no HTTP, no
//! router, no request. It used to sit inside `tp-api`'s `public::track`, which
//! put it above the crate edge from the one caller that has to mint — the MIME
//! renderer in `tp-app`, which cannot depend on `tp-api`. Every minting seam
//! was therefore unreachable from the send path and no message could carry a
//! tracking pixel, a rewritten link or a `List-Unsubscribe` URI.
//!
//! `crypto::master` already owns the [`Keyring`] this derives from, and both
//! `tp-app` and `tp-api` depend on `tp-db`, so this is the lowest crate that
//! both sides of the seam can see. `tp-api` re-exports it from
//! `public::track::token`, so the verifying endpoints — and the URL shape they
//! serve — are exactly what they were.
//!
//! # The shape
//!
//! ```text
//! base64url( "1.<key id>.<kind>.<workspace>.<send>.<lead>.<target>.<expiry>.<mac>" )
//! ```
//!
//! Every field is fixed-width inside the MAC — sixteen raw bytes per uuid,
//! eight big-endian bytes for the expiry — so no value can impersonate a field
//! separator. The three uuid slots are always present and may be `Uuid::nil()`;
//! a fixed arity means one parser, and one parser cannot be lenient for one
//! kind and strict for another.
//!
//! # One key per kind
//!
//! [`Kind`] carries its own HKDF label *and* its own MAC domain separator, and
//! the kind is inside the MAC. A click token therefore cannot be replayed as an
//! unsubscribe, an open pixel or — because the labels differ from the
//! `outhey/token/file-download/v1` label `tp-api`'s `v1/files.rs` uses — a
//! file download. Following that module is deliberate: it is the reviewed
//! pattern for a capability URL here.
//!
//! # Expiry is a fact, not a refusal
//!
//! [`verify`] reports `expired` rather than rejecting. `message_event` and
//! `unsubscribe` both carry a `token_expired` column, and the schema says why:
//! a late opt-out is still honoured and flagged, because refusing it is worse
//! than accepting it late. The *caller* decides; a token whose MAC does not
//! verify is refused here and never reaches a caller.
//!
//! [`Kind::Share`] is the one kind whose caller turns `expired` back into a
//! refusal, and it does so in `tp-api`'s `public::share`. The asymmetry is the
//! point: a late opt-out is a person asking to be left alone, while a late
//! share link is a campaign's performance still readable by whoever kept the
//! URL. Honouring one late and refusing the other is the same principle applied
//! to two different risks, so the decision stays with the endpoint that knows
//! which risk it is running.

use base64::Engine as _;
use base64::engine::general_purpose::{GeneralPurpose, URL_SAFE_NO_PAD};
use chrono::{DateTime, Duration, Utc};
use sha2::Sha256;
use tp_domain::ids::WorkspaceId;
use uuid::Uuid;

use crate::crypto::master::{KeyVersion, Keyring};

/// The encoding used for the token and for the tag inside it.
const B64: GeneralPurpose = URL_SAFE_NO_PAD;

/// How long a tracking or unsubscribe token stays inside its window.
///
/// 400 days, matching the note in `0122_engagement.sql`: CASL wants a working
/// contact mechanism for at least sixty days, and a link in a message somebody
/// archived should not stop working before the message does. Past it a token
/// still verifies and is still honoured — see the module note on expiry — it is
/// simply marked late.
pub const TTL: Duration = Duration::days(400);

/// What a token authorises.
///
/// One HKDF label and one MAC context each, so the three are three different
/// keys over three different messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// The open pixel.
    Open,
    /// The click redirect.
    Click,
    /// RFC 8058 one-click unsubscribe, and its hosted page.
    Unsubscribe,
    /// A read-only shared campaign report, `GET /s/{token}`.
    ///
    /// `Claim::target` is the `report_share_link` row's id — design-api.md
    /// §11.2 calls it the `subject_id` — and `send` and `lead` are nil. There
    /// is deliberately **no** campaign id in the token: the campaign is read
    /// from the row, so revoking the row revokes the link, and a token cannot
    /// be edited into a report on a campaign the operator never shared.
    Share,
}

impl Kind {
    /// The single character that names this kind inside the token.
    const fn tag(self) -> &'static str {
        match self {
            Self::Open => "o",
            Self::Click => "c",
            Self::Unsubscribe => "u",
            Self::Share => "s",
        }
    }

    /// The inverse of [`Self::tag`].
    fn parse_tag(value: &str) -> Option<Self> {
        match value {
            "o" => Some(Self::Open),
            "c" => Some(Self::Click),
            "u" => Some(Self::Unsubscribe),
            "s" => Some(Self::Share),
            _ => None,
        }
    }

    /// The HKDF label the signing key is derived under.
    const fn hkdf_label(self) -> &'static [u8] {
        match self {
            Self::Open => b"outhey/token/open-pixel/v1",
            Self::Click => b"outhey/token/click-redirect/v1",
            Self::Unsubscribe => b"outhey/token/unsubscribe/v1",
            Self::Share => b"outhey/token/report-share/v1",
        }
    }

    /// The domain separator prefixed to the MAC input.
    const fn mac_context(self) -> &'static [u8] {
        match self {
            Self::Open => b"outhey/open-pixel/v1",
            Self::Click => b"outhey/click-redirect/v1",
            Self::Unsubscribe => b"outhey/unsubscribe/v1",
            Self::Share => b"outhey/report-share/v1",
        }
    }
}

/// What a token asserts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Claim {
    /// Which endpoint this token is for.
    pub kind: Kind,
    /// The tenant. Everything downstream is scoped to it.
    pub workspace: WorkspaceId,
    /// The `scheduled_send` the URL was embedded in, or nil.
    pub send: Uuid,
    /// The recipient's `lead` id, or nil.
    pub lead: Uuid,
    /// [`Kind::Click`]: the `tracked_link`. Otherwise the `campaign`. Nil when
    /// there is none.
    pub target: Uuid,
    /// When the window closes. Not a refusal; see the module note.
    pub expires_at: DateTime<Utc>,
}

impl Claim {
    /// A claim that expires [`TTL`] from `now`.
    #[must_use]
    pub fn new(
        kind: Kind,
        workspace: WorkspaceId,
        send: Uuid,
        lead: Uuid,
        target: Uuid,
        now: DateTime<Utc>,
    ) -> Self {
        Self::expiring_at(kind, workspace, send, lead, target, now + TTL)
    }

    /// A claim with an expiry the caller chose.
    ///
    /// [`TTL`] is right for the three kinds that travel inside a delivered
    /// message and wrong for [`Kind::Share`], whose window is an operator
    /// setting (`TP_SHARE_LINK_TTL`, and a per-link override). Sharing this
    /// constructor rather than letting the share path build a [`Claim`] literal
    /// is what keeps the second-truncation below in one place: without it a
    /// minted claim and its verified round trip would differ by up to a second
    /// and every equality assertion on a share claim would be flaky.
    #[must_use]
    pub fn expiring_at(
        kind: Kind,
        workspace: WorkspaceId,
        send: Uuid,
        lead: Uuid,
        target: Uuid,
        expires_at: DateTime<Utc>,
    ) -> Self {
        // Whole seconds: the token carries a Unix second, so a claim with
        // sub-second precision would not survive its own round trip and a
        // caller comparing the two would see a difference that is not one.
        Self {
            kind,
            workspace,
            send,
            lead,
            target,
            expires_at: DateTime::from_timestamp(expires_at.timestamp(), 0).unwrap_or(expires_at),
        }
    }
}

/// A token whose MAC verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Verified {
    /// What it asserts.
    pub claim: Claim,
    /// Which master-key version signed it, for `token_key_id`.
    pub key_version: KeyVersion,
    /// Whether the window has closed. Recorded, never a refusal.
    pub expired: bool,
}

/// Every refusal, with no reason attached.
///
/// One inhabitant on purpose. An error *enum* invites a caller to branch on the
/// variant, and a caller that branches is a caller whose responses stop being
/// indistinguishable — which is the one property these endpoints have to keep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused;

/// Mint a token.
///
/// `None` when the instance has no keyring, which is the correct answer: an
/// instance that cannot sign must not emit a URL that looks signed.
#[must_use]
pub fn mint(keyring: Option<&Keyring>, claim: &Claim) -> Option<String> {
    let keyring = keyring?;
    let version = keyring.active();
    let key = derive(keyring, version, claim.kind)?;
    let unix = claim.expires_at.timestamp();
    let signature = mac(&key, claim, unix);
    if signature.is_empty() {
        return None;
    }

    let key_id = version.key_id();
    let kind = claim.kind.tag();
    let workspace = claim.workspace.as_uuid().simple();
    let send = claim.send.simple();
    let lead = claim.lead.simple();
    let target = claim.target.simple();
    let tag = B64.encode(&signature);
    let body = format!("1.{key_id}.{kind}.{workspace}.{send}.{lead}.{target}.{unix}.{tag}");
    Some(B64.encode(body))
}

/// Verify a token, which must be of exactly the kind the caller expects.
///
/// Costs one HKDF and one HMAC and never a database connection, which is what
/// keeps a scanner from turning these paths into a load amplifier.
pub fn verify(
    keyring: Option<&Keyring>,
    kind: Kind,
    token: &str,
    now: DateTime<Utc>,
) -> Result<Verified, Refused> {
    let keyring = keyring.ok_or(Refused)?;
    let decoded = B64.decode(token).map_err(|_| Refused)?;
    let body = String::from_utf8(decoded).map_err(|_| Refused)?;

    let mut parts = body.split('.');
    let (
        Some("1"),
        Some(key_id),
        Some(tag),
        Some(workspace),
        Some(send),
        Some(lead),
        Some(target),
        Some(unix),
        Some(signature),
        None,
    ) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    )
    else {
        return Err(Refused);
    };

    // The kind is checked here *and* is inside the MAC. Checking it only here
    // would leave a token forgeable by anyone holding one of another kind;
    // MACing it only would let a caller ask the wrong verifier.
    if Kind::parse_tag(tag) != Some(kind) {
        return Err(Refused);
    }

    // An unknown key version is a signature failure and not its own answer:
    // "that version does not exist here" fingerprints the instance's rotation
    // history.
    let version = KeyVersion::parse_key_id(key_id).map_err(|_| Refused)?;
    let claim = Claim {
        kind,
        workspace: Uuid::parse_str(workspace)
            .map(WorkspaceId::from_uuid)
            .map_err(|_| Refused)?,
        send: Uuid::parse_str(send).map_err(|_| Refused)?,
        lead: Uuid::parse_str(lead).map_err(|_| Refused)?,
        target: Uuid::parse_str(target).map_err(|_| Refused)?,
        expires_at: unix
            .parse::<i64>()
            .ok()
            .and_then(|unix| DateTime::from_timestamp(unix, 0))
            .ok_or(Refused)?,
    };
    let presented = B64.decode(signature).map_err(|_| Refused)?;

    let key = derive(keyring, version, kind).ok_or(Refused)?;
    let expected = mac(&key, &claim, claim.expires_at.timestamp());
    if expected.is_empty() || presented.len() != expected.len() {
        return Err(Refused);
    }
    if !bool::from(subtle::ConstantTimeEq::ct_eq(
        presented.as_slice(),
        expected.as_slice(),
    )) {
        return Err(Refused);
    }

    Ok(Verified {
        claim,
        key_version: version,
        expired: claim.expires_at <= now,
    })
}

/// Derive this kind's signing key for one master-key version.
fn derive(keyring: &Keyring, version: KeyVersion, kind: Kind) -> Option<[u8; 32]> {
    let mut key = [0_u8; 32];
    keyring
        .master(version)
        .ok()?
        .derive_bytes(kind.hkdf_label(), &mut key)
        .ok()?;
    Some(key)
}

/// HMAC-SHA256 over the claim.
///
/// Every input is fixed-width, so the concatenation is unambiguous without a
/// separator — and a separator is exactly what a forger would look for.
fn mac(key: &[u8; 32], claim: &Claim, unix: i64) -> Vec<u8> {
    use hmac::Mac as _;
    use hmac::digest::KeyInit as _;
    type HmacSha256 = hmac::Hmac<Sha256>;

    // A 32-byte key is unconditionally valid for HMAC, so the error arm is
    // unreachable; `map_or_else` keeps that promise without an `expect`, and an
    // empty tag is treated as a minting failure by the caller rather than
    // becoming a forgeable constant.
    HmacSha256::new_from_slice(key).map_or_else(
        |_| Vec::new(),
        |mut hmac| {
            hmac.update(claim.kind.mac_context());
            hmac.update(claim.workspace.as_uuid().as_bytes());
            hmac.update(claim.send.as_bytes());
            hmac.update(claim.lead.as_bytes());
            hmac.update(claim.target.as_bytes());
            hmac.update(&unix.to_be_bytes());
            hmac.finalize().into_bytes().to_vec()
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every kind there is. Test-local rather than public: the production code
    /// never enumerates kinds, and a `pub const ALL` would be new API grown out
    /// of a test's convenience.
    ///
    /// The length is spelled out so adding a variant to [`Kind`] without adding
    /// it here is a compile error rather than a matrix that quietly stops
    /// covering the new kind.
    const ALL: [Kind; 4] = [Kind::Open, Kind::Click, Kind::Unsubscribe, Kind::Share];

    fn keyring() -> Keyring {
        Keyring::parse("v1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
            .expect("a well-formed test keyring")
    }

    fn claim(kind: Kind, now: DateTime<Utc>) -> Claim {
        Claim::new(
            kind,
            WorkspaceId::new(),
            Uuid::now_v7(),
            Uuid::now_v7(),
            Uuid::now_v7(),
            now,
        )
    }

    #[test]
    fn a_token_round_trips() {
        let keyring = keyring();
        let now = Utc::now();
        let claim = claim(Kind::Open, now);
        let minted = mint(Some(&keyring), &claim).expect("mints");
        let verified = verify(Some(&keyring), Kind::Open, &minted, now).expect("verifies");
        assert_eq!(verified.claim, claim);
        assert!(!verified.expired);
    }

    #[test]
    fn a_click_token_is_not_an_unsubscribe_token() {
        let keyring = keyring();
        let now = Utc::now();
        let minted = mint(Some(&keyring), &claim(Kind::Click, now)).expect("mints");
        assert!(
            verify(Some(&keyring), Kind::Unsubscribe, &minted, now).is_err(),
            "one label per kind, or a tracked link doubles as an opt-out"
        );
        assert!(verify(Some(&keyring), Kind::Open, &minted, now).is_err());
    }

    #[test]
    fn no_token_verifies_as_any_other_kind() {
        // The whole matrix, not a sample: the diagonal must verify and every
        // off-diagonal pair must be refused, so a fourth kind added later
        // cannot quietly be replayable as one of these three.
        let keyring = keyring();
        let now = Utc::now();
        for minted_as in ALL {
            let minted = mint(Some(&keyring), &claim(minted_as, now)).expect("mints");
            for verified_as in ALL {
                let outcome = verify(Some(&keyring), verified_as, &minted, now);
                if minted_as == verified_as {
                    assert!(
                        outcome.is_ok(),
                        "a {minted_as:?} token must verify as {verified_as:?}"
                    );
                } else {
                    assert!(
                        outcome.is_err(),
                        "a {minted_as:?} token must never verify as {verified_as:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn every_kind_has_its_own_labels_and_they_are_not_the_file_download_ones() {
        for (index, one) in ALL.iter().enumerate() {
            for other in ALL.iter().skip(index + 1) {
                assert_ne!(
                    one.hkdf_label(),
                    other.hkdf_label(),
                    "{one:?} and {other:?} would share a signing key"
                );
                assert_ne!(
                    one.mac_context(),
                    other.mac_context(),
                    "{one:?} and {other:?} would share a MAC domain"
                );
                assert_ne!(one.tag(), other.tag(), "the wire tag must name one kind");
            }
            // The capability URLs in `tp-api`'s `v1/files.rs` derive from the
            // same master key. Colliding with its label would make a download
            // link and a tracking token interchangeable. Both MAC contexts are
            // named: `v1/files.rs` signs a `v2` body under its own separator
            // and still verifies `v1` ones, so either would be a collision.
            assert_ne!(one.hkdf_label(), b"outhey/token/file-download/v1");
            assert_ne!(one.mac_context(), b"outhey/file-download/v1");
            assert_ne!(one.mac_context(), b"outhey/file-download/v2");
        }
    }

    #[test]
    fn a_forged_or_malformed_token_is_refused() {
        let keyring = keyring();
        let now = Utc::now();
        let minted = mint(Some(&keyring), &claim(Kind::Open, now)).expect("mints");

        let mut forged: Vec<u8> = minted.clone().into_bytes();
        // Change the last character to something it is not, so the assertion
        // below is about a forgery rather than about an unmodified token.
        if let Some(last) = forged.last_mut() {
            *last = if *last == b'A' { b'B' } else { b'A' };
        }
        let forged = String::from_utf8(forged).expect("ascii");
        assert_ne!(forged, minted, "the forgery must actually differ");
        assert!(verify(Some(&keyring), Kind::Open, &forged, now).is_err());
        assert!(verify(Some(&keyring), Kind::Open, "not-a-token", now).is_err());
        assert!(
            verify(None, Kind::Open, &minted, now).is_err(),
            "an instance with no keyring verifies nothing rather than trusting the token"
        );
    }

    #[test]
    fn an_expired_token_verifies_and_is_marked_late() {
        let keyring = keyring();
        let now = Utc::now();
        let minted = mint(Some(&keyring), &claim(Kind::Unsubscribe, now)).expect("mints");
        let later = now + TTL + Duration::seconds(1);
        let verified = verify(Some(&keyring), Kind::Unsubscribe, &minted, later).expect("verifies");
        assert!(
            verified.expired,
            "refusing a late opt-out is worse than accepting it late; the caller needs the flag"
        );
    }

    #[test]
    fn a_share_claim_keeps_the_expiry_the_caller_chose() {
        // `Claim::new` would stamp 400 days on it. A share link's window is an
        // operator setting, so the constructor that ignores TTL is the one the
        // share path uses — and its value has to survive the round trip, or a
        // 30-day link would verify for over a year.
        let keyring = keyring();
        let now = Utc::now();
        let chosen = now + Duration::days(30);
        let claim = Claim::expiring_at(
            Kind::Share,
            WorkspaceId::new(),
            Uuid::nil(),
            Uuid::nil(),
            Uuid::now_v7(),
            chosen,
        );
        assert_eq!(claim.expires_at.timestamp(), chosen.timestamp());
        assert_ne!(
            claim.expires_at,
            Claim::new(
                Kind::Share,
                claim.workspace,
                Uuid::nil(),
                Uuid::nil(),
                claim.target,
                now
            )
            .expires_at,
            "the caller's window must not be replaced by the 400-day default"
        );

        let minted = mint(Some(&keyring), &claim).expect("mints");
        let verified = verify(Some(&keyring), Kind::Share, &minted, now).expect("verifies");
        assert_eq!(verified.claim, claim, "the whole claim round trips");
        assert!(!verified.expired);

        let after = verify(
            Some(&keyring),
            Kind::Share,
            &minted,
            chosen + Duration::seconds(1),
        )
        .expect("still verifies");
        assert!(
            after.expired,
            "past the chosen instant the token must report expired; \
             `public::share` turns that into the same refusal as an unknown token"
        );
    }

    #[test]
    fn a_token_for_one_workspace_does_not_verify_as_another() {
        let keyring = keyring();
        let now = Utc::now();
        let one = claim(Kind::Click, now);
        let minted = mint(Some(&keyring), &one).expect("mints");
        let verified = verify(Some(&keyring), Kind::Click, &minted, now).expect("verifies");
        assert_eq!(verified.claim.workspace, one.workspace);
        assert_ne!(verified.claim.workspace, WorkspaceId::new());
    }
}
