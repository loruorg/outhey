//! Per-lead timezone inference and its stated source.
//!
//! research-deliverability.md §5.1. The ladder is:
//!
//! ```text
//! 1. lead.timezone if explicitly set                                  -> HIGH
//! 2. (country, region) where unambiguous                              -> HIGH
//! 3. country where the country has ONE zone                           -> HIGH
//! 4. city, if populated and resolvable                                -> MEDIUM
//! 5. ccTLD of the email domain (.de, .fr, .co.uk)                     -> LOW
//! 6. campaign.default_timezone                                        -> FALLBACK
//! ```
//!
//! # The rule that stops the guessing
//!
//! > *"Multi-zone countries without a region (US, CA, AU, RU, BR) resolve to
//! > `FALLBACK`, not to a guess."*
//!
//! Guessing `America/New_York` for a US lead sends a third of a list at 06:00
//! local. The confidence value is not decoration: it is what lets the UI say
//! *"we guessed from `.co.uk`"* rather than implying the operator told us, and
//! it is what an operator sorts by when deciding which leads need a bulk
//! timezone assignment.
//!
//! All tables here are **bundled at build time** — `chrono_tz` carries the IANA
//! database, and the country/region map below is a literal. No runtime geo-IP,
//! no external API: a self-hosted install must not phone home.

use chrono_tz::Tz;

/// How much to trust a resolved zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Confidence {
    /// The campaign default was used because nothing else resolved. This is not
    /// a guess about the lead; it is an admission that we do not know.
    Fallback,
    /// Inferred from the ccTLD of the email domain. Weak: a `.com` company in
    /// Berlin and a `.de` company in New York both exist.
    Low,
    /// Inferred from a city name.
    Medium,
    /// Explicitly set, or derived from a country that has exactly one zone.
    High,
}

/// Which rung of the ladder produced the answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Source {
    /// The operator or an import set it.
    Explicit,
    /// `(country, region)`.
    CountryRegion,
    /// A single-zone country.
    Country,
    /// A city name.
    City,
    /// The ccTLD of the email domain.
    Cctld,
    /// The campaign default.
    CampaignDefault,
}

impl Source {
    /// A stable machine name for the `lead.timezone_source` column.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Explicit => "explicit",
            Self::CountryRegion => "country_region",
            Self::Country => "country",
            Self::City => "city",
            Self::Cctld => "cctld",
            Self::CampaignDefault => "campaign_default",
        }
    }

    /// The confidence this source carries.
    #[must_use]
    pub const fn confidence(self) -> Confidence {
        match self {
            Self::Explicit | Self::CountryRegion | Self::Country => Confidence::High,
            Self::City => Confidence::Medium,
            Self::Cctld => Confidence::Low,
            Self::CampaignDefault => Confidence::Fallback,
        }
    }
}

/// A resolved zone with its provenance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedTimezone {
    /// The IANA zone.
    pub tz: Tz,
    /// Which rung produced it.
    pub source: Source,
    /// How much to trust it.
    pub confidence: Confidence,
}

impl ResolvedTimezone {
    const fn new(tz: Tz, source: Source) -> Self {
        Self {
            tz,
            source,
            confidence: source.confidence(),
        }
    }

    /// Whether the operator should be prompted to set this lead's zone.
    ///
    /// True for anything below `High` — the UI's "312 leads need a timezone"
    /// count.
    #[must_use]
    pub fn needs_operator_input(self) -> bool {
        self.confidence < Confidence::High
    }
}

/// The lead fields the resolver reads.
///
/// Borrowed, so a caller can resolve straight off a database row without
/// building an intermediate.
#[derive(Debug, Clone, Copy, Default)]
pub struct LeadLocation<'a> {
    /// An IANA zone name the operator or an import supplied.
    pub explicit_tz: Option<&'a str>,
    /// ISO 3166-1 alpha-2, case-insensitive.
    pub country: Option<&'a str>,
    /// A state, province or region code — `CA`, `NY`, `NSW`, `BY`.
    pub region: Option<&'a str>,
    /// A city name.
    pub city: Option<&'a str>,
    /// The domain of the lead's email address, for the ccTLD rung.
    pub email_domain: Option<&'a str>,
}

/// Resolve a lead's zone, or fall back to the campaign default.
///
/// The ladder short-circuits: the first rung that produces an answer wins, and
/// each rung is tried in the documented order.
#[must_use]
pub fn resolve(lead: LeadLocation<'_>, campaign_default: Tz) -> ResolvedTimezone {
    // 1. Explicit.
    if let Some(name) = lead.explicit_tz
        && let Ok(tz) = name.trim().parse::<Tz>()
    {
        return ResolvedTimezone::new(tz, Source::Explicit);
    }

    let country = lead
        .country
        .map(|c| c.trim().to_ascii_uppercase())
        .filter(|c| c.len() == 2);

    // 2. (country, region).
    if let (Some(country), Some(region)) = (country.as_deref(), lead.region) {
        let region = region.trim().to_ascii_uppercase();
        if let Some(tz) = region_zone(country, &region) {
            return ResolvedTimezone::new(tz, Source::CountryRegion);
        }
    }

    // 3. Single-zone country.
    if let Some(country) = country.as_deref()
        && let Some(tz) = single_zone_country(country)
    {
        return ResolvedTimezone::new(tz, Source::Country);
    }

    // 4. City.
    if let Some(city) = lead.city
        && let Some(tz) = city_zone(&normalize(city))
    {
        return ResolvedTimezone::new(tz, Source::City);
    }

    // 5. ccTLD. Only consulted when the country rungs produced nothing —
    //    a `.de` domain on a lead we know is in the US must not win.
    if country.is_none()
        && let Some(domain) = lead.email_domain
        && let Some(tz) = cctld_zone(domain)
    {
        return ResolvedTimezone::new(tz, Source::Cctld);
    }

    // 6. Fallback. Deliberately not a guess.
    ResolvedTimezone::new(campaign_default, Source::CampaignDefault)
}

/// Countries with more than one zone, which must never resolve from the country
/// code alone.
///
/// research-deliverability.md §5.1 names US, CA, AU, RU and BR; the rest are
/// the other genuinely multi-zone countries, so the "one zone" test below is a
/// positive lookup rather than an exclusion list that ages badly.
pub const MULTI_ZONE_COUNTRIES: [&str; 12] = [
    "US", "CA", "AU", "RU", "BR", "MX", "ID", "KZ", "CD", "CL", "EC", "PF",
];

/// Whether a country code needs a region before a zone can be inferred.
#[must_use]
pub fn is_multi_zone(country: &str) -> bool {
    MULTI_ZONE_COUNTRIES.contains(&country.trim().to_ascii_uppercase().as_str())
}

/// A country whose whole territory is one zone.
///
/// Bundled and deliberately partial: covering every country is not the point,
/// and an unlisted country falls through to the campaign default, which is the
/// honest answer. Additions are cheap and local.
fn single_zone_country(country: &str) -> Option<Tz> {
    use chrono_tz::Africa;
    use chrono_tz::America;
    use chrono_tz::Asia;
    use chrono_tz::Europe;
    use chrono_tz::Pacific;

    Some(match country {
        "AE" => Asia::Dubai,
        "AR" => America::Argentina::Buenos_Aires,
        "AT" => Europe::Vienna,
        "BE" => Europe::Brussels,
        "BG" => Europe::Sofia,
        "CH" => Europe::Zurich,
        "CN" => Asia::Shanghai,
        "CO" => America::Bogota,
        "CZ" => Europe::Prague,
        "DE" => Europe::Berlin,
        "DK" => Europe::Copenhagen,
        "EE" => Europe::Tallinn,
        "EG" => Africa::Cairo,
        "ES" => Europe::Madrid,
        "FI" => Europe::Helsinki,
        "FR" => Europe::Paris,
        "GB" => Europe::London,
        "GR" => Europe::Athens,
        "HK" => Asia::Hong_Kong,
        "HR" => Europe::Zagreb,
        "HU" => Europe::Budapest,
        "IE" => Europe::Dublin,
        "IL" => Asia::Jerusalem,
        "IN" => Asia::Kolkata,
        "IS" => chrono_tz::Atlantic::Reykjavik,
        "IT" => Europe::Rome,
        "JP" => Asia::Tokyo,
        "KE" => Africa::Nairobi,
        "KR" => Asia::Seoul,
        "LT" => Europe::Vilnius,
        "LU" => Europe::Luxembourg,
        "LV" => Europe::Riga,
        "MA" => Africa::Casablanca,
        "MY" => Asia::Kuala_Lumpur,
        "NG" => Africa::Lagos,
        "NL" => Europe::Amsterdam,
        "NO" => Europe::Oslo,
        "NZ" => Pacific::Auckland,
        "PE" => America::Lima,
        "PH" => Asia::Manila,
        "PK" => Asia::Karachi,
        "PL" => Europe::Warsaw,
        "PT" => Europe::Lisbon,
        "RO" => Europe::Bucharest,
        "RS" => Europe::Belgrade,
        "SA" => Asia::Riyadh,
        "SE" => Europe::Stockholm,
        "SG" => Asia::Singapore,
        "SI" => Europe::Ljubljana,
        "SK" => Europe::Bratislava,
        "TH" => Asia::Bangkok,
        "TR" => Europe::Istanbul,
        "TW" => Asia::Taipei,
        "UA" => Europe::Kyiv,
        "VN" => Asia::Ho_Chi_Minh,
        "ZA" => Africa::Johannesburg,
        _ => return None,
    })
}

/// `(country, region)` pairs that resolve unambiguously.
///
/// US states, Canadian provinces and Australian states are the ones that matter
/// for B2B outreach and the ones §5.1 names.
fn region_zone(country: &str, region: &str) -> Option<Tz> {
    use chrono_tz::America;
    use chrono_tz::Australia;

    Some(match (country, region) {
        // ── United States ───────────────────────────────────────────────────
        ("US", "CA" | "WA" | "OR" | "NV") => America::Los_Angeles,
        ("US", "AZ") => America::Phoenix, // no DST
        ("US", "CO" | "UT" | "NM" | "WY" | "MT" | "ID") => America::Denver,
        (
            "US",
            "TX" | "IL" | "MN" | "WI" | "IA" | "MO" | "AR" | "LA" | "MS" | "AL" | "OK" | "KS"
            | "NE" | "SD" | "ND" | "TN",
        ) => America::Chicago,
        (
            "US",
            "NY" | "NJ" | "PA" | "MA" | "CT" | "RI" | "NH" | "VT" | "ME" | "MD" | "DE" | "DC"
            | "VA" | "WV" | "NC" | "SC" | "GA" | "FL" | "OH" | "MI" | "IN" | "KY",
        ) => America::New_York,
        ("US", "AK") => America::Anchorage,
        ("US", "HI") => chrono_tz::Pacific::Honolulu,

        // ── Canada ──────────────────────────────────────────────────────────
        ("CA", "BC") => America::Vancouver,
        ("CA", "AB") => America::Edmonton,
        ("CA", "SK") => America::Regina, // no DST
        ("CA", "MB") => America::Winnipeg,
        ("CA", "ON" | "QC") => America::Toronto,
        ("CA", "NB" | "NS" | "PE") => America::Halifax,
        ("CA", "NL") => America::St_Johns,

        // ── Australia ───────────────────────────────────────────────────────
        ("AU", "NSW" | "ACT" | "VIC" | "TAS") => Australia::Sydney,
        ("AU", "QLD") => Australia::Brisbane, // no DST
        ("AU", "SA") => Australia::Adelaide,
        ("AU", "NT") => Australia::Darwin,
        ("AU", "WA") => Australia::Perth,

        // ── Brazil ──────────────────────────────────────────────────────────
        ("BR", "SP" | "RJ" | "MG" | "PR" | "SC" | "RS" | "BA" | "DF" | "GO" | "ES") => {
            America::Sao_Paulo
        }
        ("BR", "AM" | "RO" | "RR" | "MT" | "MS") => America::Manaus,
        ("BR", "AC") => America::Rio_Branco,

        // ── Mexico ──────────────────────────────────────────────────────────
        ("MX", "CMX" | "MEX" | "JAL" | "NLE" | "PUE" | "GUA") => America::Mexico_City,
        ("MX", "BCN") => America::Tijuana,
        ("MX", "SON") => America::Hermosillo,

        // ── Russia ──────────────────────────────────────────────────────────
        ("RU", "MOW" | "SPE") => chrono_tz::Europe::Moscow,
        ("RU", "NVS") => chrono_tz::Asia::Novosibirsk,
        ("RU", "SVE") => chrono_tz::Asia::Yekaterinburg,

        _ => return None,
    })
}

/// A small city table for the `MEDIUM`-confidence rung.
///
/// Only cities where the name is globally unambiguous *and* the city is a
/// common B2B destination. `Springfield` is deliberately absent.
fn city_zone(city: &str) -> Option<Tz> {
    use chrono_tz::America;
    use chrono_tz::Asia;
    use chrono_tz::Europe;

    Some(match city {
        "new york" | "new york city" | "nyc" | "brooklyn" | "manhattan" => America::New_York,
        "san francisco" | "los angeles" | "seattle" | "portland" | "san diego" | "san jose" => {
            America::Los_Angeles
        }
        "chicago" | "austin" | "dallas" | "houston" | "minneapolis" => America::Chicago,
        "denver" | "salt lake city" | "boulder" => America::Denver,
        "toronto" | "ottawa" | "montreal" => America::Toronto,
        "vancouver" => America::Vancouver,
        "london" | "manchester" | "edinburgh" | "bristol" | "leeds" | "glasgow" => Europe::London,
        "dublin" => Europe::Dublin,
        "paris" | "lyon" | "marseille" | "toulouse" => Europe::Paris,
        "berlin" | "munich" | "münchen" | "hamburg" | "frankfurt" | "cologne" | "köln"
        | "stuttgart" | "düsseldorf" => Europe::Berlin,
        "amsterdam" | "rotterdam" | "utrecht" | "the hague" => Europe::Amsterdam,
        "madrid" | "barcelona" | "valencia" | "seville" => Europe::Madrid,
        "rome" | "milan" | "milano" | "turin" | "naples" => Europe::Rome,
        "zurich" | "zürich" | "geneva" | "basel" | "bern" => Europe::Zurich,
        "vienna" | "wien" => Europe::Vienna,
        "stockholm" | "gothenburg" => Europe::Stockholm,
        "copenhagen" | "københavn" => Europe::Copenhagen,
        "oslo" => Europe::Oslo,
        "helsinki" => Europe::Helsinki,
        "warsaw" | "warszawa" | "krakow" | "kraków" => Europe::Warsaw,
        "lisbon" | "lisboa" | "porto" => Europe::Lisbon,
        "brussels" | "bruxelles" | "antwerp" => Europe::Brussels,
        "prague" | "praha" => Europe::Prague,
        "tokyo" | "osaka" | "kyoto" => Asia::Tokyo,
        "singapore" => Asia::Singapore,
        "hong kong" => Asia::Hong_Kong,
        "bangalore" | "bengaluru" | "mumbai" | "delhi" | "new delhi" | "hyderabad" | "chennai"
        | "pune" => Asia::Kolkata,
        "dubai" | "abu dhabi" => Asia::Dubai,
        "tel aviv" | "jerusalem" | "haifa" => Asia::Jerusalem,
        "sydney" | "melbourne" | "canberra" | "hobart" => chrono_tz::Australia::Sydney,
        "brisbane" => chrono_tz::Australia::Brisbane,
        "perth" => chrono_tz::Australia::Perth,
        "auckland" | "wellington" | "christchurch" => chrono_tz::Pacific::Auckland,
        "são paulo" | "sao paulo" | "rio de janeiro" | "brasilia" | "brasília" => {
            America::Sao_Paulo
        }
        "mexico city" | "ciudad de méxico" | "cdmx" => America::Mexico_City,
        _ => return None,
    })
}

/// Infer a zone from a ccTLD.
///
/// `LOW` confidence, and only reached when nothing better is available. A
/// second-level ccTLD like `.co.uk` is handled because the last label is what
/// carries the country.
fn cctld_zone(domain: &str) -> Option<Tz> {
    let tld = domain.trim().trim_end_matches('.').rsplit('.').next()?;
    let country = match tld.to_ascii_lowercase().as_str() {
        // Generic TLDs carry no location at all — this is the important
        // negative case, since most B2B leads are on `.com`.
        "com" | "net" | "org" | "io" | "ai" | "co" | "app" | "dev" | "info" | "biz" | "xyz" => {
            return None;
        }
        // ccTLDs used as generics, which say nothing about location either.
        // `.eu` joins them: supranational, no single zone.
        "me" | "tv" | "cc" | "ly" | "gg" | "sh" | "to" | "eu" => return None,
        // ccTLDs that differ from their ISO 3166-1 alpha-2 code. `.uk` is the
        // one that matters: the ISO code for the United Kingdom is `GB`, and a
        // resolver that looks up `UK` finds nothing and silently falls back.
        "uk" => "GB".to_owned(),
        cc if cc.len() == 2 => cc.to_ascii_uppercase(),
        _ => return None,
    };
    // Only single-zone countries produce an answer here. A `.us` or `.ca`
    // domain tells us nothing useful about which of five zones the lead is in,
    // and §5.1 forbids the guess.
    single_zone_country(&country)
}

/// Lowercase and collapse whitespace, for the city lookup.
fn normalize(city: &str) -> String {
    city.trim()
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono_tz::America::{Chicago, Los_Angeles, New_York, Sao_Paulo, Toronto};
    use chrono_tz::Australia::{Brisbane, Perth, Sydney};
    use chrono_tz::Europe::{Berlin, London, Paris};
    use chrono_tz::UTC;

    fn lead<'a>() -> LeadLocation<'a> {
        LeadLocation::default()
    }

    #[test]
    fn an_explicit_zone_wins_over_everything() {
        let got = resolve(
            LeadLocation {
                explicit_tz: Some("Europe/Berlin"),
                country: Some("US"),
                region: Some("CA"),
                city: Some("San Francisco"),
                email_domain: Some("example.fr"),
            },
            UTC,
        );
        assert_eq!(got.tz, Berlin);
        assert_eq!(got.source, Source::Explicit);
        assert_eq!(got.confidence, Confidence::High);
        assert!(!got.needs_operator_input());
    }

    #[test]
    fn a_nonsense_explicit_zone_falls_through_rather_than_erroring() {
        let got = resolve(
            LeadLocation {
                explicit_tz: Some("Mars/Olympus_Mons"),
                country: Some("DE"),
                ..lead()
            },
            UTC,
        );
        assert_eq!(got.tz, Berlin);
        assert_eq!(got.source, Source::Country);
    }

    #[test]
    fn a_single_zone_country_resolves_at_high_confidence() {
        for (cc, expected) in [("DE", Berlin), ("FR", Paris), ("GB", London)] {
            let got = resolve(
                LeadLocation {
                    country: Some(cc),
                    ..lead()
                },
                UTC,
            );
            assert_eq!(got.tz, expected, "{cc}");
            assert_eq!(got.source, Source::Country);
            assert_eq!(got.confidence, Confidence::High);
        }
    }

    #[test]
    fn country_codes_are_case_insensitive() {
        assert_eq!(
            resolve(
                LeadLocation {
                    country: Some("de"),
                    ..lead()
                },
                UTC
            )
            .tz,
            Berlin
        );
    }

    /// The rule §5.1 states in bold: no guessing for multi-zone countries.
    #[test]
    fn a_multi_zone_country_with_no_region_falls_back_and_does_not_guess() {
        for cc in ["US", "CA", "AU", "RU", "BR"] {
            let got = resolve(
                LeadLocation {
                    country: Some(cc),
                    ..lead()
                },
                UTC,
            );
            assert_eq!(
                got.source,
                Source::CampaignDefault,
                "{cc} must not resolve from the country alone"
            );
            assert_eq!(got.confidence, Confidence::Fallback);
            assert_eq!(got.tz, UTC);
            assert!(got.needs_operator_input());
            assert!(is_multi_zone(cc));
        }
    }

    #[test]
    fn a_us_state_resolves_at_high_confidence() {
        let cases = [
            ("CA", Los_Angeles),
            ("NY", New_York),
            ("TX", Chicago),
            ("IL", Chicago),
            ("WA", Los_Angeles),
            ("FL", New_York),
        ];
        for (region, expected) in cases {
            let got = resolve(
                LeadLocation {
                    country: Some("US"),
                    region: Some(region),
                    ..lead()
                },
                UTC,
            );
            assert_eq!(got.tz, expected, "US-{region}");
            assert_eq!(got.source, Source::CountryRegion);
            assert_eq!(got.confidence, Confidence::High);
        }
    }

    #[test]
    fn the_no_dst_regions_are_their_own_zones() {
        // Arizona, Saskatchewan and Queensland do not observe DST, and mapping
        // them to their neighbours would be an hour wrong for half the year.
        assert_eq!(
            resolve(
                LeadLocation {
                    country: Some("US"),
                    region: Some("AZ"),
                    ..lead()
                },
                UTC
            )
            .tz,
            chrono_tz::America::Phoenix
        );
        assert_eq!(
            resolve(
                LeadLocation {
                    country: Some("CA"),
                    region: Some("SK"),
                    ..lead()
                },
                UTC
            )
            .tz,
            chrono_tz::America::Regina
        );
        assert_eq!(
            resolve(
                LeadLocation {
                    country: Some("AU"),
                    region: Some("QLD"),
                    ..lead()
                },
                UTC
            )
            .tz,
            Brisbane
        );
    }

    #[test]
    fn australian_and_canadian_and_brazilian_regions() {
        assert_eq!(
            resolve(
                LeadLocation {
                    country: Some("AU"),
                    region: Some("NSW"),
                    ..lead()
                },
                UTC
            )
            .tz,
            Sydney
        );
        assert_eq!(
            resolve(
                LeadLocation {
                    country: Some("AU"),
                    region: Some("WA"),
                    ..lead()
                },
                UTC
            )
            .tz,
            Perth
        );
        assert_eq!(
            resolve(
                LeadLocation {
                    country: Some("CA"),
                    region: Some("ON"),
                    ..lead()
                },
                UTC
            )
            .tz,
            Toronto
        );
        assert_eq!(
            resolve(
                LeadLocation {
                    country: Some("BR"),
                    region: Some("SP"),
                    ..lead()
                },
                UTC
            )
            .tz,
            Sao_Paulo
        );
    }

    #[test]
    fn an_unknown_region_of_a_multi_zone_country_still_falls_back() {
        let got = resolve(
            LeadLocation {
                country: Some("US"),
                region: Some("ZZ"),
                ..lead()
            },
            UTC,
        );
        assert_eq!(got.source, Source::CampaignDefault);
    }

    #[test]
    fn a_city_resolves_at_medium_confidence() {
        let got = resolve(
            LeadLocation {
                city: Some("San Francisco"),
                ..lead()
            },
            UTC,
        );
        assert_eq!(got.tz, Los_Angeles);
        assert_eq!(got.source, Source::City);
        assert_eq!(got.confidence, Confidence::Medium);
        assert!(got.needs_operator_input());
    }

    #[test]
    fn city_lookup_is_case_and_whitespace_insensitive() {
        for spelling in ["berlin", "BERLIN", "  Berlin  ", "Berlin"] {
            assert_eq!(
                resolve(
                    LeadLocation {
                        city: Some(spelling),
                        ..lead()
                    },
                    UTC
                )
                .tz,
                Berlin,
                "{spelling:?}"
            );
        }
    }

    #[test]
    fn a_city_does_not_override_a_known_country() {
        // "Frankfurt" also exists in Kentucky, spelled Frankfort. The country
        // rung runs first, so a lead with a country never reaches the city.
        let got = resolve(
            LeadLocation {
                country: Some("FR"),
                city: Some("Berlin"),
                ..lead()
            },
            UTC,
        );
        assert_eq!(got.tz, Paris);
        assert_eq!(got.source, Source::Country);
    }

    #[test]
    fn cctld_resolves_at_low_confidence() {
        let got = resolve(
            LeadLocation {
                email_domain: Some("acme.de"),
                ..lead()
            },
            UTC,
        );
        assert_eq!(got.tz, Berlin);
        assert_eq!(got.source, Source::Cctld);
        assert_eq!(got.confidence, Confidence::Low);
    }

    #[test]
    fn second_level_cctlds_work() {
        let got = resolve(
            LeadLocation {
                email_domain: Some("acme.co.uk"),
                ..lead()
            },
            UTC,
        );
        assert_eq!(got.tz, London);
        assert_eq!(got.source, Source::Cctld);
    }

    #[test]
    fn generic_tlds_tell_us_nothing() {
        for domain in [
            "acme.com", "acme.io", "acme.net", "acme.org", "acme.ai", "acme.dev", "acme.me",
            "acme.tv",
        ] {
            let got = resolve(
                LeadLocation {
                    email_domain: Some(domain),
                    ..lead()
                },
                UTC,
            );
            assert_eq!(
                got.source,
                Source::CampaignDefault,
                "{domain} must not produce a zone"
            );
        }
    }

    #[test]
    fn a_multi_zone_cctld_does_not_guess_either() {
        for domain in ["acme.us", "acme.ca", "acme.au", "acme.br"] {
            let got = resolve(
                LeadLocation {
                    email_domain: Some(domain),
                    ..lead()
                },
                UTC,
            );
            assert_eq!(got.source, Source::CampaignDefault, "{domain}");
        }
    }

    #[test]
    fn a_known_country_beats_a_contradicting_cctld() {
        // A German company on a `.fr` domain. The country wins; the ccTLD rung
        // is skipped entirely.
        let got = resolve(
            LeadLocation {
                country: Some("DE"),
                email_domain: Some("acme.fr"),
                ..lead()
            },
            UTC,
        );
        assert_eq!(got.tz, Berlin);
        assert_eq!(got.source, Source::Country);
    }

    #[test]
    fn a_multi_zone_country_beats_a_cctld_by_falling_back_rather_than_guessing() {
        // Subtle and deliberate: we know the lead is in the US, so a `.de`
        // ccTLD must not resolve them to Berlin. Falling back is correct.
        let got = resolve(
            LeadLocation {
                country: Some("US"),
                email_domain: Some("acme.de"),
                ..lead()
            },
            UTC,
        );
        assert_eq!(got.source, Source::CampaignDefault);
    }

    #[test]
    fn nothing_at_all_falls_back() {
        let got = resolve(lead(), Berlin);
        assert_eq!(got.tz, Berlin);
        assert_eq!(got.source, Source::CampaignDefault);
        assert_eq!(got.confidence, Confidence::Fallback);
    }

    #[test]
    fn confidence_orders_from_fallback_up_to_high() {
        assert!(Confidence::Fallback < Confidence::Low);
        assert!(Confidence::Low < Confidence::Medium);
        assert!(Confidence::Medium < Confidence::High);
    }

    #[test]
    fn source_names_are_stable_and_distinct() {
        let all = [
            Source::Explicit,
            Source::CountryRegion,
            Source::Country,
            Source::City,
            Source::Cctld,
            Source::CampaignDefault,
        ];
        let mut names: Vec<&str> = all.iter().map(|s| s.as_str()).collect();
        names.sort_unstable();
        let before = names.len();
        names.dedup();
        assert_eq!(before, names.len());
    }

    #[test]
    fn no_single_zone_country_is_also_listed_as_multi_zone() {
        for cc in MULTI_ZONE_COUNTRIES {
            assert!(
                single_zone_country(cc).is_none(),
                "{cc} is in both tables, so the ladder contradicts itself"
            );
        }
    }
}
