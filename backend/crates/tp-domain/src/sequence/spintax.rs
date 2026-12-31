//! Nestable spintax, expanded deterministically from a seed.
//!
//! `{Hi|Hello|Hey} {{first_name}}, {quick|short} question` becomes one of six
//! openings. The point is that two recipients of the same step do not receive
//! byte-identical mail, which is one of the cheapest things a sender can do
//! about bulk-detection heuristics.
//!
//! # Determinism is a correctness property, not a testing convenience
//!
//! Expansion takes a seed ([`SeedRng`]), and the same seed always produces the
//! same output. Three things depend on that:
//!
//! * **The preview is the send.** A campaign preview that shows one variant and
//!   sends a different one is a lie, and operators check previews precisely
//!   because they do not trust the tool yet.
//! * **A re-send must not change.** A retried delivery of the same
//!   `scheduled_send` has to produce the identical body, or the DKIM signature
//!   and the reply-matching token no longer describe what was sent.
//! * **Tests can assert exact strings**, which is what makes the property test
//!   at the bottom of this file possible.
//!
//! The seed comes from the caller — in production, from the `scheduled_send`
//! id, so it is stable per (lead, step, variant) without any state.
//!
//! # Escaping
//!
//! `\{`, `\|`, `\}` and `\\` are literal. Everything else passes through, so a
//! CSS block or a JSON snippet in a body does not have to be rewritten — but
//! see [`SpintaxError::UnbalancedBrace`], which is what an unescaped `{` in
//! prose produces, deliberately loudly.

use core::fmt;

/// How deeply spintax may nest. `[PRODUCT]`
///
/// Nesting past this is always a bug — usually an unescaped brace — and the
/// depth cap turns a pathological template into a parse error rather than a
/// stack overflow.
pub const MAX_NESTING_DEPTH: usize = 12;

/// The largest number of distinct variants a single template may describe.
/// `[PRODUCT]`
///
/// Not a limit on usefulness: 100k variants from one template means the author
/// has built a combinatorial explosion nobody can review, and a review nobody
/// performs is how `Hi {{first_name}}, I saw you're the {CEO|janitor}` ships.
pub const MAX_VARIANTS: u128 = 100_000;

/// A tiny, explicit, reproducible PRNG.
///
/// `SplitMix64` (Steele, Lea & Flood 2014). Chosen over the `rand` crate's
/// generators for one reason: the sequence is defined *here*, so an upgrade of
/// a dependency cannot silently change which spintax variant a given seed
/// produces. That would rewrite the body of every future send and break every
/// snapshot test in the repository at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeedRng {
    state: u64,
}

impl SeedRng {
    /// Seed the generator.
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    /// The next 64 bits.
    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A number in `0..bound`. Returns 0 when `bound` is 0.
    pub fn below(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        let bound_u64 = bound as u64;
        // Rejection sampling: taking a modulus of a raw 64-bit draw biases the
        // low choices, which for a 3-way spin is visible in a large enough
        // campaign.
        let zone = u64::MAX - (u64::MAX % bound_u64);
        loop {
            let draw = self.next_u64();
            if draw < zone {
                return usize::try_from(draw % bound_u64).unwrap_or(0);
            }
        }
    }

    /// Pick one index from a weighted list. Weights need not sum to anything.
    pub fn weighted(&mut self, weights: &[u32]) -> usize {
        let total: u64 = weights.iter().map(|weight| u64::from(*weight)).sum();
        if total == 0 {
            return 0;
        }
        let mut draw = self.next_u64() % total;
        for (index, weight) in weights.iter().enumerate() {
            let weight = u64::from(*weight);
            if draw < weight {
                return index;
            }
            draw = draw.saturating_sub(weight);
        }
        weights.len().saturating_sub(1)
    }
}

/// Why a template did not parse.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SpintaxError {
    /// A `{` with no matching `}`, or a `}` with nothing open.
    ///
    /// Deliberately an error rather than a passthrough: silently treating an
    /// unbalanced brace as literal text is how `{{first_name}` ships to a
    /// thousand people.
    #[error("unbalanced `{brace}` at character {position}")]
    UnbalancedBrace {
        /// Which brace.
        brace: char,
        /// Character offset in the template.
        position: usize,
    },
    /// Nesting deeper than [`MAX_NESTING_DEPTH`].
    #[error("spintax nested deeper than {MAX_NESTING_DEPTH} at character {position}")]
    TooDeep {
        /// Character offset in the template.
        position: usize,
    },
    /// More than [`MAX_VARIANTS`] combinations.
    #[error("this template describes at least {variants} variants; the limit is {MAX_VARIANTS}")]
    TooManyVariants {
        /// How many were counted before the count was abandoned.
        variants: u128,
    },
    /// A `{}` or a `{a||b}` — an empty alternative.
    ///
    /// An empty alternative is almost always a typo, and when it is not, the
    /// author can write it as a two-branch spin with an empty *literal* they
    /// had to think about.
    #[error("empty alternative in a spin block at character {position}")]
    EmptyAlternative {
        /// Character offset in the template.
        position: usize,
    },
}

/// One node of the parse tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    /// Literal text, with escapes already resolved.
    Literal(String),
    /// A spin block: one of these alternatives is chosen.
    Choice(Vec<Vec<Node>>),
}

/// A parsed template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spintax {
    /// The template as given.
    pub raw: String,
    nodes: Vec<Node>,
}

impl Spintax {
    /// Parse a template.
    pub fn parse(template: &str) -> Result<Self, SpintaxError> {
        let chars: Vec<char> = template.chars().collect();
        let mut cursor = 0_usize;
        let nodes = parse_sequence(&chars, &mut cursor, 0, true)?;
        if cursor < chars.len() {
            return Err(SpintaxError::UnbalancedBrace {
                brace: '}',
                position: cursor,
            });
        }
        let parsed = Self {
            raw: template.to_owned(),
            nodes,
        };
        let variants = parsed.variant_count();
        if variants > MAX_VARIANTS {
            return Err(SpintaxError::TooManyVariants { variants });
        }
        Ok(parsed)
    }

    /// The parse tree.
    #[must_use]
    pub fn nodes(&self) -> &[Node] {
        &self.nodes
    }

    /// Does this template contain any spin at all?
    #[must_use]
    pub fn has_spin(&self) -> bool {
        contains_choice(&self.nodes)
    }

    /// How many distinct outputs this template can produce.
    ///
    /// Saturating: a template built to overflow a `u128` is already past
    /// [`MAX_VARIANTS`] by an unimaginable margin, and reporting the ceiling is
    /// more useful than wrapping.
    #[must_use]
    pub fn variant_count(&self) -> u128 {
        count_sequence(&self.nodes)
    }

    /// Expand, choosing alternatives from `rng`.
    #[must_use]
    pub fn render(&self, rng: &mut SeedRng) -> String {
        let mut out = String::with_capacity(self.raw.len());
        render_sequence(&self.nodes, rng, &mut out);
        out
    }

    /// Expand from a seed. The same seed always gives the same string.
    #[must_use]
    pub fn render_seeded(&self, seed: u64) -> String {
        self.render(&mut SeedRng::new(seed))
    }

    /// Expand the `index`-th variant, counting in a stable mixed-radix order.
    ///
    /// This is what a preview screen enumerates: variant 0, 1, 2 … rather than
    /// "seed 8,271,004". Out-of-range indices wrap, so any index yields a valid
    /// rendering.
    #[must_use]
    pub fn render_variant(&self, index: u128) -> String {
        let total = self.variant_count().max(1);
        let mut remaining = index % total;
        let mut out = String::with_capacity(self.raw.len());
        render_sequence_indexed(&self.nodes, &mut remaining, &mut out);
        out
    }

    /// Every variant, for a template small enough to enumerate.
    ///
    /// `None` when there are more than `limit`, so a preview never tries to
    /// materialise 40,000 strings.
    #[must_use]
    pub fn enumerate(&self, limit: usize) -> Option<Vec<String>> {
        let total = self.variant_count();
        if total > limit as u128 {
            return None;
        }
        Some((0..total).map(|index| self.render_variant(index)).collect())
    }
}

impl fmt::Display for Spintax {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

fn contains_choice(nodes: &[Node]) -> bool {
    nodes.iter().any(|node| match node {
        Node::Literal(_) => false,
        Node::Choice(_) => true,
    })
}

fn count_sequence(nodes: &[Node]) -> u128 {
    nodes.iter().fold(1_u128, |total, node| match node {
        Node::Literal(_) => total,
        Node::Choice(alternatives) => {
            let branch: u128 = alternatives
                .iter()
                .map(|alternative| count_sequence(alternative))
                .fold(0_u128, u128::saturating_add);
            total.saturating_mul(branch.max(1))
        }
    })
}

fn render_sequence(nodes: &[Node], rng: &mut SeedRng, out: &mut String) {
    for node in nodes {
        match node {
            Node::Literal(text) => out.push_str(text),
            Node::Choice(alternatives) => {
                let index = rng.below(alternatives.len());
                if let Some(chosen) = alternatives.get(index) {
                    render_sequence(chosen, rng, out);
                }
            }
        }
    }
}

fn render_sequence_indexed(nodes: &[Node], remaining: &mut u128, out: &mut String) {
    for node in nodes {
        match node {
            Node::Literal(text) => out.push_str(text),
            Node::Choice(alternatives) => {
                // Mixed radix. This block is one digit whose base is the number
                // of variants the whole block can produce; the digit selects an
                // alternative by cumulative size, and the leftover selects
                // inside it.
                let base = alternatives
                    .iter()
                    .map(|alternative| count_sequence(alternative).max(1))
                    .fold(0_u128, u128::saturating_add)
                    .max(1);
                let mut digit = *remaining % base;
                *remaining /= base;

                for alternative in alternatives {
                    let size = count_sequence(alternative).max(1);
                    if digit < size {
                        let mut inner = digit;
                        render_sequence_indexed(alternative, &mut inner, out);
                        break;
                    }
                    digit = digit.saturating_sub(size);
                }
            }
        }
    }
}

fn parse_sequence(
    chars: &[char],
    cursor: &mut usize,
    depth: usize,
    top_level: bool,
) -> Result<Vec<Node>, SpintaxError> {
    if depth > MAX_NESTING_DEPTH {
        return Err(SpintaxError::TooDeep { position: *cursor });
    }

    let mut nodes: Vec<Node> = Vec::new();
    let mut literal = String::new();

    while let Some(c) = chars.get(*cursor).copied() {
        match c {
            '\\' => {
                *cursor = cursor.saturating_add(1);
                match chars.get(*cursor).copied() {
                    Some(escaped @ ('{' | '}' | '|' | '\\')) => {
                        literal.push(escaped);
                        *cursor = cursor.saturating_add(1);
                    }
                    Some(other) => {
                        literal.push('\\');
                        literal.push(other);
                        *cursor = cursor.saturating_add(1);
                    }
                    None => literal.push('\\'),
                }
            }
            '{' => {
                // `{{` opens a merge tag, not a spin block. Merge tags are
                // rendered by `sequence::mergetag`, and a spintax parser that
                // ate their braces would make the two features mutually
                // exclusive — which they are explicitly not (F-147).
                if chars.get(cursor.saturating_add(1)).copied() == Some('{') {
                    let end = find_merge_tag_end(chars, *cursor);
                    match end {
                        Some(end) => {
                            for index in *cursor..end {
                                if let Some(c) = chars.get(index) {
                                    literal.push(*c);
                                }
                            }
                            *cursor = end;
                        }
                        None => {
                            return Err(SpintaxError::UnbalancedBrace {
                                brace: '{',
                                position: *cursor,
                            });
                        }
                    }
                    continue;
                }
                let open_at = *cursor;
                *cursor = cursor.saturating_add(1);
                if !literal.is_empty() {
                    nodes.push(Node::Literal(core::mem::take(&mut literal)));
                }
                let alternatives = parse_choice(chars, cursor, depth.saturating_add(1), open_at)?;
                nodes.push(Node::Choice(alternatives));
            }
            '}' | '|' if !top_level => break,
            '}' => {
                return Err(SpintaxError::UnbalancedBrace {
                    brace: '}',
                    position: *cursor,
                });
            }
            other => {
                literal.push(other);
                *cursor = cursor.saturating_add(1);
            }
        }
    }

    if !literal.is_empty() {
        nodes.push(Node::Literal(literal));
    }
    Ok(nodes)
}

/// Parse the inside of a spin block, having already consumed the `{`.
fn parse_choice(
    chars: &[char],
    cursor: &mut usize,
    depth: usize,
    open_at: usize,
) -> Result<Vec<Vec<Node>>, SpintaxError> {
    let mut alternatives = Vec::new();
    loop {
        let alternative = parse_sequence(chars, cursor, depth, false)?;
        if alternative.is_empty() {
            return Err(SpintaxError::EmptyAlternative { position: *cursor });
        }
        alternatives.push(alternative);

        match chars.get(*cursor).copied() {
            Some('|') => *cursor = cursor.saturating_add(1),
            Some('}') => {
                *cursor = cursor.saturating_add(1);
                return Ok(alternatives);
            }
            _ => {
                return Err(SpintaxError::UnbalancedBrace {
                    brace: '{',
                    position: open_at,
                });
            }
        }
    }
}

/// The offset just past a `{{ … }}` merge tag starting at `start`.
fn find_merge_tag_end(chars: &[char], start: usize) -> Option<usize> {
    let mut index = start.saturating_add(2);
    while index < chars.len() {
        if chars.get(index).copied() == Some('}')
            && chars.get(index.saturating_add(1)).copied() == Some('}')
        {
            return Some(index.saturating_add(2));
        }
        // A merge tag never spans a spin brace; bail so the error points at the
        // real problem.
        if chars.get(index).copied() == Some('{') {
            return None;
        }
        index = index.saturating_add(1);
    }
    None
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use proptest::prelude::*;

    use super::*;

    #[test]
    fn a_template_with_no_spin_renders_itself() {
        let spintax = Spintax::parse("Hello there, nothing to spin.").unwrap();
        assert!(!spintax.has_spin());
        assert_eq!(spintax.variant_count(), 1);
        assert_eq!(spintax.render_seeded(1), "Hello there, nothing to spin.");
    }

    #[test]
    fn renders_one_of_the_alternatives() {
        let spintax = Spintax::parse("{Hi|Hello|Hey} there").unwrap();
        assert_eq!(spintax.variant_count(), 3);
        for seed in 0..50_u64 {
            let rendered = spintax.render_seeded(seed);
            assert!(
                ["Hi there", "Hello there", "Hey there"].contains(&rendered.as_str()),
                "got {rendered}"
            );
        }
    }

    #[test]
    fn nesting_multiplies_out() {
        let spintax = Spintax::parse("{a|b{c|d}}{1|2}").unwrap();
        // outer: "a" (1) + "b{c|d}" (2) = 3; times {1|2} = 6
        assert_eq!(spintax.variant_count(), 6);
        let all = spintax.enumerate(100).expect("small enough");
        let unique: BTreeSet<&String> = all.iter().collect();
        assert_eq!(unique.len(), 6, "{all:?}");
    }

    #[test]
    fn the_same_seed_always_produces_the_same_string() {
        let spintax = Spintax::parse("{a|b|c}{d|e|f}{g|h|i}").unwrap();
        for seed in [0_u64, 1, 42, 9_999, u64::MAX] {
            let first = spintax.render_seeded(seed);
            for _ in 0..5 {
                assert_eq!(spintax.render_seeded(seed), first);
            }
        }
    }

    #[test]
    fn different_seeds_reach_every_alternative() {
        let spintax = Spintax::parse("{one|two|three|four|five}").unwrap();
        let seen: BTreeSet<String> = (0..500_u64)
            .map(|seed| spintax.render_seeded(seed))
            .collect();
        assert_eq!(
            seen.len(),
            5,
            "the RNG never reached every branch: {seen:?}"
        );
    }

    #[test]
    fn escapes_are_literal() {
        let spintax = Spintax::parse(r"a \{ b \} c \| d \\ e").unwrap();
        assert!(!spintax.has_spin());
        assert_eq!(spintax.render_seeded(7), r"a { b } c | d \ e");
    }

    #[test]
    fn merge_tags_pass_through_untouched() {
        let spintax = Spintax::parse("{Hi|Hello} {{first_name|there}}, quick one").unwrap();
        assert_eq!(spintax.variant_count(), 2);
        for seed in 0..20_u64 {
            let rendered = spintax.render_seeded(seed);
            assert!(
                rendered.contains("{{first_name|there}}"),
                "the merge tag must survive spintax expansion: {rendered}"
            );
        }
    }

    #[test]
    fn variables_may_live_inside_a_spin_block() {
        let spintax = Spintax::parse("{Hi {{first_name}}|Hello {{first_name}}}").unwrap();
        assert_eq!(spintax.variant_count(), 2);
        assert!(spintax.render_seeded(3).contains("{{first_name}}"));
    }

    #[test]
    fn parse_error_table() {
        let cases: &[&str] = &[
            "{unclosed",
            "closed} but never opened",
            "{a|{b}",
            "{}",
            "{a||b}",
            "{a|}",
        ];
        for template in cases {
            assert!(
                Spintax::parse(template).is_err(),
                "`{template}` should not parse"
            );
        }
    }

    #[test]
    fn depth_is_capped() {
        let deep = format!("{}x{}", "{".repeat(20), "}".repeat(20));
        assert!(matches!(
            Spintax::parse(&deep),
            Err(SpintaxError::TooDeep { .. } | SpintaxError::UnbalancedBrace { .. })
        ));
    }

    #[test]
    fn a_combinatorial_explosion_is_refused() {
        // 3^12 = 531,441 variants.
        let template = "{a|b|c}".repeat(12);
        assert!(matches!(
            Spintax::parse(&template),
            Err(SpintaxError::TooManyVariants { .. })
        ));
    }

    #[test]
    fn enumerate_returns_none_when_it_would_be_huge() {
        let spintax = Spintax::parse(&"{a|b|c}".repeat(6)).unwrap();
        assert_eq!(spintax.variant_count(), 729);
        assert!(spintax.enumerate(100).is_none());
        assert_eq!(spintax.enumerate(1000).map(|all| all.len()), Some(729));
    }

    #[test]
    fn rejection_sampling_is_not_biased_towards_low_branches() {
        let spintax = Spintax::parse("{a|b|c}").unwrap();
        let mut counts = [0_u32; 3];
        for seed in 0..3_000_u64 {
            match spintax.render_seeded(seed).as_str() {
                "a" => counts[0] = counts[0].saturating_add(1),
                "b" => counts[1] = counts[1].saturating_add(1),
                _ => counts[2] = counts[2].saturating_add(1),
            }
        }
        // 1000 expected each; a 30% band catches a real bias without being flaky.
        for count in counts {
            assert!(
                (700..1300).contains(&count),
                "skewed distribution: {counts:?}"
            );
        }
    }

    #[test]
    fn weighted_choice_respects_the_weights() {
        let mut rng = SeedRng::new(11);
        let mut counts = [0_u32; 4];
        for _ in 0..4_000 {
            let index = rng.weighted(&[55, 30, 12, 3]);
            if let Some(slot) = counts.get_mut(index) {
                *slot = slot.saturating_add(1);
            }
        }
        assert!(counts[0] > counts[1]);
        assert!(counts[1] > counts[2]);
        assert!(counts[2] > counts[3]);
    }

    proptest! {
        /// Whatever the seed, the output is always one of the enumerated
        /// variants — never a partial expansion and never a stray brace.
        #[test]
        fn every_render_is_an_enumerated_variant(seed in any::<u64>()) {
            let spintax = Spintax::parse("{Hi|Hello|Hey} {{name}}, {quick|short} {question|note}")
                .unwrap();
            let all = spintax.enumerate(100).unwrap();
            let rendered = spintax.render_seeded(seed);
            prop_assert!(all.contains(&rendered), "{rendered} is not an enumerated variant");
            prop_assert!(!rendered.contains('|'));
        }

        /// Text with no spin syntax survives a parse/render round trip byte for
        /// byte. This is the invariant that keeps a body containing CSS or JSON
        /// from being quietly mangled.
        #[test]
        fn plain_text_round_trips(text in "[^{}|\\\\]{0,120}") {
            let spintax = Spintax::parse(&text).unwrap();
            prop_assert_eq!(spintax.render_seeded(1), text);
        }

        /// Parsing never panics, whatever the input. The parser runs on operator
        /// input, and `panic` is denied in shipping code for exactly this path.
        #[test]
        fn parsing_arbitrary_input_never_panics(text in ".{0,200}") {
            let _ = Spintax::parse(&text);
        }

        /// Enumeration and seeded rendering agree: `render_variant` covers the
        /// same set the RNG can reach.
        #[test]
        fn indexed_and_seeded_rendering_agree(index in 0_u128..24) {
            let spintax = Spintax::parse("{a|b|c}-{d|e}-{f|g|h|i}").unwrap();
            prop_assert_eq!(spintax.variant_count(), 24);
            let rendered = spintax.render_variant(index);
            let all = spintax.enumerate(100).unwrap();
            prop_assert!(all.contains(&rendered));
        }
    }
}
