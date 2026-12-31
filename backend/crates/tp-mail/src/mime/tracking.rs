//! The three edits tracking makes to a message body, as pure functions.
//!
//! Finding the links, swapping them for redirect URLs, and appending the open
//! pixel are text transformations with no database, no clock and no HTTP in
//! them. They live here, beside the builder, so the send path can decide *what*
//! to embed without also owning *how* a body is rewritten — and so both halves
//! are testable without a Postgres.
//!
//! # What is deliberately not decided here
//!
//! **Whether to track at all.** Open tracking is off by default in this product
//! and this module has no opinion that could turn it on: it appends a pixel
//! when it is handed a pixel URL and does nothing otherwise. The same goes for
//! link rewriting — [`rewrite_links`] rewrites exactly the URLs it is given a
//! replacement for and leaves every other URL alone. The policy lives with the
//! workspace settings, in `tp_app::services::send`.
//!
//! # Only `<a href>`, and only `http`/`https`
//!
//! A rewritten `<img src>` is a broken image, and a rewritten `mailto:`,
//! `tel:`, `#anchor` or `{{merge_tag}}` is a broken link. [`find_links`]
//! returns anchor targets with an absolute `http:` or `https:` scheme and
//! nothing else, and [`rewrite_links`] only ever substitutes inside an `href`
//! attribute value.
//!
//! # Why the plain-text part is rewritten too
//!
//! A `multipart/alternative` whose HTML part links to `track.acme.com` and
//! whose text part links to `acme.com` is a mismatch some filters score, and a
//! recipient reading the text part is untracked while the HTML reader is not —
//! which silently biases click rate towards HTML clients. Both parts get the
//! same treatment or neither does.

use std::sync::OnceLock;

use regex::Regex;

/// The most links one body will have rewritten.
///
/// Not a spam heuristic — a bound. Each rewritten link costs a `tracked_link`
/// slot and an HMAC, and a body with more than this many distinct destinations
/// is a newsletter template, not a cold email. Links past the cap are left
/// alone rather than dropped.
pub const MAX_TRACKED_LINKS: usize = 64;

/// One link found in a body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoundLink {
    /// The destination exactly as it appears in the body, undecoded.
    pub url: String,
    /// The anchor text, collapsed to a single line and trimmed. `None` for a
    /// URL that appeared only in the plain-text part, or for an anchor whose
    /// content is an image.
    pub label: Option<String>,
    /// Whether the HTML part contains it.
    pub in_html: bool,
    /// Whether the plain-text part contains it.
    pub in_text: bool,
}

/// Every `href` in the HTML part, in document order, matched against the URLs
/// in the plain-text part.
///
/// De-duplicated by exact string: two anchors to the same URL are one link and
/// one `tracked_link` slot, so a click on either is attributable to the same
/// destination. Order is stable — HTML document order first, then the URLs that
/// only the text part has — because the position in this list becomes
/// `tracked_link.link_index`, and a slot that moves between sends retargets a
/// link somebody already received.
#[must_use]
pub fn find_links(html: Option<&str>, text: Option<&str>) -> Vec<FoundLink> {
    let mut found: Vec<FoundLink> = Vec::new();

    if let Some(html) = html {
        let labels = anchor_labels(html);
        for url in href_targets(html) {
            let label = labels
                .iter()
                .find(|(target, _)| *target == url)
                .and_then(|(_, label)| label.clone());
            match found.iter_mut().find(|link| link.url == url) {
                Some(existing) => {
                    if existing.label.is_none() {
                        existing.label = label;
                    }
                }
                None => found.push(FoundLink {
                    url,
                    label,
                    in_html: true,
                    in_text: false,
                }),
            }
        }
    }

    if let Some(text) = text {
        for url in text_targets(text) {
            match found.iter_mut().find(|link| link.url == url) {
                Some(existing) => existing.in_text = true,
                None => found.push(FoundLink {
                    url,
                    label: None,
                    in_html: false,
                    in_text: true,
                }),
            }
        }
    }

    found
}

/// The result of rewriting one message body.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Rewritten {
    /// The HTML part, or `None` if there was none.
    pub html: Option<String>,
    /// The plain-text part, or `None` if there was none.
    pub text: Option<String>,
    /// How many distinct URLs were actually substituted.
    pub replaced: usize,
}

/// Swap each `(original, replacement)` pair wherever it appears as a link.
///
/// In HTML the substitution happens **only inside an `href` attribute value**,
/// so a URL that is also an image source or a piece of visible copy is left as
/// the author wrote it. In plain text the substitution is by longest match
/// first, which is what keeps `https://a.example` from eating the front of
/// `https://a.example/pricing`.
///
/// A pair whose original does not appear is not an error: the caller may have
/// minted a replacement for a link that another part dropped.
#[must_use]
pub fn rewrite_links(
    html: Option<&str>,
    text: Option<&str>,
    replacements: &[(String, String)],
) -> Rewritten {
    if replacements.is_empty() {
        return Rewritten {
            html: html.map(ToOwned::to_owned),
            text: text.map(ToOwned::to_owned),
            replaced: 0,
        };
    }

    // Longest first: a single pass that always takes the longest candidate at
    // each position cannot rewrite a prefix and strand the remainder.
    let mut ordered: Vec<&(String, String)> = replacements.iter().collect();
    ordered.sort_by(|left, right| {
        right
            .0
            .len()
            .cmp(&left.0.len())
            .then_with(|| left.0.cmp(&right.0))
    });

    let mut used: Vec<&str> = Vec::new();

    let html_out = html.map(|body| {
        let Some(pattern) = href_regex() else {
            return body.to_owned();
        };
        pattern
            .replace_all(body, |caps: &regex::Captures<'_>| {
                let verbatim = || {
                    caps.get(0)
                        .map_or_else(String::new, |whole| whole.as_str().to_owned())
                };
                let Some(target) = capture_target(caps).map(|raw| unescape_attribute(raw.trim()))
                else {
                    return verbatim();
                };
                match ordered.iter().find(|(from, _)| *from == target) {
                    Some((from, to)) => {
                        if !used.contains(&from.as_str()) {
                            used.push(from.as_str());
                        }
                        format!("href=\"{}\"", escape_attribute(to))
                    }
                    None => verbatim(),
                }
            })
            .into_owned()
    });

    let text_out = text.map(|body| {
        let (out, hit) = replace_longest_first(body, &ordered);
        for from in hit {
            if !used.contains(&from) {
                used.push(from);
            }
        }
        out
    });

    Rewritten {
        html: html_out,
        text: text_out,
        replaced: used.len(),
    }
}

/// Append the open pixel to an HTML body.
///
/// Placed immediately before `</body>` when there is one, and at the end
/// otherwise. Last, not first: a client that stops rendering partway through
/// has still shown the message, and a pixel at the top is fetched by more
/// preview panes than a pixel at the bottom — which inflates exactly the number
/// this product already says is unreliable.
///
/// The `<img>` carries `width`/`height`/`border` attributes as well as the
/// `style`, because several clients strip inline CSS and would otherwise draw a
/// broken-image placeholder in the middle of the message.
#[must_use]
pub fn embed_pixel(html: &str, pixel_url: &str) -> String {
    let tag = format!(
        "<img src=\"{}\" alt=\"\" width=\"1\" height=\"1\" border=\"0\" \
         style=\"display:block;width:1px;height:1px;border:0;outline:none\" />",
        escape_attribute(pixel_url)
    );
    match close_body_at(html) {
        Some(at) => {
            let (head, tail) = html.split_at_checked(at).unwrap_or((html, ""));
            format!("{head}{tag}{tail}")
        }
        None => format!("{html}{tag}"),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Internals
// ─────────────────────────────────────────────────────────────────────────────

// Each accessor hands back an `Option`, and every caller degrades to "no links
// were found" on `None`. The three patterns are literals and do compile, so
// `None` is unreachable — but the send path is the wrong place to prove that
// with an `expect`, and a message that goes out un-rewritten is a better
// failure than a message that does not go out.

/// `href="…"`, `href='…'` or `href=…`, case-insensitively.
fn href_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?is)href\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s'"<>`]+))"#).ok())
        .as_ref()
}

/// `<a …href=…>text</a>`, for the anchor text.
fn anchor_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?is)<a\s[^>]*?href\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s'"<>`]+))[^>]*>(.*?)</a\s*>"#,
        )
        .ok()
    })
    .as_ref()
}

/// A bare `http(s)` URL in a plain-text body.
fn text_url_regex() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)\bhttps?://[^\s<>"'`\\]+"#).ok())
        .as_ref()
}

/// Whichever alternation branch matched, as a string slice.
fn capture_target<'h>(caps: &regex::Captures<'h>) -> Option<&'h str> {
    caps.get(1)
        .or_else(|| caps.get(2))
        .or_else(|| caps.get(3))
        .map(|m| m.as_str())
}

/// Every `href` target with an `http`/`https` scheme, in document order.
fn href_targets(html: &str) -> Vec<String> {
    let Some(pattern) = href_regex() else {
        return Vec::new();
    };
    pattern
        .captures_iter(html)
        .filter_map(|caps| capture_target(&caps).map(ToOwned::to_owned))
        .map(|target| unescape_attribute(target.trim()))
        .filter(|target| is_http_url(target))
        .take(MAX_TRACKED_LINKS)
        .collect()
}

/// `(target, anchor text)` for every `<a>` that has both.
fn anchor_labels(html: &str) -> Vec<(String, Option<String>)> {
    let Some(pattern) = anchor_regex() else {
        return Vec::new();
    };
    pattern
        .captures_iter(html)
        .filter_map(|caps| {
            let target = unescape_attribute(capture_target(&caps)?.trim());
            let label = caps.get(4).map(|m| collapse(&strip_tags(m.as_str())));
            Some((target, label.filter(|text| !text.is_empty())))
        })
        .collect()
}

/// Every bare URL in a plain-text body, in order, trailing punctuation trimmed.
fn text_targets(text: &str) -> Vec<String> {
    let Some(pattern) = text_url_regex() else {
        return Vec::new();
    };
    pattern
        .find_iter(text)
        .map(|m| trim_trailing_punctuation(m.as_str()).to_owned())
        .filter(|target| is_http_url(target))
        .take(MAX_TRACKED_LINKS)
        .collect()
}

/// An absolute `http:` or `https:` URL, and nothing else.
///
/// A body full of `{{website}}` merge tags that did not render is the common
/// way a non-URL reaches here, and rewriting one produces a redirect to
/// nowhere signed by us.
fn is_http_url(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    (lower.starts_with("http://") || lower.starts_with("https://"))
        && !value.contains(['{', '}', '<', '>', ' ', '"'])
        && value.len() > "https://".len()
}

/// Drop the punctuation a sentence puts after a URL.
///
/// `See https://acme.com/pricing.` is a URL and a full stop, not a URL ending
/// in a dot. Brackets are only trimmed when unbalanced, so
/// `https://en.wikipedia.org/wiki/Foo_(bar)` survives.
fn trim_trailing_punctuation(url: &str) -> &str {
    let mut end = url;
    loop {
        let Some(last) = end.chars().next_back() else {
            return end;
        };
        let trimmable = match last {
            '.' | ',' | ';' | ':' | '!' | '?' | '"' | '\'' => true,
            ')' => end.matches('(').count() < end.matches(')').count(),
            ']' => end.matches('[').count() < end.matches(']').count(),
            _ => false,
        };
        if !trimmable {
            return end;
        }
        let Some(shorter) = end.get(..end.len().saturating_sub(last.len_utf8())) else {
            return end;
        };
        end = shorter;
    }
}

/// One pass over `body`, taking the longest matching original at each position.
fn replace_longest_first<'a>(
    body: &str,
    ordered: &[&'a (String, String)],
) -> (String, Vec<&'a str>) {
    let mut out = String::with_capacity(body.len());
    let mut hit: Vec<&'a str> = Vec::new();
    let mut rest = body;

    'outer: while !rest.is_empty() {
        for (from, to) in ordered.iter().copied() {
            if !from.is_empty() && rest.starts_with(from.as_str()) {
                out.push_str(to);
                if !hit.contains(&from.as_str()) {
                    hit.push(from.as_str());
                }
                rest = rest.get(from.len()..).unwrap_or("");
                continue 'outer;
            }
        }
        // No candidate here: copy one character and advance. Character, not
        // byte, so a multi-byte sequence is never split.
        let Some(next) = rest.chars().next() else {
            break;
        };
        out.push(next);
        rest = rest.get(next.len_utf8()..).unwrap_or("");
    }

    (out, hit)
}

/// The byte offset of the last `</body`, if the document has one.
fn close_body_at(html: &str) -> Option<usize> {
    html.to_ascii_lowercase().rfind("</body")
}

/// The five characters that would otherwise end an attribute value early.
fn escape_attribute(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// The inverse, for comparing an `href` value against a URL the caller holds.
///
/// Only the entities [`escape_attribute`] produces plus the numeric forms a
/// hand-written template is likely to contain. `&amp;` last, so `&amp;lt;`
/// round-trips to `&lt;` rather than to `<`.
fn unescape_attribute(value: &str) -> String {
    value
        .replace("&quot;", "\"")
        .replace("&#34;", "\"")
        .replace("&#39;", "'")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// Anchor text with its markup removed.
fn strip_tags(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut depth = 0_usize;
    for ch in html.chars() {
        match ch {
            '<' => depth = depth.saturating_add(1),
            '>' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(ch),
            _ => {}
        }
    }
    out
}

/// Whitespace collapsed to single spaces, trimmed, and cut to a length a report
/// column can render.
fn collapse(value: &str) -> String {
    let joined = value.split_whitespace().collect::<Vec<_>>().join(" ");
    let unescaped = unescape_attribute(&joined);
    match unescaped.char_indices().nth(200) {
        Some((at, _)) => unescaped.get(..at).unwrap_or(&unescaped).to_owned(),
        None => unescaped,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_anchor_targets_in_document_order_with_their_labels() {
        let html = r#"<p><a href="https://acme.example/pricing">See pricing</a> and
             <a href='https://acme.example/demo'><b>Book</b> a demo</a></p>"#;
        let links = find_links(Some(html), None);
        assert_eq!(links.len(), 2);
        assert_eq!(
            links.first().map(|link| link.url.as_str()),
            Some("https://acme.example/pricing")
        );
        assert_eq!(
            links.first().and_then(|link| link.label.as_deref()),
            Some("See pricing")
        );
        assert_eq!(
            links.get(1).and_then(|link| link.label.as_deref()),
            Some("Book a demo")
        );
    }

    #[test]
    fn ignores_everything_that_is_not_an_absolute_http_url() {
        let html = r##"<a href="mailto:x@acme.example">mail</a>
                       <a href="#top">top</a>
                       <a href="{{website}}">merge</a>
                       <a href="/relative">rel</a>
                       <a href="tel:+15550000">call</a>"##;
        assert!(find_links(Some(html), None).is_empty());
    }

    #[test]
    fn one_url_used_twice_is_one_slot() {
        let html = r#"<a href="https://a.example/x">one</a><a href="https://a.example/x">two</a>"#;
        assert_eq!(find_links(Some(html), None).len(), 1);
    }

    #[test]
    fn a_text_only_url_is_found_after_the_html_ones() {
        let html = r#"<a href="https://a.example/x">x</a>"#;
        let text = "x: https://a.example/x\nalso https://b.example/y";
        let links = find_links(Some(html), Some(text));
        assert_eq!(links.len(), 2);
        let first = links.first().expect("two links");
        assert!(first.in_html && first.in_text);
        let second = links.get(1).expect("two links");
        assert!(!second.in_html && second.in_text);
        assert_eq!(second.url, "https://b.example/y");
    }

    #[test]
    fn a_sentences_full_stop_is_not_part_of_the_url() {
        let links = find_links(None, Some("Read https://a.example/pricing."));
        assert_eq!(
            links.first().map(|link| link.url.as_str()),
            Some("https://a.example/pricing")
        );
    }

    #[test]
    fn balanced_brackets_survive_the_trim() {
        let links = find_links(None, Some("see https://a.example/wiki/Foo_(bar) now"));
        assert_eq!(
            links.first().map(|link| link.url.as_str()),
            Some("https://a.example/wiki/Foo_(bar)")
        );
    }

    #[test]
    fn rewriting_touches_href_values_and_not_image_sources() {
        let html = r#"<img src="https://a.example/x"><a href="https://a.example/x">x</a>"#;
        let pairs = vec![(
            "https://a.example/x".to_owned(),
            "https://t.example/c/tok".to_owned(),
        )];
        let out = rewrite_links(Some(html), None, &pairs);
        let html_out = out.html.expect("html in, html out");
        assert!(html_out.contains(r#"<img src="https://a.example/x">"#));
        assert!(html_out.contains(r#"href="https://t.example/c/tok""#));
        assert_eq!(out.replaced, 1);
    }

    #[test]
    fn a_prefix_url_does_not_eat_the_front_of_a_longer_one() {
        let text = "https://a.example and https://a.example/pricing";
        let pairs = vec![
            ("https://a.example".to_owned(), "https://t/c/1".to_owned()),
            (
                "https://a.example/pricing".to_owned(),
                "https://t/c/2".to_owned(),
            ),
        ];
        let out = rewrite_links(None, Some(text), &pairs);
        assert_eq!(out.text.as_deref(), Some("https://t/c/1 and https://t/c/2"));
        assert_eq!(out.replaced, 2);
    }

    #[test]
    fn a_url_with_no_replacement_is_left_exactly_as_written() {
        let html = r#"<a href="https://a.example/x">x</a><a href="https://b.example/y">y</a>"#;
        let pairs = vec![(
            "https://a.example/x".to_owned(),
            "https://t.example/c/1".to_owned(),
        )];
        let out = rewrite_links(Some(html), None, &pairs);
        let html_out = out.html.expect("html in, html out");
        assert!(html_out.contains(r#"href="https://b.example/y""#));
        assert_eq!(out.replaced, 1);
    }

    #[test]
    fn an_empty_replacement_set_returns_the_body_unchanged() {
        let html = "<p>hello</p>";
        let out = rewrite_links(Some(html), Some("hello"), &[]);
        assert_eq!(out.html.as_deref(), Some(html));
        assert_eq!(out.text.as_deref(), Some("hello"));
        assert_eq!(out.replaced, 0);
    }

    #[test]
    fn the_pixel_goes_last_inside_the_body() {
        let out = embed_pixel("<html><body><p>hi</p></body></html>", "https://t/o/tok.gif");
        assert!(out.ends_with("</body></html>"));
        assert!(out.contains(r#"<p>hi</p><img src="https://t/o/tok.gif""#));
    }

    #[test]
    fn a_fragment_without_a_body_element_still_gets_the_pixel() {
        let out = embed_pixel("<p>hi</p>", "https://t/o/tok.gif");
        assert!(out.starts_with("<p>hi</p><img "));
    }

    #[test]
    fn an_ampersand_in_a_pixel_url_is_escaped_into_the_attribute() {
        let out = embed_pixel("<p>hi</p>", "https://t/o/tok.gif?a=1&b=2");
        assert!(out.contains("a=1&amp;b=2"));
    }

    #[test]
    fn an_href_written_with_entities_is_matched_against_the_plain_url() {
        let html = r#"<a href="https://a.example/x?a=1&amp;b=2">x</a>"#;
        let links = find_links(Some(html), None);
        assert_eq!(
            links.first().map(|link| link.url.as_str()),
            Some("https://a.example/x?a=1&b=2")
        );
    }

    #[test]
    fn the_link_cap_is_a_ceiling_and_not_a_truncation_of_the_body() {
        use std::fmt::Write as _;
        let mut html = String::new();
        for index in 0..(MAX_TRACKED_LINKS + 10) {
            let _ = write!(html, r#"<a href="https://a.example/{index}">l{index}</a>"#);
        }
        let links = find_links(Some(&html), None);
        assert_eq!(links.len(), MAX_TRACKED_LINKS);
        // Nothing was rewritten, so the body still holds every original link.
        let out = rewrite_links(Some(&html), None, &[]);
        assert_eq!(out.html.as_deref(), Some(html.as_str()));
    }

    #[test]
    fn multibyte_text_survives_a_pass_with_no_matches() {
        let text = "héllo — https://a.example/x ☕";
        let pairs = vec![("https://zzz.example".to_owned(), "https://t/c/1".to_owned())];
        let out = rewrite_links(None, Some(text), &pairs);
        assert_eq!(out.text.as_deref(), Some(text));
    }
}
