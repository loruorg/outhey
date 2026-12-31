//! HTML sanitisation for inbound mail.
//!
//! **Inbound mail is hostile input.** A reply arriving in the unified inbox was
//! written by someone we have never met, it will be rendered inside an
//! authenticated session, and the session it renders in can create campaigns
//! and read every lead in the workspace. Every piece of inbound HTML passes
//! through here before it can reach a UI — no exceptions, no "just this one
//! preview field".
//!
//! # What is removed, and why each one
//!
//! | Removed | Attack |
//! |---|---|
//! | `<script>`, `<style>` and their **content** | Direct script execution; CSS-based data exfiltration |
//! | `<iframe>`, `<object>`, `<embed>`, `<form>`, `<svg>`, `<math>`, `<base>`, `<meta>`, `<link>` | Framed navigation, plugin content, credential-stealing forms, SVG script, `<base href>` hijack of every relative link on the page |
//! | Every `on*` attribute | `onerror=`, `onload=`, `onmouseover=` — the most common XSS shape in mail |
//! | Every scheme but `http`, `https` and `mailto` | `javascript:`, `data:text/html`, `vbscript:`, `file:` |
//! | Relative URLs | They resolve against **our** origin, turning a link in a stranger's email into a same-origin request |
//! | `style`, in the default profile | CSS `expression()`, `-moz-binding`, `behavior:` and `url()` beacons |
//! | Remote-loading `<img>`, unless enabled | A tracking pixel that reveals the operator's IP and read time (design-ops-security.md §10.9) |
//!
//! # Why `data:` is refused even for images
//!
//! `data:image/svg+xml` is an image by content type and a script host by
//! behaviour. Allowing `data:` for images means allowing it for that, and
//! distinguishing them by sniffing the payload is exactly the kind of clever
//! that loses.

use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::{Arc, Mutex};

/// How much HTML to keep.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Profile {
    /// Structure and links, no inline CSS, no remote loads. The default, and
    /// what the unified inbox renders.
    #[default]
    Safe,
    /// Adds a small allowlist of inline CSS properties, for operators who want
    /// replies to look closer to how they were sent.
    RichText,
    /// Adds remote `<img>`. Off by default; enabling it lets a sender learn
    /// when and from where a message was read.
    SafeWithRemoteImages,
}

impl Profile {
    const fn allows_remote_images(self) -> bool {
        matches!(self, Self::SafeWithRemoteImages)
    }

    const fn allows_inline_style(self) -> bool {
        matches!(self, Self::RichText)
    }
}

/// What sanitisation produced, and what it had to take out.
///
/// The counts are not decoration: "this message had 3 remote images blocked" is
/// what the "load remote content" prompt is built from, and a spike in
/// `blocked_attributes` across a workspace is worth an alert.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Sanitized {
    /// The safe HTML.
    pub html: String,
    /// How many attributes were dropped for an unsafe name or value.
    pub blocked_attributes: usize,
    /// How many remote-loading images were suppressed.
    pub blocked_remote_images: usize,
}

/// The tags whose *content* is discarded, not just their markup.
///
/// Leaving the text of a `<script>` behind would put the payload in the
/// document as visible text, which is merely ugly — but leaving the text of a
/// `<style>` behind puts a stylesheet in the DOM the moment anything
/// re-interprets it.
const CLEAN_CONTENT_TAGS: &[&str] = &[
    "script", "style", "iframe", "object", "embed", "form", "svg", "math", "noscript", "template",
    "base", "meta", "link", "title", "head", "applet", "frame", "frameset", "noframes",
];

/// Schemes a link may use.
const SAFE_SCHEMES: &[&str] = &["http", "https", "mailto"];

/// CSS properties permitted by [`Profile::RichText`].
///
/// Visual only. Nothing that can position an element over the page chrome
/// (`position`, `z-index`), load a resource (`background-image`, `content`), or
/// name a behaviour (`behavior`, `-moz-binding`, `filter`).
const SAFE_STYLE_PROPERTIES: &[&str] = &[
    "color",
    "background-color",
    "font-family",
    "font-size",
    "font-style",
    "font-weight",
    "text-align",
    "text-decoration",
    "line-height",
    "margin",
    "margin-top",
    "margin-bottom",
    "margin-left",
    "margin-right",
    "padding",
    "padding-top",
    "padding-bottom",
    "padding-left",
    "padding-right",
    "border",
    "border-color",
    "border-style",
    "border-width",
    "border-collapse",
    "vertical-align",
    "white-space",
];

/// Substrings that disqualify a `style` attribute outright.
///
/// Checked before ammonia's CSS parser rather than after: a property allowlist
/// keeps `width` and drops `behavior`, but `width: expression(alert(1))` is a
/// permitted property with a hostile value, and the cheapest correct answer is
/// to drop the whole attribute when any of these appear.
const STYLE_POISON: &[&str] = &[
    "expression(",
    "javascript:",
    "vbscript:",
    "-moz-binding",
    "behavior:",
    "url(",
    "@import",
    "\\65 xpression",
];

/// Sanitises inbound HTML.
#[derive(Debug, Clone, Copy, Default)]
pub struct Sanitizer {
    profile: Profile,
}

impl Sanitizer {
    /// A sanitiser with the given profile.
    #[must_use]
    pub const fn new(profile: Profile) -> Self {
        Self { profile }
    }

    /// The default: safe, no inline CSS, no remote loads.
    #[must_use]
    pub const fn safe() -> Self {
        Self::new(Profile::Safe)
    }

    /// Clean `html`.
    ///
    /// Never fails and never panics: ammonia's parser is the same one browsers
    /// use for error recovery, so every input — truncated tags, mismatched
    /// nesting, mojibake — produces *some* well-formed output. A sanitiser that
    /// could return an error would grow a caller that ignores it.
    #[must_use]
    pub fn clean(self, html: &str) -> Sanitized {
        let stats = Arc::new(Mutex::new(Stats::default()));
        let profile = self.profile;
        let filter_stats = Arc::clone(&stats);

        let mut builder = ammonia::Builder::default();
        builder
            .clean_content_tags(CLEAN_CONTENT_TAGS.iter().copied().collect())
            .url_schemes(SAFE_SCHEMES.iter().copied().collect())
            // A relative URL in a stranger's email resolves against our origin.
            .url_relative(ammonia::UrlRelative::Deny)
            .link_rel(Some("noopener noreferrer nofollow"))
            .strip_comments(true)
            // Conditional comments are how `<!--[if IE]><script>` gets past a
            // naive filter, and mail is full of Outlook conditionals.
            .id_prefix(Some("mail-"))
            .generic_attributes(["lang", "title", "dir"].into_iter().collect());

        if profile.allows_inline_style() {
            builder
                .add_generic_attributes(["style"])
                .filter_style_properties(SAFE_STYLE_PROPERTIES.iter().copied().collect());
        }

        if !profile.allows_remote_images() {
            // Removing the tag rather than blanking `src` means no request is
            // made even by a browser that prefetches.
            builder.rm_tags(["img"]);
        }

        builder.attribute_filter(move |element, attribute, value| {
            let verdict = filter_attribute(element, attribute, value, profile);
            if let Ok(mut stats) = filter_stats.lock() {
                match verdict {
                    Verdict::Keep => {}
                    Verdict::Drop => stats.blocked_attributes += 1,
                    Verdict::DropImage => {
                        stats.blocked_attributes += 1;
                        stats.blocked_remote_images += 1;
                    }
                }
            }
            match verdict {
                Verdict::Keep => Some(Cow::Borrowed(value)),
                Verdict::Drop | Verdict::DropImage => None,
            }
        });

        let cleaned = builder.clean(html).to_string();
        let counted = stats.lock().map(|stats| *stats).unwrap_or_default();
        let removed_images = counted
            .blocked_remote_images
            .max(if profile.allows_remote_images() {
                0
            } else {
                count_images(html)
            });

        Sanitized {
            html: cleaned,
            blocked_attributes: counted.blocked_attributes,
            blocked_remote_images: removed_images,
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct Stats {
    blocked_attributes: usize,
    blocked_remote_images: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Keep,
    Drop,
    DropImage,
}

/// The belt to ammonia's braces.
///
/// ammonia already drops unlisted attributes, so an `onerror` never reaches
/// here. This runs anyway, because the allowlist is configuration and this is
/// an invariant, and the two failing independently is the point.
fn filter_attribute(element: &str, attribute: &str, value: &str, profile: Profile) -> Verdict {
    let name = attribute.to_ascii_lowercase();

    // Event handlers, in every spelling.
    if name.starts_with("on") {
        return Verdict::Drop;
    }
    // `srcdoc` is a whole HTML document smuggled into an attribute; `formaction`
    // and `xlink:href` are the two that reintroduce navigation.
    if matches!(
        name.as_str(),
        "srcdoc" | "formaction" | "action" | "xlink:href" | "ping" | "background" | "dynsrc"
    ) {
        return Verdict::Drop;
    }

    if name == "style" {
        if !profile.allows_inline_style() {
            return Verdict::Drop;
        }
        let folded = fold(value);
        if STYLE_POISON.iter().any(|bad| folded.contains(bad)) {
            return Verdict::Drop;
        }
        return Verdict::Keep;
    }

    if matches!(name.as_str(), "href" | "src" | "cite" | "poster" | "srcset") {
        if !scheme_is_safe(value) {
            return if element == "img" {
                Verdict::DropImage
            } else {
                Verdict::Drop
            };
        }
        if element == "img" && !profile.allows_remote_images() && is_remote(value) {
            return Verdict::DropImage;
        }
    }

    Verdict::Keep
}

/// Normalise a value the way a browser would before deciding what it means.
///
/// Removes every character a URL parser ignores — tabs, newlines, NULs and
/// leading whitespace — because `java\tscript:alert(1)` and
/// `java\0script:alert(1)` both execute and neither one contains the substring
/// `javascript:`.
fn fold(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '\0' && *c != '\u{feff}')
        .collect::<String>()
        .to_ascii_lowercase()
}

/// Is this URL's scheme one we allow?
///
/// A value with no `:` before the first `/`, `?` or `#` is scheme-relative or
/// path-relative and is left to ammonia's `UrlRelative::Deny`.
fn scheme_is_safe(value: &str) -> bool {
    let folded = fold(value);
    let Some(colon) = folded.find(':') else {
        return true;
    };
    // `/path:with:colons` and `?a=b:c` have no scheme.
    let before = folded.get(..colon).unwrap_or_default();
    if before.contains('/') || before.contains('?') || before.contains('#') {
        return true;
    }
    SAFE_SCHEMES.contains(&before)
}

/// Would loading this URL make a request to somebody else's server?
fn is_remote(value: &str) -> bool {
    let folded = fold(value);
    folded.starts_with("http://") || folded.starts_with("https://") || folded.starts_with("//")
}

/// Count `<img` occurrences, for the "images were blocked" prompt.
///
/// Deliberately crude: ammonia removes the whole tag before the attribute
/// filter can see it, so the only place left to count them is the input.
fn count_images(html: &str) -> usize {
    html.to_ascii_lowercase().matches("<img").count()
}

/// Reduce HTML to readable text.
///
/// Used for reply matching, previews and search — places where the markup is
/// noise. Runs the sanitiser first so a `<script>` body cannot become "text".
#[must_use]
pub fn to_text(html: &str) -> String {
    let mut builder = ammonia::Builder::empty();
    builder
        .clean_content_tags(CLEAN_CONTENT_TAGS.iter().copied().collect::<HashSet<_>>())
        .strip_comments(true);
    let stripped = builder.clean(html).to_string();

    let mut out = String::with_capacity(stripped.len());
    let mut last_was_space = true;
    for ch in stripped.chars() {
        if ch.is_whitespace() {
            if !last_was_space {
                out.push(' ');
                last_was_space = true;
            }
        } else {
            out.push(ch);
            last_was_space = false;
        }
    }
    out.trim().to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clean(html: &str) -> String {
        Sanitizer::safe().clean(html).html
    }

    #[test]
    fn script_tags_and_their_content_are_gone() {
        let out = clean("<p>hi</p><script>alert(document.cookie)</script>");
        assert!(!out.contains("script"), "{out}");
        assert!(
            !out.contains("alert"),
            "the payload must not survive as text"
        );
        assert!(out.contains("hi"));
    }

    #[test]
    fn every_event_handler_spelling_is_dropped() {
        for html in [
            r#"<a href="https://example.com" onclick="steal()">x</a>"#,
            r#"<a href="https://example.com" ONCLICK="steal()">x</a>"#,
            r#"<a href="https://example.com" OnMouseOver="steal()">x</a>"#,
            r#"<div onerror="steal()">x</div>"#,
            r"<p onload=steal()>x</p>",
        ] {
            let out = clean(html);
            assert!(
                !out.to_ascii_lowercase().contains("steal"),
                "{html} -> {out}"
            );
            assert!(!out.to_ascii_lowercase().contains("on"), "{html} -> {out}");
        }
    }

    #[test]
    fn javascript_urls_are_refused_in_every_obfuscation() {
        for href in [
            "javascript:alert(1)",
            "JaVaScRiPt:alert(1)",
            "java\tscript:alert(1)",
            "java\nscript:alert(1)",
            " javascript:alert(1)",
            "\u{feff}javascript:alert(1)",
            "vbscript:msgbox(1)",
        ] {
            let out = clean(&format!(r#"<a href="{href}">click</a>"#));
            assert!(
                !out.to_ascii_lowercase().contains("script:"),
                "{href} survived as {out}"
            );
            assert!(!out.contains("alert"), "{href} survived as {out}");
        }
    }

    #[test]
    fn data_urls_are_refused_even_for_images() {
        let out = Sanitizer::new(Profile::SafeWithRemoteImages)
            .clean(r#"<img src="data:image/svg+xml;base64,PHN2Zz48c2NyaXB0Lz48L3N2Zz4=">"#)
            .html;
        assert!(!out.contains("data:"), "{out}");
    }

    #[test]
    fn iframes_objects_forms_and_svg_are_removed_with_their_content() {
        let out = clean(concat!(
            "<iframe src=\"https://evil.example\"></iframe>",
            "<object data=\"x.swf\"></object>",
            "<form action=\"https://evil.example\"><input name=\"pw\"></form>",
            "<svg><script>alert(1)</script></svg>",
            "<base href=\"https://evil.example/\">",
            "<p>kept</p>"
        ));
        for forbidden in ["iframe", "object", "form", "svg", "base href", "alert"] {
            assert!(!out.contains(forbidden), "{forbidden} survived in {out}");
        }
        assert!(out.contains("kept"));
    }

    #[test]
    fn css_expression_payloads_are_dropped_in_rich_text() {
        let rich = Sanitizer::new(Profile::RichText);
        for style in [
            "width: expression(alert(1))",
            "background: url(https://evil.example/pixel.gif)",
            "behavior: url(#default#time2)",
            "-moz-binding: url(https://evil.example/x.xml#xss)",
            "color: red; background-image: url('javascript:alert(1)')",
        ] {
            let out = rich.clean(&format!(r#"<p style="{style}">x</p>"#)).html;
            assert!(!out.contains("expression"), "{style} -> {out}");
            assert!(!out.contains("url("), "{style} -> {out}");
            assert!(!out.contains("binding"), "{style} -> {out}");
        }
    }

    #[test]
    fn safe_profile_drops_inline_style_entirely() {
        let out = clean(r#"<p style="color: red">x</p>"#);
        assert!(!out.contains("style"), "{out}");
    }

    #[test]
    fn rich_text_keeps_a_harmless_style() {
        let out = Sanitizer::new(Profile::RichText)
            .clean(r#"<p style="color: red; font-weight: bold">x</p>"#)
            .html;
        assert!(out.contains("color"), "{out}");
    }

    #[test]
    fn remote_images_are_blocked_and_counted_by_default() {
        let result = Sanitizer::safe().clean(
            r#"<p>hi</p><img src="https://track.example/p.gif?u=1"><img src="https://track.example/q.gif">"#,
        );
        assert!(!result.html.contains("img"), "{}", result.html);
        assert!(!result.html.contains("track.example"));
        assert_eq!(result.blocked_remote_images, 2);
    }

    #[test]
    fn remote_images_pass_when_the_operator_asks_for_them() {
        let result = Sanitizer::new(Profile::SafeWithRemoteImages)
            .clean(r#"<img src="https://cdn.example/logo.png" alt="logo">"#);
        assert!(result.html.contains("cdn.example"), "{}", result.html);
    }

    #[test]
    fn relative_urls_are_refused_because_they_target_our_origin() {
        let out = clean(r#"<a href="/admin/api-keys">click</a>"#);
        assert!(!out.contains("/admin/api-keys"), "{out}");
    }

    #[test]
    fn links_get_noopener_and_nofollow() {
        let out = clean(r#"<a href="https://example.com">x</a>"#);
        assert!(out.contains("noopener"), "{out}");
        assert!(out.contains("nofollow"), "{out}");
    }

    #[test]
    fn ids_are_namespaced_against_dom_clobbering() {
        let out = clean(r#"<div id="app">x</div>"#);
        assert!(!out.contains("id=\"app\""), "{out}");
    }

    #[test]
    fn srcdoc_and_formaction_are_dropped() {
        let out = clean(r#"<div srcdoc="<script>alert(1)</script>">x</div>"#);
        assert!(!out.contains("srcdoc"), "{out}");
    }

    #[test]
    fn malformed_input_still_produces_output() {
        for html in [
            "<p>unclosed",
            "<<<>>>",
            "<a href=",
            "<div><span></div></span>",
            "\u{0}\u{1}\u{2}",
        ] {
            let _ = clean(html);
        }
    }

    #[test]
    fn to_text_drops_markup_and_script_bodies() {
        let text = to_text("<p>Hello <b>there</b></p><script>alert(1)</script>");
        assert_eq!(text, "Hello there");
    }

    #[test]
    fn scheme_relative_urls_are_treated_as_remote() {
        assert!(is_remote("//evil.example/p.gif"));
        assert!(!is_remote("cid:part1"));
    }

    #[test]
    fn scheme_detection_does_not_trip_on_path_colons() {
        assert!(scheme_is_safe("/a/b:c"));
        assert!(scheme_is_safe("https://example.com/a:b"));
        assert!(!scheme_is_safe("file:///etc/passwd"));
    }
}
