//! `/problems/{code}` — the dereferenceable target of every `type` URI.
//!
//! Every problem document this API returns has
//! `"type": "/problems/<code>"`. RFC 9457 §3.1 permits a relative reference,
//! and a relative reference is the right choice here: a self-hosted install
//! must not need to reach a vendor domain to explain an error, and no product
//! domain is committed (`PRODUCT.md` § Explicitly undecided).
//!
//! That makes this route load-bearing rather than decorative. If it 404s, every
//! `type` URI in the API points at nothing.
//!
//! The page is deliberately plain HTML with inline styling and no assets: it has
//! to render for somebody debugging a broken instance, which is exactly when the
//! app bundle may not be serving.

use axum::extract::Path;
use axum::response::{Html, IntoResponse, Response};
use http::{HeaderValue, StatusCode, header};

use std::fmt::Write as _;

use crate::error::ErrorCode;

/// `GET /problems/{code}`.
pub async fn page(Path(code): Path<String>) -> Response {
    match ErrorCode::parse(&code) {
        Some(code) => (
            [(
                header::CACHE_CONTROL,
                // Codes never change once shipped, so this page is genuinely
                // cacheable — one of the few things here that is.
                HeaderValue::from_static("public, max-age=3600"),
            )],
            Html(render(code)),
        )
            .into_response(),
        None => (StatusCode::NOT_FOUND, Html(render_unknown(&code))).into_response(),
    }
}

/// `GET /problems` — the whole catalogue.
pub async fn index() -> Response {
    let mut rows = String::new();
    for code in ErrorCode::ALL {
        let _ = write!(
            rows,
            "<tr><td><a href=\"/problems/{code}\"><code>{code}</code></a></td>\
             <td>{}</td><td>{}</td></tr>",
            code.status().as_u16(),
            escape(code.title())
        );
    }
    Html(shell(
        "Error codes",
        &format!(
            "<h1>Error codes</h1>\
             <p>Every error this API returns carries a stable <code>code</code>. \
             Branch on it — not on the status, and not on the wording of \
             <code>title</code> or <code>detail</code>.</p>\
             <table><thead><tr><th>Code</th><th>Status</th><th>Meaning</th></tr></thead>\
             <tbody>{rows}</tbody></table>"
        ),
    ))
    .into_response()
}

fn render(code: ErrorCode) -> String {
    let status = code.status();
    let reason = status.canonical_reason().unwrap_or("");
    shell(
        code.as_str(),
        &format!(
            "<p><a href=\"/problems\">← all error codes</a></p>\
             <h1><code>{code}</code></h1>\
             <p class=\"status\">HTTP {} {}</p>\
             <p>{}</p>\
             <h2>What a client should do</h2><p>{}</p>\
             <h2>Where the detail is</h2>\
             <p>The response body is an <code>application/problem+json</code> document. \
             Its <code>detail</code> member explains this particular failure, and \
             <code>errors[]</code> — when present — names the exact fields by \
             <a href=\"https://www.rfc-editor.org/rfc/rfc6901\">JSON Pointer</a>. \
             Every response also carries <code>request_id</code>; quote it and an \
             operator can find the exact log line.</p>",
            status.as_u16(),
            escape(reason),
            escape(code.title()),
            guidance(code)
        ),
    )
}

fn render_unknown(code: &str) -> String {
    shell(
        "Unknown error code",
        &format!(
            "<h1>Unknown error code</h1>\
             <p><code>{}</code> is not an error code this instance issues. \
             It may belong to a newer version, or the link may be mistyped.</p>\
             <p><a href=\"/problems\">See every code this instance can return.</a></p>",
            escape(code)
        ),
    )
}

/// What a client should actually do, by status class.
fn guidance(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::RateLimited => {
            "Wait for <code>Retry-After</code> seconds, then retry with exponential backoff \
             and full jitter. <code>RateLimit-Policy</code> names every policy that was \
             evaluated, so you can tell whether the workspace or your own key is the \
             constraint."
        }
        ErrorCode::IdempotencyKeyInFlight => {
            "The first request with this key is still running. Retry after a second with \
             the same key — you will get its response, not a second execution."
        }
        ErrorCode::IdempotencyKeyReuse => {
            "Generate a new <code>Idempotency-Key</code>. Reuse a key only when retrying \
             the byte-identical request."
        }
        ErrorCode::CursorInvalid | ErrorCode::CursorMismatch => {
            "Start again from the first page. A cursor is bound to the sort, the order and \
             the filter set it was issued for, so changing any of them invalidates it."
        }
        ErrorCode::NotFound => {
            "This is also the answer for a resource that exists in another workspace — the \
             API never confirms the existence of something you cannot see. Check the id and \
             the workspace you are acting for."
        }
        _ => match code.status().as_u16() {
            400..=499 if code.status() == StatusCode::UNPROCESSABLE_ENTITY => {
                "Fix the request and send it again. Retrying it unchanged will fail \
                 identically."
            }
            401 => {
                "Present a valid credential. A session cookie and a bearer token must \
                    not both be sent."
            }
            403 => {
                "The credential is valid but does not permit this. The body names the \
                    role or scope required."
            }
            400..=499 => {
                "Fix the request and send it again. Retrying it unchanged will fail \
                 identically."
            }
            503 => "Retry with exponential backoff, honouring <code>Retry-After</code>.",
            _ => {
                "This is a fault on our side. Quote the <code>request_id</code> from the \
                  response when reporting it — it identifies the exact log line."
            }
        },
    }
}

fn shell(title: &str, body: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <meta name=\"robots\" content=\"noindex\">\
         <title>{} · outhey</title><style>{}</style></head>\
         <body><main>{body}</main></body></html>",
        escape(title),
        STYLE
    )
}

const STYLE: &str = "\
:root{color-scheme:light dark}\
body{font:16px/1.6 ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif;\
margin:0;padding:2.5rem 1.25rem;display:flex;justify-content:center}\
main{max-width:44rem;width:100%}\
h1{font-size:1.6rem;margin:0 0 .25rem}h2{font-size:1.05rem;margin:1.75rem 0 .35rem}\
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.92em;\
background:color-mix(in srgb,currentColor 10%,transparent);padding:.1em .35em;border-radius:.25em}\
h1 code{background:none;padding:0;font-size:1em}\
.status{opacity:.7;margin:0 0 1rem}\
table{border-collapse:collapse;width:100%;margin-top:1rem}\
th,td{text-align:left;padding:.35rem .5rem;border-bottom:1px solid \
color-mix(in srgb,currentColor 15%,transparent);vertical-align:top}\
a{color:inherit}";

/// Escape the five characters that matter in HTML text and attributes.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_known_code_renders_its_status_and_title() {
        let response = page(Path("validation_failed".to_owned())).await;
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(response.into_body(), 256 * 1024)
            .await
            .expect("body reads");
        let html = String::from_utf8_lossy(&bytes);
        assert!(html.contains("validation_failed"));
        assert!(html.contains("HTTP 422"));
        assert!(html.contains("One or more fields failed validation"));
    }

    #[tokio::test]
    async fn an_unknown_code_is_a_404_page_rather_than_a_blank() {
        let response = page(Path("no_such_code".to_owned())).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn the_index_lists_every_code() {
        let response = index().await;
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("body reads");
        let html = String::from_utf8_lossy(&bytes);
        for code in ErrorCode::ALL {
            assert!(
                html.contains(code.as_str()),
                "{code} is missing from the catalogue page"
            );
        }
    }

    #[test]
    fn every_code_has_a_page_so_no_type_uri_points_at_a_404() {
        // The whole reason `type` can be a relative reference.
        for code in ErrorCode::ALL {
            let html = render(*code);
            assert!(html.contains(code.as_str()));
            assert!(!guidance(*code).is_empty());
        }
    }

    #[tokio::test]
    async fn an_unknown_code_cannot_inject_html() {
        let response = page(Path("<script>alert(1)</script>".to_owned())).await;
        let bytes = axum::body::to_bytes(response.into_body(), 256 * 1024)
            .await
            .expect("body reads");
        let html = String::from_utf8_lossy(&bytes);
        assert!(!html.contains("<script>alert"));
        assert!(html.contains("&lt;script&gt;"));
    }

    #[test]
    fn escaping_covers_the_five_characters_that_matter() {
        assert_eq!(
            escape("<a href='x'>&\"</a>"),
            "&lt;a href=&#39;x&#39;&gt;&amp;&quot;&lt;/a&gt;"
        );
    }

    #[test]
    fn the_pages_are_noindex() {
        // They are error documentation, not marketing surface.
        assert!(shell("x", "y").contains("name=\"robots\" content=\"noindex\""));
    }
}
