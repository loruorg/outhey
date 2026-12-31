use reqwest::redirect::Policy;
use secrecy::{ExposeSecret as _, SecretString};
use serde_json::{Value, json};

pub(super) struct Mailer {
    account: String,
    token: SecretString,
}

impl Mailer {
    pub(super) fn configured() -> Option<Self> {
        let account = std::env::var("CLOUDFLARE_ACCOUNT_ID").ok()?;
        let token = std::env::var("CLOUDFLARE_EMAIL_TOKEN").ok()?;
        if account.len() != 32
            || !account.bytes().all(|b| b.is_ascii_hexdigit())
            || token.trim().is_empty()
        {
            return None;
        }
        Some(Self {
            account,
            token: token.into(),
        })
    }

    pub(super) async fn send(
        &self,
        address: &str,
        subject: &str,
        body: &str,
        from: Option<&str>,
        reply: Option<&str>,
    ) -> Result<(), Value> {
        // The provider can echo the destination or the link in an error.
        let error = || json!({"code": "mail_delivery", "message": "Check your email service credentials and sender domain."});
        let client = reqwest::Client::builder()
            .redirect(Policy::none())
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .map_err(|_| error())?;
        let response = client
            .post(format!(
                "https://api.cloudflare.com/client/v4/accounts/{}/email/sending/send",
                self.account
            ))
            .bearer_auth(self.token.expose_secret())
            .json(&payload(address, subject, body, from, reply))
            .send()
            .await
            .map_err(|_| error())?;
        if !response.status().is_success() {
            return Err(error());
        }
        let envelope = response.json::<Value>().await.map_err(|_| error())?;
        if envelope.get("success") != Some(&Value::Bool(true)) {
            return Err(error());
        }
        Ok(())
    }
}

fn payload(
    address: &str,
    subject: &str,
    body: &str,
    from: Option<&str>,
    reply: Option<&str>,
) -> Value {
    let from = from.unwrap_or("hello@outhey.com");
    let reply = reply.unwrap_or(if from == "hello@outhey.com" {
        "support@outhey.com"
    } else {
        from
    });
    let html = body
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
        .lines()
        .map(|line| {
            if line.starts_with("https://") && !line.contains(char::is_whitespace) {
                format!(r#"<a href="{line}">{line}</a>"#)
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("<br>\n");
    json!({
        "from": format!("Outhey <{from}>"),
        "to": address,
        "reply_to": reply,
        "subject": subject,
        "text": body,
        "html": format!("<p>{html}</p>"),
        "headers": {"Auto-Submitted": "auto-generated"}
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn links_keep_fragments_and_message_text_cannot_inject_markup() {
        let message = payload(
            "recipient@example.org",
            "Invitation",
            "<img>\nhttps://example.org/invite#token=x",
            Some("me@example.org"),
            None,
        );
        assert_eq!(message["reply_to"], "me@example.org");
        let html = message["html"].as_str().expect("HTML part");
        assert!(html.contains("&lt;img&gt;"));
        assert!(html.contains("href=\"https://example.org/invite#token=x\""));
        assert!(!html.contains("<img>"));
    }
}
