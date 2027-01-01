//! The one-line form of the mail relay, `TP_SMTP_URL`.

use anyhow::{Context as _, bail};
use percent_encoding::percent_decode_str;
use secrecy::{ExposeSecret as _, SecretString};

/// The same settings that `TP_SMTP_HOST` and its neighbours give one by one.
pub(super) struct Relay {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) username: Option<String>,
    pub(super) password: Option<SecretString>,
    pub(super) tls: &'static str,
}

/// Read `smtp://user:password@host:587` or `smtps://user:password@host:465`.
///
/// The value holds a password, so no error repeats any part of it.
pub(super) fn parse(raw: &SecretString) -> anyhow::Result<Relay> {
    let Ok(url) = url::Url::parse(raw.expose_secret()) else {
        bail!(
            "TP_SMTP_URL is not a URL. Use smtp://user:password@host:587 and write special \
             characters of the password as percent codes."
        );
    };
    let (tls, default_port) = match url.scheme() {
        "smtp" => ("starttls", 587),
        "smtps" => ("implicit", 465),
        _ => bail!("TP_SMTP_URL must start with smtp:// or smtps://."),
    };
    let Some(host) = url.host_str().filter(|host| !host.is_empty()) else {
        bail!("TP_SMTP_URL has no host.");
    };
    let decode = |part: &str| {
        percent_decode_str(part)
            .decode_utf8()
            .map(std::borrow::Cow::into_owned)
            .context("TP_SMTP_URL has a user name or a password that is not valid UTF-8.")
    };
    let username = Some(url.username()).filter(|name| !name.is_empty());
    Ok(Relay {
        host: host.to_owned(),
        port: url.port().unwrap_or(default_port),
        username: username.map(decode).transpose()?,
        password: url
            .password()
            .map(decode)
            .transpose()?
            .map(SecretString::from),
        tls,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "a test stops on the first surprise")]
mod tests {
    use super::*;

    fn relay(raw: &str) -> anyhow::Result<Relay> {
        parse(&SecretString::from(raw.to_owned()))
    }

    #[test]
    fn the_scheme_sets_the_encryption_and_the_port() {
        let start = relay("smtp://relay.example.org").unwrap();
        assert_eq!((start.tls, start.port), ("starttls", 587));
        assert!(start.username.is_none() && start.password.is_none());
        let implicit = relay("smtps://relay.example.org").unwrap();
        assert_eq!((implicit.tls, implicit.port), ("implicit", 465));
        assert_eq!(relay("smtp://relay.example.org:2525").unwrap().port, 2525);
    }

    #[test]
    fn credentials_are_decoded() {
        let relay = relay("smtp://alex%40example.org:p%2Fss%3A1@relay.example.org").unwrap();
        assert_eq!(relay.host, "relay.example.org");
        assert_eq!(relay.username.as_deref(), Some("alex@example.org"));
        assert_eq!(relay.password.unwrap().expose_secret(), "p/ss:1");
    }

    #[test]
    fn an_error_never_repeats_the_password() {
        for raw in [
            "https://alex:hunter2@relay.example.org",
            "alex:hunter2@relay",
            "smtp://alex:hunter2@",
        ] {
            let error = format!("{:#}", relay(raw).err().unwrap());
            assert!(
                error.contains("TP_SMTP_URL") && !error.contains("hunter2"),
                "{error}"
            );
        }
    }
}
