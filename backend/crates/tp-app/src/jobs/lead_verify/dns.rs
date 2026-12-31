//! Domain checks never probe a mailbox or send the local part to DNS.

use chrono::{DateTime, Duration, Utc};
use tp_db::tx::WorkspaceScope;
use tp_mail::dns::resolver::MultiResolver;

use super::{LocalVerdict, MxKnowledge, ProviderVerdict};
use crate::AppCtx;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Route {
    Mx,
    Fallback,
    NoMail,
    NoAnswer,
}

impl Route {
    pub(super) fn knowledge(self) -> MxKnowledge {
        match self {
            Self::Mx | Self::Fallback => MxKnowledge::Deliverable,
            Self::NoMail => MxKnowledge::NoMailExchanger,
            Self::NoAnswer => MxKnowledge::Unknown,
        }
    }

    pub(super) fn evidence(self, local: &LocalVerdict) -> ProviderVerdict {
        let raw_code = match self {
            Self::Mx => "mx",
            Self::Fallback => "address_fallback",
            Self::NoMail => "no_mail_route",
            Self::NoAnswer => "dns_unavailable",
        };
        ProviderVerdict {
            status: local.status,
            sub_status: local.sub_status,
            raw_code: Some(raw_code.to_owned()),
            mx_found: (self != Self::NoAnswer).then_some(self == Self::Mx),
            seg_detected: None,
            confidence: None,
            raw_response: None,
            reported_cost: None,
            reported_currency: None,
        }
    }
}

fn classify(mx: &[(u16, String)], fallback: bool) -> Route {
    if mx
        .iter()
        .any(|(_, host)| !host.trim_end_matches('.').is_empty())
    {
        Route::Mx
    } else if mx.is_empty() && fallback {
        Route::Fallback
    } else {
        // An explicit null MX rules out the implicit A/AAAA fallback.
        Route::NoMail
    }
}

async fn resolve(ctx: &AppCtx, domain: &str) -> Option<Route> {
    let config = &ctx.config().egress;
    if config.offline_mode {
        return None;
    }
    let resolvers = MultiResolver::build(&config.dns_resolvers, config.dns_timeout).ok()?;
    let resolver = resolvers.primary()?;
    let fqdn = format!("{domain}.");
    let mx = resolver.mx(&fqdn).await.ok()?;
    let fallback = mx.is_empty() && !resolver.lookup_ip(&fqdn).await.ok()?.is_empty();
    Some(classify(&mx, fallback))
}

pub(super) async fn check(
    ctx: &AppCtx,
    scope: &WorkspaceScope,
    domain: &str,
    now: DateTime<Utc>,
    enabled: bool,
) -> Result<Route, tp_db::DbError> {
    let saved: Option<(bool, bool)> = {
        let mut conn = scope.acquire(ctx.pool()).await?;
        sqlx::query_as(
            "select has_mx, has_a_fallback from domain_mx_cache
             where domain = $1 and expires_at > $2 and lookup_error is null",
        )
        .bind(domain)
        .bind(now)
        .fetch_optional(&mut *conn)
        .await?
    };
    if let Some((mx, fallback)) = saved {
        return Ok(match (mx, fallback) {
            (true, _) => Route::Mx,
            (false, true) => Route::Fallback,
            (false, false) => Route::NoMail,
        });
    }
    let suffix = domain.rsplit_once('.').map(|(_, suffix)| suffix);
    if !enabled
        || matches!(
            suffix,
            None | Some("invalid" | "test" | "localhost" | "local" | "example")
        )
    {
        return Ok(Route::NoAnswer);
    }
    let Ok(Some(route)) =
        tokio::time::timeout(std::time::Duration::from_secs(6), resolve(ctx, domain)).await
    else {
        // A timeout and a negative answer have different delivery consequences.
        return Ok(Route::NoAnswer);
    };
    let ttl = if route == Route::NoMail {
        Duration::minutes(15)
    } else {
        Duration::hours(1)
    };
    let mut conn = scope.acquire(ctx.pool()).await?;
    sqlx::query(
        "insert into domain_mx_cache(domain, has_mx, has_a_fallback, checked_at, expires_at)
         values ($1, $2, $3, $4, $5)
         on conflict (domain) do update set has_mx=excluded.has_mx, has_a_fallback=excluded.has_a_fallback,
           checked_at=excluded.checked_at, expires_at=excluded.expires_at, lookup_error=null
         where domain_mx_cache.checked_at < excluded.checked_at",
    )
    .bind(domain)
    .bind(route == Route::Mx)
    .bind(route == Route::Fallback)
    .bind(now)
    .bind(now + ttl)
    .execute(&mut *conn)
    .await?;
    Ok(route)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_mx_forbids_fallback_but_missing_mx_allows_it() {
        assert_eq!(classify(&[(0, ".".into())], true), Route::NoMail);
        assert_eq!(classify(&[], true), Route::Fallback);
        assert_eq!(classify(&[], false), Route::NoMail);
        assert_eq!(
            classify(&[(5, "mx.example.test.".into())], false),
            Route::Mx
        );
    }

    #[test]
    fn a_route_never_confirms_a_mailbox() {
        for route in [Route::Fallback, Route::Mx, Route::NoAnswer] {
            let local = super::super::local_verdict(
                "address@example.com",
                &std::collections::BTreeSet::new(),
                &std::collections::BTreeSet::new(),
                route.knowledge(),
            );
            let verdict = route.evidence(&local);
            assert_eq!(verdict.status, super::super::EmailStatus::Unknown);
            assert_eq!(
                verdict.mx_found,
                (route != Route::NoAnswer).then_some(route == Route::Mx)
            );
        }
    }
}
