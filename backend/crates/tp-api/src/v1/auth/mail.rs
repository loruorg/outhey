use tp_app::AppCtx;
use tp_app::services::identity::Registered;
use tp_app::services::notification::NotificationService;
use tp_domain::auth::token::LinkToken;

use crate::error::{ApiError, ErrorCode};

#[derive(Clone, Copy)]
pub(in crate::v1) enum Purpose {
    Reset,
    Verify,
    Invite,
}

impl Purpose {
    fn subject(self) -> &'static str {
        match self {
            Self::Reset => "Reset your Outhey password",
            Self::Verify => "Verify your email address for Outhey",
            Self::Invite => "Join a workspace in Outhey",
        }
    }

    fn path(self) -> &'static str {
        match self {
            Self::Reset => "reset",
            Self::Verify => "verify",
            Self::Invite => "invite",
        }
    }

    fn link(self, ctx: &AppCtx, token: &LinkToken) -> String {
        format!(
            "{}/{}#token={}",
            ctx.config().public_url_base(),
            self.path(),
            token.expose()
        )
    }

    fn message(self, link: &str) -> String {
        match self {
            Self::Reset => format!(
                "Use this link within one hour to set a new password.\n\n{link}\n\nIf you did not ask for a reset, ignore this email."
            ),
            Self::Verify => {
                format!("Use this link within 24 hours to verify your email address.\n\n{link}")
            }
            Self::Invite => {
                format!("Open this link to see who invited you and join the workspace.\n\n{link}")
            }
        }
    }

    pub(in crate::v1) async fn send(
        self,
        ctx: &AppCtx,
        address: &str,
        token: &LinkToken,
    ) -> Result<(), ApiError> {
        let link = self.link(ctx, token);
        NotificationService::new(ctx.clone())
            .send_mail(address, address, self.subject(), &self.message(&link))
            .await
            .map_err(|_| ApiError::with_detail(
                ErrorCode::ServiceUnavailable,
                "Outhey could not send the email. Check the server mail settings and send it again.",
            ))
    }

    // The administrator can share an invitation on a server without
    // outbound mail. Never return a password reset or verification link.
    pub(in crate::v1) async fn invite(
        ctx: &AppCtx,
        address: &str,
        token: &LinkToken,
    ) -> Result<Option<String>, ApiError> {
        if !NotificationService::new(ctx.clone()).mail_configured() {
            return Ok(Some(Self::Invite.link(ctx, token)));
        }
        Self::Invite.send(ctx, address, token).await?;
        Ok(None)
    }
}

pub(super) async fn verify_new_user(ctx: &AppCtx, account: &Registered) {
    if let Some(token) = &account.verification_token
        && NotificationService::new(ctx.clone()).mail_configured()
        && Purpose::Verify
            .send(ctx, &account.user.email, token)
            .await
            .is_err()
    {
        // The account already exists. The signed-in user can request a new link.
        tracing::warn!(user_id = %account.user.id.as_uuid(), "Cannot send verification email. Check the mail service.");
    }
}
