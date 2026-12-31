//! Shared by editor previews and the worker, so tests use the live decision path.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::services::inbox::split_quoted;

#[derive(Debug, Copy, Clone, PartialEq, Eq, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReplyTrigger {
    Reply,
    AutoReply,
    Unsubscribe,
}

impl ReplyTrigger {
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::Reply => "reply",
            Self::AutoReply => "auto_reply",
            Self::Unsubscribe => "unsubscribe",
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReplyField {
    Body,
    Subject,
    Sender,
    SenderDomain,
    Campaign,
}

#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ReplyOperator {
    Contains,
    Excludes,
    Is,
    IsNot,
    StartsWith,
}

#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReplyCondition {
    pub field: ReplyField,
    pub operator: ReplyOperator,
    pub value: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(rename_all = "snake_case", tag = "kind", deny_unknown_fields)]
pub enum ReplyAction {
    Assign { user_id: Uuid },
    Label { label_id: Uuid },
    Task { title: String, due_hours: u16 },
    Note { text: String },
    Draft { text: String },
    Stop,
    Archive,
    Reopen,
}

#[derive(Debug, Clone, Deserialize, Serialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReplyFlow {
    pub trigger: ReplyTrigger,
    pub require_all: bool,
    pub conditions: Vec<ReplyCondition>,
    pub actions: Vec<ReplyAction>,
    pub otherwise: Vec<ReplyAction>,
}

#[derive(Debug, Clone, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReplySample {
    pub sender: String,
    pub subject: String,
    pub body: String,
    pub campaign: String,
}

fn valid_text(text: &str, limit: usize) -> bool {
    !text.contains('\0') && !text.trim().is_empty() && text.chars().count() <= limit
}

impl ReplyAction {
    fn validate(&self, trigger: ReplyTrigger) -> Result<(), &'static str> {
        match self {
            Self::Task { title, due_hours } if !valid_text(title, 200) || *due_hours > 8760 => {
                Err("Enter a task title and a due time from 0 to 8760 hours.")
            }
            Self::Draft { .. } if trigger != ReplyTrigger::Reply => {
                Err("Use drafts only for personal replies.")
            }
            Self::Draft { text } | Self::Note { text } if !valid_text(text, 4000) => {
                Err("Enter 1 to 4000 characters.")
            }
            _ => Ok(()),
        }
    }

    #[must_use]
    pub const fn description(&self) -> &'static str {
        match self {
            Self::Assign { .. } => "Assign conversation",
            Self::Label { .. } => "Apply label",
            Self::Task { .. } => "Create task",
            Self::Note { .. } => "Add note",
            Self::Draft { .. } => "Suggest reply",
            Self::Stop => "Stop follow-ups",
            Self::Archive => "Archive conversation",
            Self::Reopen => "Flag for review",
        }
    }
}

impl ReplyFlow {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.conditions.len() > 12
            || self
                .conditions
                .iter()
                .any(|condition| !valid_text(&condition.value, 256))
        {
            return Err("Set up to 12 conditions. Enter 1 to 256 characters for each value.");
        }
        if self.actions.is_empty() || self.actions.len() > 12 || self.otherwise.len() > 12 {
            return Err("Choose at least one action. Use up to 12 actions per branch.");
        }
        if self.conditions.is_empty() && !self.otherwise.is_empty() {
            return Err("Add a condition to use the second branch.");
        }
        for action in self.actions.iter().chain(&self.otherwise) {
            action.validate(self.trigger)?;
        }
        Ok(())
    }

    #[must_use]
    pub fn select(&self, sample: &ReplySample) -> (bool, &[ReplyAction]) {
        let body = split_quoted(&sample.body).0.to_lowercase();
        let evaluate = |condition: &ReplyCondition| {
            let value = condition.value.trim().to_lowercase();
            let field = match condition.field {
                ReplyField::Body => body.as_str(),
                ReplyField::Subject => &sample.subject,
                ReplyField::Sender => &sample.sender,
                ReplyField::SenderDomain => sample
                    .sender
                    .rsplit_once('@')
                    .map_or("", |(_, domain)| domain),
                ReplyField::Campaign => &sample.campaign,
            };
            let field = field.trim().to_lowercase();
            match condition.operator {
                ReplyOperator::Is => field == value,
                ReplyOperator::IsNot => field != value,
                ReplyOperator::Contains => field.contains(&value),
                ReplyOperator::Excludes => !field.contains(&value),
                ReplyOperator::StartsWith => field.starts_with(&value),
            }
        };
        let matched = self.conditions.is_empty()
            || if self.require_all {
                self.conditions.iter().all(evaluate)
            } else {
                self.conditions.iter().any(evaluate)
            };
        (
            matched,
            if matched {
                &self.actions
            } else {
                &self.otherwise
            },
        )
    }
}

impl ReplySample {
    #[must_use]
    pub fn render(&self, template: &str, limit: usize) -> String {
        // Substitutions are not parsed again. A sender cannot inject another variable.
        let mut output = String::new();
        let mut rest = template;
        while let Some((before, tail)) = rest.split_once("{{") {
            output.push_str(before);
            let Some((key, after)) = tail.split_once("}}") else {
                output.push_str("{{");
                rest = tail;
                break;
            };
            let text = match key.trim() {
                "sender" => &self.sender,
                "subject" => &self.subject,
                "campaign" => &self.campaign,
                _ => {
                    output.push_str("{{");
                    output.push_str(key);
                    "}}"
                }
            };
            output.extend(text.chars().take(256));
            rest = after;
            if output.len() >= limit.saturating_mul(4) {
                break;
            }
        }
        output.push_str(rest);
        output.trim().chars().take(limit).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> ReplySample {
        ReplySample {
            sender: "Alex@example.com".to_owned(),
            subject: "Re: PRICING".to_owned(),
            body: "Can we talk?\n\nOn Tuesday, Val wrote:\n> What is the price?".to_owned(),
            campaign: "Launch".to_owned(),
        }
    }

    fn flow() -> ReplyFlow {
        ReplyFlow {
            trigger: ReplyTrigger::Reply,
            require_all: true,
            conditions: vec![
                ReplyCondition {
                    field: ReplyField::SenderDomain,
                    operator: ReplyOperator::Is,
                    value: "EXAMPLE.com".to_owned(),
                },
                ReplyCondition {
                    field: ReplyField::Body,
                    operator: ReplyOperator::Contains,
                    value: "price".to_owned(),
                },
            ],
            actions: vec![ReplyAction::Reopen],
            otherwise: vec![ReplyAction::Archive],
        }
    }

    #[test]
    fn quoted_text_cannot_match_a_rule() {
        let mut rule = flow();
        assert!(matches!(
            rule.select(&sample()),
            (false, [ReplyAction::Archive])
        ));
        rule.require_all = false;
        assert!(matches!(
            rule.select(&sample()),
            (true, [ReplyAction::Reopen])
        ));
    }

    #[test]
    fn unknown_actions_and_invalid_branches_are_rejected() {
        let mut rule = flow();
        assert!(rule.validate().is_ok());
        rule.conditions.clear();
        assert!(rule.validate().is_err());
        rule.otherwise.clear();
        assert!(rule.validate().is_ok());
        rule.actions = vec![ReplyAction::Draft {
            text: "Thanks".to_owned(),
        }];
        rule.trigger = ReplyTrigger::Unsubscribe;
        assert!(rule.validate().is_err());
        rule.trigger = ReplyTrigger::AutoReply;
        assert!(rule.validate().is_err());
        assert!(serde_json::from_str::<ReplyAction>(r#"{"kind":"send"}"#).is_err());
    }

    #[test]
    fn values_are_substituted_once_and_trimmed_at_character_boundaries() {
        let mut reply = sample();
        reply.subject = "{{sender}}".to_owned();
        assert_eq!(
            reply.render("Subject {{subject}} / {{campaign}}", 100),
            "Subject {{sender}} / Launch"
        );
        assert_eq!(reply.render("München", 2), "Mü");
        assert_eq!(reply.render("{{unknown}}", 20), "{{unknown}}");
    }
}
