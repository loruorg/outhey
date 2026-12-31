//! Only static task names, outcomes and usage counters can leave the server.

use std::sync::Arc;
use std::time::Duration;

use mcpd_sdk::{Config, Mcpd, SpanKind, TokenUsage};
use serde_json::json;

use crate::JobError;
use crate::jobs::registry::Outcome;
use crate::services::agent::ModelError;
use crate::services::ai::Completion;

#[derive(Debug, Clone, Default)]
pub(crate) struct WorkflowTraces {
    client: Option<Mcpd>,
    configured_model: Option<Arc<str>>,
}

fn settings(get: impl Fn(&str) -> Option<String>) -> Option<Config> {
    let read = |name| get(name).filter(|value| !value.trim().is_empty());
    let key = read("MCPD_API_KEY")?;
    let project = read("MCPD_PROJECT")?;
    let endpoint = read("MCPD_ENDPOINT")?;
    let url = url::Url::parse(&endpoint).ok()?;
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    Some(
        Config {
            capture_payloads: false,
            ..Config::default()
        }
        .with_endpoint(endpoint)
        .with_api_key(key)
        .with_project(project)
        .with_service("outhey", Some(env!("CARGO_PKG_VERSION"))),
    )
}

impl WorkflowTraces {
    pub(crate) fn from_env(model: Option<&str>) -> Self {
        Self {
            client: settings(|key| std::env::var(key).ok()).map(Mcpd::with_config),
            configured_model: model.map(Arc::from),
        }
    }

    pub(crate) async fn shutdown(&self) {
        if let Some(client) = &self.client
            && client
                .shutdown_within(Duration::from_secs(2))
                .await
                .is_err()
        {
            tracing::warn!("could not send all workflow traces before shutdown");
        }
    }

    pub(crate) async fn step(
        &self,
        task: &'static str,
        attempt: i32,
        run: impl Future<Output = Result<Outcome, JobError>>,
    ) -> Result<Outcome, JobError> {
        let Some(client) = &self.client else {
            return run.await;
        };
        let span = client.trace_of(task, SpanKind::WorkflowStep);
        let result = span.scope(run).await;
        // A handler's message can contain a complete mail server reply.
        let outcome = match &result {
            Ok(Outcome::Abandon { .. }) => {
                span.set_error("abandoned");
                "abandoned"
            }
            Ok(done) => done.discriminator(),
            Err(error) => {
                span.set_error(error.code());
                if error.is_retryable() {
                    "retryable"
                } else {
                    "permanent"
                }
            }
        };
        span.set_metadata(json!({ "attempt": attempt, "outcome": outcome }));
        span.end();
        result
    }

    pub(crate) async fn model(
        &self,
        task: &'static str,
        provider: &str,
        model: &str,
        call: impl Future<Output = Result<Completion, ModelError>>,
    ) -> Result<Completion, ModelError> {
        let Some(client) = &self.client else {
            return call.await;
        };
        let span = client.span(task, SpanKind::ModelGeneration);
        // Workspace model IDs, provider labels and returned model names are free text.
        let name = self
            .configured_model
            .as_deref()
            .filter(|id| *id == model)
            .unwrap_or("custom");
        let adapter = match provider {
            "openrouter" | "anthropic" | "openai" | "openai_compatible" | "azure_openai"
            | "ollama" | "lmstudio" | "vllm" => provider,
            _ => "custom",
        };
        span.set_model(name, adapter);
        let result = call.await;
        match &result {
            Ok(completion) => {
                if completion.tokens_in.is_some() || completion.tokens_out.is_some() {
                    span.set_usage(TokenUsage {
                        input_tokens: completion.tokens_in.and_then(|n| u64::try_from(n).ok()),
                        output_tokens: completion.tokens_out.and_then(|n| u64::try_from(n).ok()),
                        ..TokenUsage::default()
                    });
                }
                if let Some(cost) = completion.cost_micros {
                    span.set_metadata(json!({ "cost_micros": cost, "currency": "USD" }));
                }
            }
            Err(error) => {
                span.set_error(match error {
                    ModelError::Unconfigured => "unconfigured",
                    ModelError::MonthlyLimit => "monthly_limit",
                    ModelError::Failed(_) => "model_failed",
                });
            }
        }
        span.end();
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mcpd_sdk::testing::TestClient;

    fn recorder() -> (TestClient, WorkflowTraces) {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let recorder = TestClient::with_config(Config {
            capture_payloads: false,
            ..Config::default()
        });
        let traces = WorkflowTraces {
            client: Some(recorder.client().clone()),
            configured_model: Some("a/model".into()),
        };
        (recorder, traces)
    }

    #[test]
    fn no_traces_without_every_setting_and_a_secure_endpoint() {
        let source = |key: &str| match key {
            "MCPD_PROJECT" => Some("project".to_owned()),
            "MCPD_API_KEY" => Some("example".to_owned()),
            "MCPD_ENDPOINT" => Some("https://example.invalid".to_owned()),
            _ => None,
        };
        for missing in ["MCPD_PROJECT", "MCPD_API_KEY", "MCPD_ENDPOINT"] {
            assert!(settings(|key| source(key).filter(|_| key != missing)).is_none());
        }
        assert!(
            settings(|key| if key == "MCPD_ENDPOINT" {
                Some("http://example.invalid".to_owned())
            } else {
                source(key)
            })
            .is_none()
        );
        assert!(!settings(source).unwrap().capture_payloads);
    }

    #[tokio::test]
    async fn a_worker_call_includes_usage_but_no_customer_text() {
        let (recorder, traces) = recorder();
        traces
            .step("reply_ingest", 1, async {
                let output = traces
                    .model("reply.classify", "openrouter", "a/model", async {
                        Ok(Completion {
                            text: "private message".into(),
                            model_id_returned: Some("private label".into()),
                            tokens_in: Some(120),
                            tokens_out: Some(7),
                            cost_micros: Some(42),
                        })
                    })
                    .await
                    .unwrap();
                assert_eq!(output.text, "private message");
                Ok(Outcome::Done)
            })
            .await
            .unwrap();
        let parent = recorder.span("reply_ingest").await.unwrap();
        let child = recorder.span("reply.classify").await.unwrap();
        assert_eq!(child.parent_span_id.as_ref(), Some(&parent.span_id));
        assert_eq!(child.model.as_deref(), Some("a/model"));
        assert_eq!(child.usage.as_ref().and_then(|u| u.input_tokens), Some(120));
        assert_eq!(child.usage.as_ref().and_then(|u| u.output_tokens), Some(7));
        assert_eq!(
            child.metadata,
            Some(json!({"cost_micros":42,"currency":"USD"}))
        );
        assert!(
            !serde_json::to_string(&(parent, child))
                .unwrap()
                .contains("private")
        );
    }

    #[tokio::test]
    async fn failures_never_include_provider_or_job_details() {
        let (recorder, traces) = recorder();
        let result = traces
            .step("send", 2, async {
                let error = traces
                    .model("reply.draft", "private host", "private name", async {
                        Err(ModelError::Failed("private response".into()))
                    })
                    .await;
                assert!(error.is_err());
                Err(JobError::retryable("send_failed", "private address"))
            })
            .await;
        assert!(result.is_err());
        let data = serde_json::to_string(&recorder.spans(None, None).await).unwrap();
        assert!(data.contains("send_failed") && data.contains("model_failed"));
        assert!(!data.contains("private"));
    }
}
