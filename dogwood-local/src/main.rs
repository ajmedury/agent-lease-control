use std::{
    io::{self, Read, Write},
    os::unix::net::{UnixListener, UnixStream},
    process::ExitCode,
    time::Duration,
};

use dogwood_language::{
    Authorizer, Event, LoweredPolicySet, ParsedPolicySet, PolicySchema, ServiceSchema, Validator,
    Value,
};
use dogwood_local_engine::LocalTemporalEngine;
use serde::Deserialize;

const MAX_SOURCE: usize = 65_536;
const MAX_REQUEST: usize = MAX_SOURCE * 6 + 1024;

struct Profile {
    service: ServiceSchema,
    schema: PolicySchema,
}

impl Profile {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self {
            service: ServiceSchema::builder().build()?,
            schema: PolicySchema::from_cedarschema_str(include_str!("../mean.cedarschema"))?,
        })
    }

    fn load(&self, source: &str) -> Result<LoweredPolicySet, ()> {
        if source.is_empty() || source.len() > MAX_SOURCE {
            return Err(());
        }
        let parsed = ParsedPolicySet::parse(source, &self.service).map_err(|_| ())?;
        if parsed.policy_count() == 0
            || parsed
                .policies()
                .any(|rule| rule.uses_temporal() || rule.uses_providers())
        {
            return Err(());
        }
        let lowered = parsed.lower(&self.schema).map_err(|_| ())?;
        if !Validator::new().validate(&lowered).validation_passed() {
            return Err(());
        }
        Ok(lowered)
    }

    fn decide(&self, request: DecisionRequest) -> Result<bool, ()> {
        if !request
            .principal
            .split_once('/')
            .is_some_and(|(tenant, key)| dns_label(tenant) && dns_label(key))
        {
            return Err(());
        }
        let event = match request.operation {
            Operation::Mean { argument_count } if (1..=128).contains(&argument_count) => {
                Event::builder("Broker::Action::mean", "request")
                    .principal_for("Broker::Agent", &request.principal)
                    .resource_for("Broker::Tool", "mean")
                    .request_context_field("argumentCount", Value::Int(argument_count))
                    .build()
            }
            Operation::Chat {
                argument_count,
                model_alias,
                max_tokens,
            } if (1..=2).contains(&argument_count)
                && dns_label(&model_alias)
                && model_alias.starts_with(|c: char| c.is_ascii_lowercase())
                && (1..=512).contains(&max_tokens) =>
            {
                Event::builder("Broker::Action::chat", "request")
                    .principal_for("Broker::Agent", &request.principal)
                    .resource_for("Broker::Model", &model_alias)
                    .request_context_field("argumentCount", Value::Int(argument_count))
                    .request_context_field("modelAlias", Value::String(model_alias))
                    .request_context_field("maxTokens", Value::Int(max_tokens))
                    .build()
            }
            Operation::Code {
                argument_count,
                provider,
                model,
            } if argument_count >= 1 && dns_label(&provider) && model_id(&model) => {
                Event::builder("Broker::Action::code", "request")
                    .principal_for("Broker::Agent", &request.principal)
                    .resource_for("Broker::Model", &model)
                    .request_context_field("argumentCount", Value::Int(argument_count))
                    .request_context_field("provider", Value::String(provider))
                    .build()
            }
            Operation::WebSearch {
                argument_count,
                query_id,
            } if (1..=5).contains(&argument_count) && catalog_query_id(&query_id) => {
                Event::builder("Broker::Action::web_search", "request")
                    .principal_for("Broker::Agent", &request.principal)
                    .resource_for("Broker::WebSearchQuery", &query_id)
                    .request_context_field("maxResults", Value::Int(argument_count))
                    .request_context_field("queryId", Value::String(query_id))
                    .build()
            }
            _ => return Err(()),
        };
        let mut authorizer = Authorizer::builder(self.load(&request.source)?)
            .temporal_engine(LocalTemporalEngine::new())
            .build()
            .map_err(|_| ())?;
        let response = authorizer.is_authorized(&event).ok_or(())?;
        if response.diagnostics().errors().next().is_some() {
            return Err(());
        }
        Ok(response.allowed())
    }
}

fn dns_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && !value.starts_with('-')
        && !value.ends_with('-')
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// Provider model names carry dots and slashes that a DNS label does not allow.
fn model_id(value: &str) -> bool {
    value.len() <= 128
        && value.starts_with(|c: char| c.is_ascii_alphanumeric())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._:/".contains(&byte))
}

fn catalog_query_id(value: &str) -> bool {
    value.len() <= 63
        && value.starts_with(|c: char| c.is_ascii_lowercase())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

#[derive(Deserialize)]
struct DecisionRequest {
    source: String,
    principal: String,
    #[serde(flatten)]
    operation: Operation,
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Operation {
    Mean {
        argument_count: i64,
    },
    WebSearch {
        argument_count: i64,
        query_id: String,
    },
    Chat {
        argument_count: i64,
        model_alias: String,
        max_tokens: i64,
    },
    /// One model request from a coding agent. The argument count is its number of messages.
    Code {
        argument_count: i64,
        provider: String,
        model: String,
    },
}

fn read_bounded(input: impl Read, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    input.take((limit + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "request too large",
        ));
    }
    Ok(bytes)
}

fn serve_one(profile: &Profile, mut stream: UnixStream) -> io::Result<()> {
    let limit = Some(Duration::from_secs(2));
    stream.set_read_timeout(limit)?;
    stream.set_write_timeout(limit)?;
    let result = read_bounded(&stream, MAX_REQUEST)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .and_then(|input| profile.decide(input).ok());
    stream.write_all(match result {
        Some(true) => b"allow\n",
        Some(false) => b"deny\n",
        None => b"error\n",
    })
}

fn main() -> ExitCode {
    let Ok(profile) = Profile::new() else {
        eprintln!("Dogwood profile initialization failed");
        return ExitCode::FAILURE;
    };
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    match args.as_slice() {
        [command] if command == "validate" => match read_bounded(io::stdin().lock(), MAX_SOURCE) {
            Ok(bytes)
                if std::str::from_utf8(&bytes).is_ok_and(|source| profile.load(source).is_ok()) =>
            {
                ExitCode::SUCCESS
            }
            Ok(_) => ExitCode::from(2),
            Err(error) if error.kind() == io::ErrorKind::InvalidData => ExitCode::from(2),
            Err(_) => ExitCode::FAILURE,
        },
        [command, path] if command == "serve" => {
            let Ok(listener) = UnixListener::bind(path) else {
                eprintln!("Dogwood socket bind failed");
                return ExitCode::FAILURE;
            };
            for stream in listener.incoming() {
                let Ok(stream) = stream else {
                    return ExitCode::FAILURE;
                };
                let _ = serve_one(&profile, stream);
            }
            ExitCode::FAILURE
        }
        _ => ExitCode::FAILURE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decision_fields_are_exclusive_to_the_selected_operation() {
        for input in [
            r#"{"source":"test","principal":"acme/a","operation":"mean","argument_count":1,"model_alias":"synthetic-model"}"#,
            r#"{"source":"test","principal":"acme/a","operation":"converse","argument_count":1,"model_id":"synthetic-model","max_tokens":128}"#,
        ] {
            assert!(serde_json::from_str::<DecisionRequest>(input).is_err());
        }
    }

    #[test]
    fn chat_checks_alias_principal_and_token_budget() {
        let profile = Profile::new().unwrap();
        let request = |principal: &str, alias: &str, limit: i64| DecisionRequest {
            source: include_str!("../chat.dw").to_owned(),
            principal: principal.to_owned(),
            operation: Operation::Chat {
                argument_count: 1,
                model_alias: alias.to_owned(),
                max_tokens: limit,
            },
        };
        assert_eq!(
            profile.decide(request("acme/a", "synthetic-model", 128)),
            Ok(true)
        );
        assert_eq!(
            profile.decide(request("acme/b", "synthetic-model", 128)),
            Ok(false)
        );
        assert_eq!(
            profile.decide(request("acme/a", "other-model", 128)),
            Ok(false)
        );
        assert_eq!(
            profile.decide(request("acme/a", "synthetic-model", 129)),
            Ok(false)
        );
        assert_eq!(
            profile.decide(request("acme/a", "provider/model", 128)),
            Err(())
        );
    }

    #[test]
    fn code_checks_the_provider_and_model() {
        let profile = Profile::new().unwrap();
        let request = |provider: &str, model: &str| DecisionRequest {
            source: include_str!("../code.dw").to_owned(),
            principal: "acme/task-1".to_owned(),
            operation: Operation::Code {
                argument_count: 40,
                provider: provider.to_owned(),
                model: model.to_owned(),
            },
        };
        assert_eq!(profile.decide(request("synthetic", "model-6.1")), Ok(true));
        assert_eq!(profile.decide(request("other", "model-6.1")), Ok(false));
        assert_eq!(profile.decide(request("synthetic", "model-6.2")), Ok(false));
        assert_eq!(profile.decide(request("synthetic", "model\"6")), Err(()));
    }

    #[test]
    fn rejects_temporal_rules_even_when_the_language_can_parse_them() {
        let profile = Profile::new().unwrap();
        let source = r#"permit(principal, action == Broker::Action::"mean", resource)
            when temporal { formerly within 10s Broker::Action::"mean"::request{} };"#;
        let parsed = ParsedPolicySet::parse(source, &profile.service).unwrap();
        assert!(parsed.policies().any(|rule| rule.uses_temporal()));
        assert!(profile.load(source).is_err());
    }
}
