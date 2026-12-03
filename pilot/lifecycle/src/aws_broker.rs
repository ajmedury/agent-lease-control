use std::{collections::BTreeMap, sync::Arc};

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    Service,
    management::{Failure, authenticated},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Aws {
    pub issuer: String,
    pub brokers: BTreeMap<String, Broker>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Broker {
    pub audience: String,
    pub generation: u64,
    pub hard_expires_at: i64,
    pub idle_timeout_seconds: i64,
    pub client_fingerprint: String,
    pub policy_key: String,
    pub policy_version: u64,
    pub subjects: BTreeMap<String, Vec<String>>,
}

impl Aws {
    pub(crate) fn valid(&self, audience: &str) -> bool {
        let mut audiences = std::collections::BTreeSet::from([audience]);
        let mut subjects = std::collections::BTreeSet::new();
        let mut fingerprints = std::collections::BTreeSet::new();
        self.issuer.starts_with("https://")
            && self.brokers.iter().all(|(id, b)| {
                crate::label(id)
                    && id.len() <= 49
                    && !b.audience.is_empty()
                    && audiences.insert(&b.audience)
                    && (1..=9007199254740991).contains(&b.generation)
                    && (1..=9007199254740991).contains(&b.hard_expires_at)
                    && (1..=9007199254740991).contains(&b.idle_timeout_seconds)
                    && b.client_fingerprint.len() == 64
                    && b.client_fingerprint
                        .bytes()
                        .all(|ch| ch.is_ascii_digit() || (b'a'..=b'f').contains(&ch))
                    && fingerprints.insert(&b.client_fingerprint)
                    && crate::label(&b.policy_key)
                    && b.policy_version > 0
                    && b.subjects.iter().all(|(subject, roles)| {
                        subject.split_once('/').is_some_and(|(tenant, agent)| {
                            crate::label(tenant) && crate::label(agent)
                        }) && subjects.insert(subject)
                            && roles.len() <= 32
                            && roles.iter().all(|role| {
                                !role.is_empty()
                                    && role.len() <= 256
                                    && role.bytes().all(|ch| (33..=126).contains(&ch))
                            })
                    })
            })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Request {
    peer: String,
    grants: bool,
    body: Value,
}

type Result<T> = std::result::Result<T, Failure>;

pub(crate) async fn handle(
    State(service): State<Arc<Service>>,
    headers: HeaderMap,
    Json(request): Json<Request>,
) -> Response {
    if !authenticated(&headers, &service.token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match service.aws_rpc(request).await {
        Ok(value) => Json(value).into_response(),
        Err(error) => error.into_response(),
    }
}

fn unavailable<T>(_: T) -> Failure {
    Failure::UNAVAILABLE
}
fn identifier(value: &Value) -> Option<&str> {
    value
        .as_str()
        .filter(|v| !v.is_empty() && v.len() <= 256 && v.bytes().all(|c| (33..=126).contains(&c)))
}
fn positive(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .filter(|n| (1..=9007199254740991).contains(n))
}

impl Service {
    pub(crate) async fn aws_state(
        &self,
        id: &str,
        broker: &Broker,
        issuer: &str,
    ) -> Result<(String, Value)> {
        let tenant = &self.config.tenant;
        let key = format!("aws-broker#{id}");
        let spec = json!({"issuer":issuer,"broker":broker});
        for _ in 0..4 {
            let old = self
                .store
                .catalog_get(tenant, &key)
                .await
                .map_err(unavailable)?;
            if let Some(row) = &old {
                let current = row["generation"].as_u64().ok_or(Failure::UNAVAILABLE)?;
                if row["hard_expires_at"] != broker.hard_expires_at
                    || current > broker.generation
                    || (current == broker.generation && row["config"] != spec)
                {
                    return Err(Failure::DENIED);
                }
                if current == broker.generation {
                    return Ok((key, row.clone()));
                }
            }
            let idle = broker.hard_expires_at.min(
                Utc::now()
                    .timestamp()
                    .saturating_add(broker.idle_timeout_seconds),
            );
            let row = json!({"config":spec,"generation":broker.generation,"hard_expires_at":broker.hard_expires_at,"idle":idle});
            if self
                .store
                .catalog_commit(tenant, &key, old.as_ref(), &row, None)
                .await
                .map_err(unavailable)?
            {
                return Ok((key, row));
            }
        }
        Err(Failure::UNAVAILABLE)
    }

    pub(crate) async fn refresh_aws_generations(&self) -> Result<()> {
        let Some(aws) = self.config.standalone.as_ref().and_then(|v| v.aws.as_ref()) else {
            return Ok(());
        };
        for (id, broker) in &aws.brokers {
            let key = format!("aws-broker#{id}");
            if self
                .store
                .catalog_get(&self.config.tenant, &key)
                .await
                .map_err(unavailable)?
                .is_some()
            {
                self.aws_state(id, broker, &aws.issuer).await?;
            }
        }
        Ok(())
    }

    async fn aws_rpc(&self, request: Request) -> Result<Value> {
        let cfg = self
            .config
            .standalone
            .as_ref()
            .and_then(|v| v.aws.as_ref())
            .ok_or(Failure::MISSING)?;
        let input = &request.body;
        let nonce = identifier(&input["nonce"]).ok_or(Failure::BAD_REQUEST)?;
        let id = identifier(&input["broker"]).ok_or(Failure::BAD_REQUEST)?;
        let broker = cfg
            .brokers
            .get(id)
            .filter(|b| b.client_fingerprint == request.peer)
            .ok_or(Failure::DENIED)?;
        let tenant = &self.config.tenant;
        let (broker_key, state) = self.aws_state(id, broker, &cfg.issuer).await?;
        let grant_id = identifier(&input["grant_id"]);
        let run = if let Some(grant) = grant_id.filter(|v| Uuid::parse_str(v).is_ok()) {
            match self
                .store
                .catalog_get(tenant, &format!("standalone-grant#{grant}"))
                .await
                .map_err(unavailable)?
            {
                Some(index) => {
                    let key = format!(
                        "standalone#{}",
                        index["run_id"].as_str().ok_or(Failure::UNAVAILABLE)?
                    );
                    self.store
                        .catalog_get(tenant, &key)
                        .await
                        .map_err(unavailable)?
                        .map(|row| (key, row))
                }
                None => None,
            }
        } else {
            None
        };
        let now = Utc::now().timestamp();
        let hard = broker.hard_expires_at;
        let idle = state["idle"].as_i64().ok_or(Failure::UNAVAILABLE)?;
        let live = run.as_ref().and_then(|(key, row)| {
            let expires = DateTime::parse_from_rfc3339(row["expires_at"].as_str()?)
                .ok()?
                .timestamp()
                .min(hard)
                .min(row["aws_issued_until"].as_i64()?);
            let roles = broker.subjects.get(row["sub"].as_str()?)?;
            let version = positive(&row["aws_grant_version"])?;
            (row["status"] == "active"
                && row["aws_broker_id"] == id
                && row["aws_broker_generation"] == broker.generation
                && row["audience"] == broker.audience
                && expires > now)
                .then_some((key, row, expires, roles, version))
        });
        if request.grants {
            if input.as_object().is_none_or(|fields| fields.len() != 3) || grant_id.is_none() {
                return Err(Failure::BAD_REQUEST);
            }
            return Ok(match live {
                Some((_, row, expires, roles, version)) => json!({
                    "nonce":nonce,"checked_at":now,"active":true,"broker":id,"issuer":cfg.issuer,
                    "audience":broker.audience,"tenant":tenant,"roles":roles,"expires_at":expires,
                    "grant_version":version,"broker_policy":row["broker_policy"],"sub":row["sub"],
                    "cluster_id":row["cluster_id"],"namespace":row["namespace"],
                    "service_account_uid":row["service_account_uid"],"pod_uid":row["pod_uid"],
                    "run_id":row["run_id"],"grant_id":row["grant_id"]
                }),
                None => json!({"nonce":nonce,"checked_at":now,"active":false}),
            });
        }

        let op = input["operation"].as_str().ok_or(Failure::BAD_REQUEST)?;
        if !matches!(op, "read" | "admit" | "check" | "release")
            || positive(&input["generation"]).is_none()
            || input["audience"] != broker.audience
            || input["hard_expires_at"] != hard
        {
            return Err(Failure::BAD_REQUEST);
        }
        let mut reply = json!({"nonce":nonce,"checked_at":now,"accepted":false,"broker":id,
            "audience":broker.audience,"generation":broker.generation,"hard_expires_at":hard,"idle_deadline":idle,
            "state": if now >= hard {"expired"} else if now >= idle && op != "check" {"idle"} else {"ready"}});
        let ready = now < hard && input["generation"] == broker.generation;
        if op == "read" {
            reply["accepted"] = json!(ready && now < idle);
            return Ok(reply);
        }
        let lease_id = identifier(&input["lease_id"]).ok_or(Failure::BAD_REQUEST)?;
        let grant_id = grant_id.ok_or(Failure::BAD_REQUEST)?;
        let expiry = positive(&input["lease_expires_at"]).ok_or(Failure::BAD_REQUEST)?;
        let version = positive(&input["grant_version"]).ok_or(Failure::BAD_REQUEST)?;
        let lease_key = format!("aws-lease#{id}#{lease_id}");
        let expected = json!({"broker":id,"generation":input["generation"],"grant_id":grant_id,
            "version":version,"expires":expiry,"released":false});
        if op == "release" {
            if self
                .store
                .catalog_get(tenant, &lease_key)
                .await
                .map_err(unavailable)?
                .as_ref()
                == Some(&expected)
            {
                let mut released = expected.clone();
                released["released"] = json!(true);
                self.store
                    .catalog_commit(tenant, &lease_key, Some(&expected), &released, None)
                    .await
                    .map_err(unavailable)?;
            }
        } else {
            let Some((run_key, row, deadline, _, current_version)) = live else {
                return Ok(reply);
            };
            if !ready || version != current_version || expiry <= now || expiry > deadline {
                return Ok(reply);
            }
            let accepted = if op == "check" {
                self.store
                    .catalog_guarded_commit(
                        tenant,
                        &lease_key,
                        Some(&expected),
                        &expected,
                        None,
                        &[(&broker_key, &state), (run_key, row)],
                    )
                    .await
                    .map_err(unavailable)?
            } else {
                if now >= idle
                    || expiry > now + 30
                    || !positive(&input["admit_before"]).is_some_and(|deadline| now < deadline)
                {
                    return Ok(reply);
                }
                let mut updated = state.clone();
                let next_idle = idle.max(hard.min(now.saturating_add(broker.idle_timeout_seconds)));
                updated["idle"] = json!(next_idle);
                let admitted = self
                    .store
                    .catalog_guarded_commit(
                        tenant,
                        &broker_key,
                        Some(&state),
                        &updated,
                        Some((&lease_key, &expected)),
                        &[(run_key, row)],
                    )
                    .await
                    .map_err(unavailable)?;
                if admitted {
                    reply["idle_deadline"] = json!(next_idle);
                }
                admitted
            };
            let completed = Utc::now().timestamp();
            if !accepted
                || completed >= expiry
                || (op == "admit"
                    && !positive(&input["admit_before"]).is_some_and(|cutoff| completed < cutoff))
            {
                return Ok(reply);
            }
        }
        reply["accepted"] = json!(true);
        reply["lease_id"] = json!(lease_id);
        Ok(reply)
    }
}
