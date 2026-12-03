use std::{collections::BTreeMap, sync::Arc};

use crate::{
    Service, label,
    management::{Failure, authenticated},
};
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

type Result<T> = std::result::Result<T, Failure>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct StandaloneConfig {
    pub bundles: BTreeMap<String, Bundle>,
    pub aws: Option<crate::aws_broker::Aws>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Bundle {
    broker_key: String,
    broker_version: u64,
    sandbox_key: String,
    sandbox_version: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Enrollment {
    tenant_id: String,
    agent_id: String,
    cluster_id: String,
    namespace: String,
    service_account_name: String,
    service_account_uid: String,
    lease_expires_at: String,
    policy_bundle_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    pod_name: String,
    pod_uid: String,
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Operation {
    Enroll { body: Value },
    Bind { id: Uuid, body: Value },
    Revoke { id: Uuid },
    Exchange { id: Uuid, assertion: String },
    Grant { id: Uuid },
    Policy { id: Uuid, version: u64 },
}

pub(crate) async fn handle(
    State(service): State<Arc<Service>>,
    headers: HeaderMap,
    Json(operation): Json<Operation>,
) -> Response {
    if !authenticated(&headers, &service.token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Some(config) = &service.config.standalone else {
        return Failure::MISSING.into_response();
    };
    match service.standalone(operation, config).await {
        Ok((StatusCode::NO_CONTENT, _)) => StatusCode::NO_CONTENT.into_response(),
        Ok((status, result)) => (status, Json(result)).into_response(),
        Err(error) => error.into_response(),
    }
}

fn unavailable<T>(_: T) -> Failure {
    Failure::UNAVAILABLE
}
fn invalid<T>(_: T) -> Failure {
    Failure::BAD_REQUEST
}
fn nonempty(value: &str) -> bool {
    !value.is_empty() && value.len() <= 512
}
fn wire_timestamp(value: &str) -> bool {
    let Some(whole) = value.strip_suffix('Z') else {
        return false;
    };
    let (seconds, fraction) = whole.split_once('.').unwrap_or((whole, ""));
    seconds.len() == 19
        && seconds.as_bytes()[10] == b'T'
        && (whole.len() == 19 || (1..=3).contains(&fraction.len()))
        && fraction.bytes().all(|byte| byte.is_ascii_digit())
}

fn active(row: &Value) -> bool {
    row["status"] == "active"
        && row["expires_at"]
            .as_str()
            .and_then(|v| DateTime::parse_from_rfc3339(v).ok())
            .is_some_and(|deadline| deadline > Utc::now())
}

fn binding_response(mut row: Value) -> Value {
    if let Some(fields) = row.as_object_mut() {
        fields.remove("aws_issued_until");
        fields.remove("aws_grant_version");
    }
    row
}

impl Service {
    pub(crate) async fn pin_standalone(
        &self,
        key: &str,
        version: u64,
        engine: &str,
    ) -> Result<Value> {
        if !label(key) || version == 0 {
            return Err(Failure::DENIED);
        }
        let row = self
            .store
            .catalog_get(
                &self.config.tenant,
                &format!("policy-version#{key}#{version:016}"),
            )
            .await
            .map_err(unavailable)?
            .filter(|row| row["engine"] == engine)
            .ok_or(Failure::DENIED)?;
        Ok(
            json!({"id":row["id"],"version":row["version"],"engine":row["engine"],"sha256":row["sha256"]}),
        )
    }

    async fn standalone(
        &self,
        operation: Operation,
        cfg: &StandaloneConfig,
    ) -> Result<(StatusCode, Value)> {
        let c = &self.config;
        let tenant = &c.tenant;
        match operation {
            Operation::Enroll { body } => {
                let input: Enrollment = serde_json::from_value(body.clone()).map_err(invalid)?;
                let expiry =
                    DateTime::parse_from_rfc3339(&input.lease_expires_at).map_err(invalid)?;
                if !wire_timestamp(&input.lease_expires_at)
                    || expiry <= Utc::now()
                    || expiry > Utc::now() + chrono::Duration::days(1)
                    || ![
                        &input.tenant_id,
                        &input.agent_id,
                        &input.namespace,
                        &input.service_account_name,
                    ]
                    .into_iter()
                    .all(|v| label(v))
                    || ![
                        &input.cluster_id,
                        &input.service_account_uid,
                        &input.policy_bundle_id,
                    ]
                    .into_iter()
                    .all(|v| nonempty(v))
                {
                    return Err(Failure::BAD_REQUEST);
                }
                if input.tenant_id != *tenant
                    || input.cluster_id != c.cluster_id
                    || input.namespace != c.namespace
                    || input.service_account_name != c.service_account
                {
                    return Err(Failure::DENIED);
                }
                if !c.accept_new {
                    return Err(Failure::UNAVAILABLE);
                }
                let bundle = cfg
                    .bundles
                    .get(&input.policy_bundle_id)
                    .ok_or(Failure::DENIED)?;
                let broker = self
                    .pin_standalone(&bundle.broker_key, bundle.broker_version, "dogwood")
                    .await?;
                let sandbox = self
                    .pin_standalone(&bundle.sandbox_key, bundle.sandbox_version, "openshell")
                    .await?;
                let run = Uuid::new_v4();
                let grant = Uuid::new_v4();
                let mut record = body;
                record["run_id"] = json!(run);
                record["grant_id"] = json!(grant);
                record["status"] = json!("pending");
                record["sub"] = json!(format!("{tenant}/{}", input.agent_id));
                record["audience"] = json!(c.audience);
                record["expires_at"] = json!(expiry.to_rfc3339_opts(SecondsFormat::Millis, true));
                record["broker_policy"] = broker;
                record["sandbox_policy"] = sandbox;
                let mut broker_state = None;
                if let Some((aws, id, assigned)) = cfg.aws.as_ref().and_then(|aws| {
                    aws.brokers
                        .iter()
                        .find(|(_, broker)| {
                            broker
                                .subjects
                                .contains_key(record["sub"].as_str().unwrap_or_default())
                        })
                        .map(|(id, broker)| (aws, id, broker))
                }) {
                    let (key, state) = self.aws_state(id, assigned, &aws.issuer).await?;
                    record["aws_broker_id"] = json!(id);
                    record["aws_broker_generation"] = json!(assigned.generation);
                    record["audience"] = json!(assigned.audience);
                    record["broker_policy"] = self
                        .pin_standalone(&assigned.policy_key, assigned.policy_version, "dogwood")
                        .await?;
                    broker_state = Some((key, state));
                }
                let guards: Vec<_> = broker_state
                    .iter()
                    .map(|(key, row)| (key.as_str(), row))
                    .collect();
                let index = json!({"run_id":run});
                if !self
                    .store
                    .catalog_guarded_commit(
                        tenant,
                        &format!("standalone#{run}"),
                        None,
                        &record,
                        Some((&format!("standalone-grant#{grant}"), &index)),
                        &guards,
                    )
                    .await
                    .map_err(unavailable)?
                {
                    return Err(Failure::UNAVAILABLE);
                }
                Ok((
                    StatusCode::CREATED,
                    json!({"run_id":run,"grant_id":grant,"status":"pending"}),
                ))
            }
            Operation::Bind { id, body } => {
                let binding: Binding = serde_json::from_value(body).map_err(invalid)?;
                if !nonempty(&binding.pod_name) || !nonempty(&binding.pod_uid) {
                    return Err(Failure::BAD_REQUEST);
                }
                let key = format!("standalone#{id}");
                for _ in 0..4 {
                    let row = self
                        .store
                        .catalog_get(tenant, &key)
                        .await
                        .map_err(unavailable)?
                        .ok_or(Failure::MISSING)?;
                    if active(&row)
                        && row["pod_name"] == binding.pod_name
                        && row["pod_uid"] == binding.pod_uid
                    {
                        return Ok((StatusCode::OK, binding_response(row)));
                    }
                    if row["status"] != "pending"
                        || !row["expires_at"]
                            .as_str()
                            .and_then(|v| DateTime::parse_from_rfc3339(v).ok())
                            .is_some_and(|expires| expires > Utc::now())
                    {
                        return Err(Failure::BINDING_CONFLICT);
                    }
                    let mut next = row.clone();
                    next["pod_name"] = json!(binding.pod_name);
                    next["pod_uid"] = json!(binding.pod_uid);
                    next["status"] = json!("active");
                    if self
                        .store
                        .catalog_commit(tenant, &key, Some(&row), &next, None)
                        .await
                        .map_err(unavailable)?
                    {
                        return Ok((StatusCode::OK, binding_response(next)));
                    }
                }
                Err(Failure::UNAVAILABLE)
            }
            Operation::Revoke { id } => {
                let key = format!("standalone#{id}");
                for _ in 0..4 {
                    let row = self
                        .store
                        .catalog_get(tenant, &key)
                        .await
                        .map_err(unavailable)?
                        .ok_or(Failure::MISSING)?;
                    if row["status"] == "revoked" {
                        return Ok((StatusCode::NO_CONTENT, Value::Null));
                    }
                    let mut next = row.clone();
                    next["status"] = json!("revoked");
                    if self
                        .store
                        .catalog_commit(tenant, &key, Some(&row), &next, None)
                        .await
                        .map_err(unavailable)?
                    {
                        return Ok((StatusCode::NO_CONTENT, Value::Null));
                    }
                }
                Err(Failure::UNAVAILABLE)
            }
            Operation::Policy { id, version } => {
                if version == 0 || version > 9_007_199_254_740_991 {
                    return Err(Failure::MISSING);
                }
                for bundle in cfg
                    .bundles
                    .values()
                    .filter(|bundle| bundle.broker_version == version)
                {
                    let Some(mut artifact) = self
                        .store
                        .catalog_get(
                            tenant,
                            &format!("policy-version#{}#{version:016}", bundle.broker_key),
                        )
                        .await
                        .map_err(unavailable)?
                    else {
                        continue;
                    };
                    if artifact["id"] == json!(id)
                        && artifact["version"] == version
                        && artifact["engine"] == "dogwood"
                    {
                        artifact["tenant_id"] = json!(tenant);
                        return Ok((StatusCode::OK, artifact));
                    }
                }
                Err(Failure::MISSING)
            }
            Operation::Grant { id } => {
                let index = self
                    .store
                    .catalog_get(tenant, &format!("standalone-grant#{id}"))
                    .await
                    .map_err(unavailable)?
                    .ok_or(Failure::MISSING)?;
                let run = index["run_id"].as_str().ok_or(Failure::UNAVAILABLE)?;
                let row = self
                    .store
                    .catalog_get(tenant, &format!("standalone#{run}"))
                    .await
                    .map_err(unavailable)?
                    .filter(|row| active(row) && row["aws_broker_id"].is_null())
                    .ok_or(Failure::MISSING)?;
                let fields = [
                    "grant_id",
                    "run_id",
                    "tenant_id",
                    "sub",
                    "audience",
                    "cluster_id",
                    "namespace",
                    "service_account_uid",
                    "pod_uid",
                    "expires_at",
                    "broker_policy",
                ];
                let result = fields
                    .into_iter()
                    .map(|key| (key.to_owned(), row[key].clone()))
                    .collect::<serde_json::Map<_, _>>();
                Ok((StatusCode::OK, Value::Object(result)))
            }
            Operation::Exchange { id, assertion } => {
                let key = format!("standalone#{id}");
                let row = self
                    .store
                    .catalog_get(tenant, &key)
                    .await
                    .map_err(unavailable)?
                    .ok_or(Failure::MISSING)?;
                if !active(&row) {
                    return Err(Failure::DENIED);
                }
                let get = |name| row[name].as_str().ok_or(Failure::UNAVAILABLE);
                let expiry = self
                    .review_bound(
                        &assertion,
                        get("namespace")?,
                        get("service_account_name")?,
                        get("service_account_uid")?,
                        get("pod_uid")?,
                    )
                    .await?;
                let now = Utc::now().timestamp();
                let expires = DateTime::parse_from_rfc3339(get("expires_at")?)
                    .map_err(unavailable)?
                    .timestamp();
                let mut next = row.clone();
                let mut exp = expiry.min(expires).min(now + 300);
                let mut broker_state = None;
                if let Some(broker_id) = row["aws_broker_id"].as_str() {
                    let aws = cfg.aws.as_ref().ok_or(Failure::DENIED)?;
                    let assigned = aws
                        .brokers
                        .get(broker_id)
                        .filter(|b| {
                            row["aws_broker_generation"] == b.generation
                                && row["audience"] == b.audience
                                && b.subjects
                                    .contains_key(row["sub"].as_str().unwrap_or_default())
                        })
                        .ok_or(Failure::DENIED)?;
                    let pin = self
                        .pin_standalone(&assigned.policy_key, assigned.policy_version, "dogwood")
                        .await?;
                    if row["broker_policy"] != pin {
                        return Err(Failure::DENIED);
                    }
                    broker_state = Some(self.aws_state(broker_id, assigned, &aws.issuer).await?);
                    exp = exp.min(assigned.hard_expires_at);
                    let old = row["aws_issued_until"].as_i64().unwrap_or(0);
                    if exp > old {
                        next["aws_issued_until"] = json!(exp);
                        next["aws_grant_version"] = json!(
                            row["aws_grant_version"]
                                .as_i64()
                                .unwrap_or(0)
                                .checked_add(1)
                                .ok_or(Failure::UNAVAILABLE)?
                        );
                    }
                }
                let guards: Vec<_> = broker_state
                    .iter()
                    .map(|(key, row)| (key.as_str(), row))
                    .collect();
                if exp <= now {
                    return Err(Failure::DENIED);
                }
                let jti = Uuid::new_v4();
                let audit = json!({"run_id":id,"grant_id":row["grant_id"],"iat":now,"exp":exp});
                if !self
                    .store
                    .catalog_guarded_commit(
                        tenant,
                        &key,
                        Some(&row),
                        &next,
                        Some((&format!("standalone-issuance#{jti}"), &audit)),
                        &guards,
                    )
                    .await
                    .map_err(unavailable)?
                {
                    return Err(Failure::DENIED);
                }
                let mut claims = json!({"aud":row["audience"],"sub":row["sub"],"cluster_id":row["cluster_id"],
                    "namespace":row["namespace"],"service_account_uid":row["service_account_uid"],"pod_uid":row["pod_uid"],
                    "run_id":id,"grant_id":row["grant_id"],"jti":jti,"iat":now,"exp":exp});
                if broker_state.is_some() {
                    claims["broker_id"] = row["aws_broker_id"].clone();
                }
                Ok((StatusCode::OK, claims))
            }
        }
    }
}
