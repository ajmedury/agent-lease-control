use std::sync::Arc;

use acp_pilot_lifecycle::Reservation;
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::Utc;
use k8s_openapi::api::authentication::v1::{TokenReview, TokenReviewSpec};
use kube::{Api, api::PostParams};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{
    Service, label,
    management::{Failure, authenticated},
};
type Result<T> = std::result::Result<T, Failure>;

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Access {
    BookingDispatch {
        key: String,
        id: Uuid,
        generation: u64,
        ticket: String,
    },
    Route {
        id: Uuid,
        host: String,
    },
    Exchange {
        id: Uuid,
        assertion: String,
        request_id: Uuid,
    },
    Grant {
        id: Uuid,
    },
    HostedGrant {
        id: Uuid,
        proxy_id: Uuid,
    },
    Policy {
        id: Uuid,
        version: u64,
        proxy_id: Option<Uuid>,
    },
    Result {
        key: String,
        assertion: String,
        sha256: String,
        artifact_base64: Option<String>,
        request_id: Uuid,
    },
    Workspace {
        key: String,
        assertion: String,
        entry: String,
        content_base64: Option<String>,
    },
    RetainedResult {
        key: String,
    },
}

pub(crate) async fn handle(
    State(service): State<Arc<Service>>,
    headers: HeaderMap,
    Json(input): Json<Access>,
) -> Response {
    if !authenticated(&headers, &service.token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    match service.access(input).await {
        Ok(Some(value)) => Json(value).into_response(),
        Ok(None) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => error.into_response(),
    }
}

impl Service {
    async fn find(&self, id: Uuid, grant: bool) -> Result<Option<Reservation>> {
        Ok(self
            .store
            .list(&self.config.tenant)
            .await
            .map_err(|_| Failure::UNAVAILABLE)?
            .into_iter()
            .find(|row| {
                if grant {
                    row.wire_fields["binding"]["grant_id"]
                        .as_str()
                        .and_then(|value| Uuid::parse_str(value).ok())
                        == Some(id)
                } else {
                    row.resource.id == id
                }
            }))
    }

    pub(crate) async fn review(&self, row: &Reservation, assertion: &str) -> Result<i64> {
        let binding = &row.wire_fields["binding"];
        self.review_bound(
            assertion,
            self.worker_namespace(row),
            &self.config.service_account,
            binding["service_account_uid"]
                .as_str()
                .ok_or(Failure::DENIED)?,
            binding["pod_uid"].as_str().ok_or(Failure::DENIED)?,
        )
        .await
    }

    pub(crate) async fn review_bound(
        &self,
        assertion: &str,
        namespace: &str,
        account: &str,
        account_uid: &str,
        pod_uid: &str,
    ) -> Result<i64> {
        if assertion.len() > 8192 {
            return Err(Failure::ASSERTION);
        }
        let parts: Vec<_> = assertion.split('.').collect();
        if parts.len() != 3
            || parts.iter().any(|part| {
                part.is_empty()
                    || !part
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
            })
        {
            return Err(Failure::ASSERTION);
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(parts[1])
            .map_err(|_| Failure::ASSERTION)?;
        let claims: Value = serde_json::from_slice(&bytes).map_err(|_| Failure::ASSERTION)?;
        let expiry = claims["exp"].as_i64().ok_or(Failure::ASSERTION)?;
        let now = Utc::now().timestamp();
        if expiry <= now || expiry > now + 86400 || claims["iss"] != self.config.kubernetes_issuer {
            return Err(Failure::ASSERTION);
        }
        let review = Api::<TokenReview>::all(self.kube.clone())
            .create(
                &PostParams::default(),
                &TokenReview {
                    metadata: Default::default(),
                    status: None,
                    spec: TokenReviewSpec {
                        audiences: Some(vec![self.config.exchange_audience.clone()]),
                        token: Some(assertion.to_owned()),
                    },
                },
            )
            .await
            .map_err(|_| Failure::UNAVAILABLE)?
            .status
            .ok_or(Failure::ASSERTION)?;
        if review.authenticated != Some(true)
            || review.error.is_some()
            || !review
                .audiences
                .is_some_and(|audiences| audiences.contains(&self.config.exchange_audience))
        {
            return Err(Failure::ASSERTION);
        }
        let user = review.user.ok_or(Failure::DENIED)?;
        let pod = user
            .extra
            .as_ref()
            .and_then(|extra| extra.get("authentication.kubernetes.io/pod-uid"));
        if user.username.as_deref()
            != Some(&format!("system:serviceaccount:{}:{}", namespace, account))
            || user.uid.as_deref() != Some(account_uid)
            || pod
                .filter(|values| values.len() == 1)
                .map(|values| values[0].as_str())
                != Some(pod_uid)
        {
            return Err(Failure::DENIED);
        }
        Ok(expiry)
    }

    fn grant_fields(&self, row: &Reservation) -> Value {
        let data = &row.wire_fields["binding"];
        json!({"grant_id": data["grant_id"], "run_id": row.resource.id, "tenant_id": row.resource.tenant_id,
            "sub": format!("{}/{}", row.resource.tenant_id, row.resource.key),
            "audience": self.config.audience, "cluster_id": self.config.cluster_id, "namespace": self.worker_namespace(row),
            "service_account_uid": data["service_account_uid"], "pod_uid": data["pod_uid"],
            "expires_at": row.resource.expires_at, "broker_policy": row.resource.wire_fields["broker_policy"],
            "proxy_id": row.resource.proxy_id})
    }

    async fn access(&self, input: Access) -> Result<Option<Value>> {
        match input {
            Access::BookingDispatch {
                key,
                id,
                generation,
                ticket,
            } => self
                .authorize_crawl(&key, id, generation, &ticket)
                .await
                .map(Some),
            Access::Route { id, host } => {
                if host != format!("{id}.{}", self.config.agent_domain) {
                    return Err(Failure::MISSING);
                }
                let row = self.find(id, false).await?.ok_or(Failure::MISSING)?;
                if row.wire_fields["booking_owner"].is_string() {
                    return Err(Failure::MISSING);
                }
                if crate::renewal::managed(&row) {
                    return self.managed_route(&row).await.map(Some);
                }
                let port = self
                    .profile(&row.resource.spec.runtime_profile, &row.profile_uid)
                    .await?
                    .and_then(|spec| u16::try_from(spec["port"].as_u64()?).ok())
                    .ok_or(Failure::MISSING)?;
                if !self.route_ready(&row).await? {
                    return Err(Failure::MISSING);
                }
                let address = self
                    .worker_service_address(&row, port)
                    .await?
                    .ok_or(Failure::MISSING)?;
                Ok(Some(json!({
                    "url": format!("http://{}.{}.svc:{port}", row.intent_name(), self.worker_namespace(&row)),
                    "service_ip": address.ip().to_string()
                })))
            }
            Access::Grant { id } => {
                let row = self.find(id, true).await?.ok_or(Failure::MISSING)?;
                if !self.binding_current(&row).await? {
                    return Err(Failure::MISSING);
                }
                let mut grant = self.grant_fields(&row);
                self.attach_warm_scope(&row, &mut grant).await?;
                Ok(Some(grant))
            }
            Access::HostedGrant { id, proxy_id } => {
                let row = self.find(id, true).await?.ok_or(Failure::MISSING)?;
                if row.resource.proxy_id != proxy_id || !self.binding_current(&row).await? {
                    return Err(Failure::MISSING);
                }
                let proxy_deadline = if proxy_id == self.config.proxy_id {
                    self.config.proxy_deadline
                } else {
                    let proxy = self
                        .dynamic_assignment(&row)
                        .await?
                        .ok_or(Failure::MISSING)?;
                    proxy["expires_at"]
                        .as_str()
                        .and_then(|deadline| deadline.parse::<chrono::DateTime<Utc>>().ok())
                        .ok_or(Failure::UNAVAILABLE)?
                };
                let mut grant = self.grant_fields(&row);
                grant["expires_at"] = json!(row.resource.expires_at.min(proxy_deadline));
                self.attach_warm_scope(&row, &mut grant).await?;
                Ok(Some(grant))
            }
            Access::Policy {
                id,
                version,
                proxy_id,
            } => {
                if version == 0 || version > 9_007_199_254_740_991 {
                    return Err(Failure::MISSING);
                }
                let tenant = &self.config.tenant;
                if let Some(proxy_id) = proxy_id {
                    let proxy = self
                        .proxy_for_id(&proxy_id.to_string())
                        .await?
                        .ok_or(Failure::MISSING)?;
                    if proxy["broker_policy"]["id"] != json!(id)
                        || proxy["broker_policy"]["version"] != version
                        || !self.proxy_ready(&proxy).await?
                    {
                        return Err(Failure::MISSING);
                    }
                }
                let head = self
                    .store
                    .catalog_list(tenant, "policy#")
                    .await
                    .map_err(|_| Failure::UNAVAILABLE)?
                    .into_iter()
                    .find(|head| head["id"] == json!(id))
                    .ok_or(Failure::MISSING)?;
                let engine = if proxy_id.is_some() {
                    "dogwood"
                } else {
                    "openshell"
                };
                if head["engine"] != engine {
                    return Err(Failure::MISSING);
                }
                let key = head["key"].as_str().ok_or(Failure::UNAVAILABLE)?;
                let artifact = self
                    .store
                    .catalog_get(tenant, &format!("policy-version#{key}#{version:016}"))
                    .await
                    .map_err(|_| Failure::UNAVAILABLE)?
                    .ok_or(Failure::MISSING)?;
                Ok(Some(artifact))
            }
            Access::Exchange {
                id,
                assertion,
                request_id,
            } => {
                let mut row = self.find(id, false).await?.ok_or(Failure::DENIED)?;
                if crate::renewal::managed(&row) || !self.binding_current(&row).await? {
                    return Err(Failure::DENIED);
                }
                let expiry = self.review(&row, &assertion).await?;
                if !self.binding_current(&row).await? {
                    return Err(Failure::DENIED);
                }
                let now = Utc::now().timestamp();
                let expiry = expiry
                    .min(now + 300)
                    .min(row.resource.expires_at.timestamp());
                if expiry <= now {
                    return Err(Failure::DENIED);
                }
                let grant = self.grant_fields(&row);
                let jti = Uuid::new_v4();
                row.wire_fields["requestId"] = json!(request_id);
                row.wire_fields["caller"] = row.wire_fields["binding"]["pod_uid"].clone();
                row.wire_fields["jti"] = json!(jti);
                let Some(issued) = self
                    .store
                    .write(row, "passport_issued")
                    .await
                    .map_err(|_| Failure::UNAVAILABLE)?
                else {
                    return Err(Failure::DENIED);
                };
                if !self.binding_current(&issued).await? {
                    return Err(Failure::DENIED);
                }
                Ok(Some(
                    json!({"aud": grant["audience"], "sub":grant["sub"], "cluster_id":grant["cluster_id"],
                    "namespace":grant["namespace"], "service_account_uid":grant["service_account_uid"], "pod_uid":grant["pod_uid"],
                    "run_id":id, "grant_id":grant["grant_id"], "exp":expiry, "iat":now, "jti":jti}),
                ))
            }
            Access::Workspace {
                key,
                assertion,
                entry,
                content_base64,
            } => {
                self.session_workspace(&key, &assertion, &entry, content_base64)
                    .await
            }
            Access::RetainedResult { key } => self.retained_result(&key).await,
            Access::Result {
                key,
                assertion,
                sha256,
                artifact_base64,
                request_id,
            } => {
                if !label(&key) {
                    return Err(Failure::MISSING);
                }
                if sha256.len() != 64
                    || !sha256
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    return Err(Failure::INVALID);
                }
                let original = self.load(&key).await?;
                if original.resource.session.is_some() {
                    return self
                        .session_result(&original, &assertion, &sha256, artifact_base64.as_deref())
                        .await;
                }
                if artifact_base64.is_some() {
                    return Err(Failure::INVALID);
                }
                if self.current_binding(&original).await?.is_none() {
                    return Err(Failure::MISSING);
                }
                let expiry = self.review(&original, &assertion).await?;
                // An unrelated revision or an identical concurrent write can
                // win the CAS. Refresh only within the originally verified binding.
                for _ in 0..4 {
                    let Some(mut row) = self.current_binding(&original).await? else {
                        return Err(Failure::MISSING);
                    };
                    if expiry <= Utc::now().timestamp() {
                        return Err(Failure::ASSERTION);
                    }
                    if let Some(previous) = row.wire_fields["result"].as_str() {
                        return if previous == sha256 {
                            Ok(None)
                        } else {
                            Err(Failure::CONFLICT)
                        };
                    }
                    row.wire_fields["result"] = json!(sha256);
                    row.wire_fields["requestId"] = json!(request_id);
                    row.wire_fields["caller"] = row.wire_fields["binding"]["pod_uid"].clone();
                    if let Some(written) = self
                        .store
                        .write(row, "result_recorded")
                        .await
                        .map_err(|_| Failure::UNAVAILABLE)?
                    {
                        return if self.current_binding(&written).await?.is_some() {
                            Ok(None)
                        } else {
                            Err(Failure::MISSING)
                        };
                    }
                }
                Err(Failure::UNAVAILABLE)
            }
        }
    }
}
