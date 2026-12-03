use std::sync::Arc;

use acp_pilot_lifecycle::{Reservation, ReserveError, RunResource, RunSpec, reserve};
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use chrono::{Duration, SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::{Service, label};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Operation {
    tenant: String,
    caller: String,
    roles: Vec<String>,
    key: String,
    request_id: Uuid,
    method: String,
    body_base64: Option<String>,
    limit: Option<usize>,
    after: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    ttl_seconds: i64,
    guardrail_proxy_key: String,
    sandbox_policy: Value,
    runtime_profile: Option<String>,
    #[serde(default)]
    warm_session: bool,
    prompt: Option<String>,
    tools: Option<Vec<String>>,
    session_key: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Failure(StatusCode, &'static str);
type Result<T> = std::result::Result<T, Failure>;

impl Failure {
    pub(crate) const DENIED: Self = Self(StatusCode::FORBIDDEN, "denied");
    pub(crate) const ASSERTION: Self = Self(StatusCode::UNAUTHORIZED, "invalid_assertion");
    pub(crate) const UNAVAILABLE: Self = Self(StatusCode::SERVICE_UNAVAILABLE, "unavailable");
    pub(crate) const MISSING: Self = Self(StatusCode::NOT_FOUND, "not_found");
    pub(crate) const PAGINATION: Self = Self(StatusCode::BAD_REQUEST, "invalid_pagination");
    pub(crate) const INVALID: Self =
        Self(StatusCode::UNPROCESSABLE_ENTITY, "invalid_specification");
    pub(crate) const BAD_REQUEST: Self = Self(StatusCode::BAD_REQUEST, "invalid_request");
    pub(crate) const BINDING_CONFLICT: Self = Self(StatusCode::CONFLICT, "binding_conflict");
    pub(crate) const SCHEDULE_QUOTA: Self = Self(StatusCode::CONFLICT, "schedule_quota");
    pub(crate) const CONFLICT: Self = Self(StatusCode::CONFLICT, "conflict");
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"code": self.1}))).into_response()
    }
}

pub(crate) fn authenticated(headers: &HeaderMap, token: &str) -> bool {
    let mut auth = headers.get_all("authorization").iter();
    let credential = auth
        .next()
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    credential.is_some_and(|value| {
        auth.next().is_none() && Sha256::digest(value).ct_eq(&Sha256::digest(token)).into()
    })
}

pub(crate) async fn handle(
    State(service): State<Arc<Service>>,
    headers: HeaderMap,
    Json(operation): Json<Operation>,
) -> Response {
    if !authenticated(&headers, &service.token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if operation.tenant != service.config.tenant
        || !label(&operation.key)
        || operation.caller.is_empty()
        || operation.roles.as_slice() != ["manager"]
    {
        return Failure::MISSING.into_response();
    }
    match service.manage(operation).await {
        Ok((status, result)) => (status, Json(result)).into_response(),
        Err(error) => error.into_response(),
    }
}

impl Service {
    async fn manage(&self, operation: Operation) -> Result<(StatusCode, Value)> {
        if operation.method == "LIST" {
            return Ok((
                StatusCode::OK,
                self.list(operation.limit, operation.after.as_deref())
                    .await?,
            ));
        }
        let (row, status) = match operation.method.as_str() {
            "PUT" => self.create(&operation, None).await?,
            "GET" => (self.load(&operation.key).await?, StatusCode::OK),
            "DELETE" => (self.revoke(&operation, None).await?, StatusCode::ACCEPTED),
            _ => return Err(Failure::MISSING),
        };
        Ok((status, self.observe(&row).await?))
    }

    async fn list(&self, limit: Option<usize>, after: Option<&str>) -> Result<Value> {
        let limit = limit
            .filter(|limit| (1..=100).contains(limit))
            .ok_or(Failure::INVALID)?;
        let after = after
            .filter(|after| after.is_empty() || label(after))
            .ok_or(Failure::INVALID)?;
        let rows = self
            .store
            .list(&self.config.tenant)
            .await
            .map_err(|_| Failure::UNAVAILABLE)?;
        let mut rows = rows.iter().filter(|row| row.resource.key.as_str() > after);
        let mut items = Vec::new();
        for row in rows.by_ref().take(limit) {
            items.push(self.observe(row).await?);
        }
        let next = if rows.next().is_some() {
            Some(
                URL_SAFE_NO_PAD.encode(
                    json!({"scope":[self.config.tenant, "agents"],
                "after": items.last().ok_or(Failure::UNAVAILABLE)?["key"]})
                    .to_string(),
                ),
            )
        } else {
            None
        };
        Ok(json!({"items":items,"next_cursor":next}))
    }

    pub(crate) async fn load(&self, key: &str) -> Result<Reservation> {
        self.store
            .get(&self.config.tenant, key)
            .await
            .map_err(|_| Failure::UNAVAILABLE)?
            .ok_or(Failure::MISSING)
    }

    pub(crate) async fn create(
        &self,
        operation: &Operation,
        guard: Option<&crate::booking_crawl::ClaimGuard<'_>>,
    ) -> Result<(Reservation, StatusCode)> {
        let invalid_json = || Failure(StatusCode::BAD_REQUEST, "invalid_request");
        let body = STANDARD
            .decode(operation.body_base64.as_deref().unwrap_or_default())
            .map_err(|_| invalid_json())?;
        if body.len() > 131072 {
            return Err(Failure(StatusCode::PAYLOAD_TOO_LARGE, "body_too_large"));
        }
        let mut value: Value = serde_json::from_slice(&body).map_err(|_| invalid_json())?;
        let input: Input = serde_json::from_value(value.clone()).map_err(|_| Failure::INVALID)?;
        let c = &self.config;
        // Product worker identities can only be reserved under the durable product guard.
        if c.sessions.as_ref().is_some_and(|s| s.dynamic.is_some())
            && (input
                .session_key
                .as_deref()
                .and_then(crate::hud_placement::product_handle)
                .is_some()
                || operation
                    .key
                    .get(..40)
                    .and_then(crate::hud_placement::product_handle)
                    .is_some())
        {
            return Err(Failure::DENIED);
        }
        let requested_profile = match (&input.runtime_profile, &input.prompt, &input.tools) {
            (Some(name), None, None)
                if value.get("prompt").is_none() && value.get("tools").is_none() =>
            {
                Some(name)
            }
            (None, Some(prompt), Some(tools))
                if value.get("runtime_profile").is_none()
                    && prompt.len() <= 8192
                    && !prompt.contains('\0')
                    && tools.len() <= 64
                    && tools.iter().all(|tool| label(tool))
                    && tools
                        .iter()
                        .collect::<std::collections::BTreeSet<_>>()
                        .len()
                        == tools.len() =>
            {
                None
            }
            _ => return Err(Failure::INVALID),
        };
        let prompt_worker = input.runtime_profile.is_none();
        let fingerprint = format!("{:x}", Sha256::digest(value.to_string()));
        if let Some(row) = self
            .store
            .get(&c.tenant, &operation.key)
            .await
            .map_err(|_| Failure::UNAVAILABLE)?
        {
            if row.wire_fields["booking_owner"] != json!(guard.map(|g| g.owner)) {
                return Err(Failure::MISSING);
            }
            if row.fingerprint != fingerprint {
                return Err(Failure::CONFLICT);
            }
            return Ok((row, StatusCode::OK));
        }
        if guard.is_none()
            && c.booking.as_ref().and_then(|b| b.crawl.as_ref()).is_some()
            && crate::booking_crawl::owned_worker_key(&operation.key)
        {
            return Err(Failure::MISSING);
        }
        if !c.accept_new {
            return Err(Failure::UNAVAILABLE);
        }
        let profile = requested_profile
            .or(c.default_worker.as_ref())
            .or_else(|| c.renewal.is_none().then_some(&c.profile))
            .ok_or(Failure::INVALID)?;
        if guard.is_none()
            && self
                .config
                .booking
                .as_ref()
                .and_then(|b| b.crawl.as_ref())
                .and_then(|cfg| cfg.uid_for(profile))
                .is_some()
        {
            return Err(Failure::INVALID);
        }
        let profile_uid = self
            .worker_profile_uid(profile, input.session_key.is_some())
            .ok_or(Failure::INVALID)?;
        if (input.session_key.is_none() && value.get("session_key").is_some())
            || c.sessions.is_some() != input.session_key.is_some()
            || (input.session_key.is_some() && input.guardrail_proxy_key != c.proxy_key)
            || (prompt_worker && (input.session_key.is_some() || guard.is_some()))
            || (!prompt_worker && input.sandbox_policy != c.sandbox_selector)
            || !(1..=crate::default_max_ttl_seconds()).contains(&input.ttl_seconds)
            || (guard.is_none() && input.ttl_seconds > c.max_ttl_seconds)
        {
            return Err(Failure::INVALID);
        }
        self.profile(profile, profile_uid)
            .await?
            .ok_or(Failure::INVALID)?;
        let now = chrono::DateTime::from_timestamp_millis(Utc::now().timestamp_millis())
            .ok_or(Failure::UNAVAILABLE)?;
        let deadline = guard
            .map(|g| g.deadline)
            .unwrap_or(now + Duration::seconds(input.ttl_seconds));
        let session = match &input.session_key {
            Some(key) => Some(
                self.session_scope(key, profile, profile_uid, deadline)
                    .await?
                    .ok_or(Failure::INVALID)?,
            ),
            None => None,
        };
        let managed = c.managed_worker_profile(profile, profile_uid, session.is_some());
        if value.get("warm_session").is_some()
            && (!input.warm_session
                || !managed
                || !c.renewal.as_ref().is_some_and(|cfg| cfg.warm_sessions))
        {
            return Err(Failure::INVALID);
        }
        if managed && (prompt_worker || guard.is_some()) {
            return Err(Failure::INVALID);
        }
        if managed
            && (input.guardrail_proxy_key != c.proxy_key
                || input.ttl_seconds <= crate::renewal::DELIVERY_LEAD_SECONDS)
        {
            return Err(Failure::INVALID);
        }
        let proxy_key = format!("proxy#{}", input.guardrail_proxy_key);
        let assignment = if input.guardrail_proxy_key == c.proxy_key {
            if deadline > c.proxy_deadline {
                return Err(Failure::INVALID);
            }
            None
        } else {
            if !label(&input.guardrail_proxy_key) || c.dynamic_proxy.is_none() {
                return Err(Failure::INVALID);
            }
            let proxy = self
                .store
                .catalog_get(&c.tenant, &proxy_key)
                .await
                .map_err(|_| Failure::UNAVAILABLE)?
                .filter(crate::catalog::proxy_active)
                .ok_or(Failure::INVALID)?;
            if !proxy["booking_owner"].is_null()
                && proxy["booking_owner"] != json!(guard.map(|g| g.owner))
            {
                return Err(Failure::INVALID);
            }
            let expires = proxy["expires_at"]
                .as_str()
                .and_then(|v| chrono::DateTime::parse_from_rfc3339(v).ok())
                .ok_or(Failure::UNAVAILABLE)?;
            if deadline > expires
                || (!prompt_worker && proxy["spec"]["policy"] != c.broker_selector)
            {
                return Err(Failure::INVALID);
            }
            Some(proxy)
        };
        let proxy_id = assignment
            .as_ref()
            .map(|row| serde_json::from_value(row["id"].clone()))
            .transpose()
            .map_err(|_| Failure::UNAVAILABLE)?
            .unwrap_or(c.proxy_id);
        let broker_policy = assignment
            .as_ref()
            .map(|row| &row["broker_policy"])
            .unwrap_or(&c.broker_policy);
        let fields = value.as_object_mut().ok_or(Failure::INVALID)?;
        fields.remove("runtime_profile");
        fields.remove("session_key");
        let sandbox_key = input.sandbox_policy["key"]
            .as_str()
            .ok_or(Failure::INVALID)?;
        let sandbox_version = input.sandbox_policy["version"]
            .as_u64()
            .filter(|version| (1..=9_007_199_254_740_991).contains(version))
            .ok_or(Failure::INVALID)?;
        if !label(sandbox_key)
            || input.sandbox_policy.as_object().map(|fields| fields.len()) != Some(2)
        {
            return Err(Failure::INVALID);
        }
        let sandbox_policy = self.store.catalog_get(&c.tenant,&format!("policy-version#{sandbox_key}#{sandbox_version:016}"))
            .await.map_err(|_| Failure::UNAVAILABLE)?
            .map(|artifact| {
                if artifact["engine"] != "openshell" { return Err(Failure::INVALID); }
                Ok(json!({"id":artifact["id"], "version":artifact["version"], "engine":artifact["engine"], "sha256":artifact["sha256"]}))
            }).transpose()?;
        let sandbox_policy = sandbox_policy
            .or_else(|| {
                (input.sandbox_policy == c.sandbox_selector).then(|| c.sandbox_policy.clone())
            })
            .ok_or(Failure::INVALID)?;
        let mut candidate = Reservation {
            resource: RunResource {
                tenant_id: c.tenant.clone(),
                key: operation.key.clone(),
                id: Uuid::new_v4(),
                expires_at: deadline,
                spec: RunSpec {
                    runtime_profile: profile.clone(),
                    session_key: input.session_key,
                    wire_fields: value,
                },
                proxy_id,
                session,
                wire_fields: json!({"kind":"agents", "created_at": now.to_rfc3339_opts(SecondsFormat::Millis, true),
                    "broker_policy": broker_policy, "sandbox_policy": sandbox_policy}),
            },
            fingerprint,
            profile_uid: profile_uid.to_owned(),
            version: 0,
            intent_uid: None,
            closed: false,
            cleaned: false,
            wire_fields: json!({"requestId": operation.request_id, "caller": operation.caller, "managed_passport": managed, "managed_ingress": managed && c.renewal.as_ref().is_some_and(|cfg| cfg.ingress_image.is_some())}),
        };
        if input.warm_session {
            candidate.wire_fields["warm_session"] = json!(true);
        }
        if let Some(g) = guard {
            candidate.wire_fields["booking_owner"] = json!(g.owner);
        }
        if let Some(mut proxy) = assignment {
            for _ in 0..5 {
                if !crate::catalog::proxy_active(&proxy) {
                    return Err(Failure::INVALID);
                }
                if let Some(row) = self
                    .store
                    .write_with_proxy_guard(
                        candidate.clone(),
                        "reserved",
                        Some((&proxy_key, &proxy)),
                        guard.map(|g| (g.key, g.record)),
                    )
                    .await
                    .map_err(|_| Failure::UNAVAILABLE)?
                {
                    return Ok((row, StatusCode::CREATED));
                }
                if let Some(existing) = self
                    .store
                    .get(&c.tenant, &operation.key)
                    .await
                    .map_err(|_| Failure::UNAVAILABLE)?
                {
                    if existing.wire_fields["booking_owner"]
                        != candidate.wire_fields["booking_owner"]
                        || existing.fingerprint != candidate.fingerprint
                    {
                        return Err(Failure::CONFLICT);
                    }
                    return Ok((existing, StatusCode::OK));
                }
                proxy = self
                    .store
                    .catalog_get(&c.tenant, &proxy_key)
                    .await
                    .map_err(|_| Failure::UNAVAILABLE)?
                    .filter(|row| row["id"] == json!(candidate.resource.proxy_id))
                    .ok_or(Failure::INVALID)?;
            }
            return Err(Failure::UNAVAILABLE);
        }
        if let Some(g) = guard {
            let row = self
                .store
                .write_with_proxy_guard(candidate, "reserved", None, Some((g.key, g.record)))
                .await
                .map_err(|_| Failure::UNAVAILABLE)?
                .ok_or(Failure::CONFLICT)?;
            return Ok((row, StatusCode::CREATED));
        }
        let (row, created) =
            reserve(&self.store, candidate)
                .await
                .map_err(|error| match error {
                    ReserveError::Conflict => Failure::CONFLICT,
                    _ => Failure::UNAVAILABLE,
                })?;
        Ok((
            row,
            if created {
                StatusCode::CREATED
            } else {
                StatusCode::OK
            },
        ))
    }

    pub(crate) async fn revoke(
        &self,
        operation: &Operation,
        owner: Option<Uuid>,
    ) -> Result<Reservation> {
        loop {
            let mut row = self.load(&operation.key).await?;
            if row.wire_fields["booking_owner"] != json!(owner) {
                return Err(Failure::MISSING);
            }
            if row.closed || row.cleaned || row.resource.expires_at <= Utc::now() {
                return Ok(row);
            }
            self.write_fence(&row, "closed").await?;
            row.closed = true;
            row.wire_fields["binding"] = Value::Null;
            row.wire_fields["requestId"] = json!(operation.request_id);
            row.wire_fields["caller"] = json!(operation.caller);
            if let Some(row) = self
                .store
                .write(row, "delete_requested")
                .await
                .map_err(|_| Failure::UNAVAILABLE)?
            {
                return Ok(row);
            }
        }
    }
}
