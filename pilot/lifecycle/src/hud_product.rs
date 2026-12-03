//! Owner-bound product sessions. Only this controller writes the TenantSession CR.
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Utc};
use kube::{
    ResourceExt,
    api::{DeleteParams, DynamicObject, PostParams, Preconditions},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    Service,
    management::{Failure, authenticated},
};

type Result<T> = std::result::Result<T, Failure>;
const ROLES: [&str; 3] = ["coach", "understanding", "investigation"];
const INSTANCE: &str = "agent-control-plane.io/hud-instance";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    pub roles: BTreeMap<String, String>,
    pub ttl_seconds: i64,
}

impl Config {
    pub(crate) fn valid(&self, config: &crate::Config) -> bool {
        (180..=config.max_ttl_seconds).contains(&self.ttl_seconds)
            && self.roles.len() == ROLES.len()
            && config.sessions.as_ref().is_some_and(|sessions| {
                ROLES
                    .iter()
                    .filter_map(|role| self.roles.get(*role))
                    .filter_map(|profile| sessions.profiles.get(profile))
                    .collect::<BTreeSet<_>>()
                    .len()
                    == 3
            })
    }
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
enum Operation {
    Start {
        gesture: Uuid,
        roles: BTreeSet<String>,
    },
    Status {
        handle: Uuid,
    },
    Stop {
        handle: Uuid,
    },
    Investigate {
        handle: Uuid,
        parent_execution_id: Uuid,
    },
    Credential {
        handle: Uuid,
        role: String,
    },
}

#[derive(Deserialize)]
pub(crate) struct Request {
    tenant: String,
    owner: String,
    #[serde(flatten)]
    operation: Operation,
}

pub(crate) async fn handle(
    State(service): State<Arc<Service>>,
    headers: HeaderMap,
    Json(request): Json<Request>,
) -> Response {
    if !authenticated(&headers, &service.token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if service.config.hud_product.is_none()
        || request.tenant != service.config.tenant
        || !crate::label(&request.owner)
    {
        return Failure::MISSING.into_response();
    }
    match service.hud_op(request).await {
        Ok((status, public)) => (status, Json(public)).into_response(),
        Err(error) => error.into_response(),
    }
}

fn unavailable<T>(_: T) -> Failure {
    Failure::UNAVAILABLE
}
fn active(row: &Value) -> bool {
    row["closed"] == false
        && row["expires_ms"]
            .as_i64()
            .is_some_and(|ms| ms > Utc::now().timestamp_millis())
}
fn product_key(handle: Uuid) -> String {
    format!("hud-product#{handle}")
}
fn row_handle(row: &Value) -> Result<Uuid> {
    row["handle"]
        .as_str()
        .and_then(|s| s.parse().ok())
        .ok_or(Failure::UNAVAILABLE)
}
fn role_status(slot: &Value, obs: &Value, active: bool) -> Value {
    json!({"execution_id":slot["execution_id"],"generation":slot["generation"],"requested":slot["requested"],
        "parent_execution_id":slot["parent_execution_id"], "pod_running":obs["pod_running"]==true,
        "worker_authorized":active && obs["worker_authorized"]==true,
        "result_observed":obs["result_observed"]==true})
}

impl Service {
    async fn hud_get(&self, handle: Uuid) -> Result<Value> {
        self.store
            .catalog_get(&self.config.tenant, &product_key(handle))
            .await
            .map_err(unavailable)?
            .ok_or(Failure::MISSING)
    }

    pub(crate) async fn hud_scope_active(&self, key: &str, uid: &str) -> Result<bool> {
        let Some(handle) = key
            .strip_prefix("hud-")
            .and_then(|s| Uuid::parse_str(s).ok())
        else {
            return Ok(true);
        };

        Ok(self
            .store
            .catalog_get(&self.config.tenant, &product_key(handle))
            .await
            .map_err(unavailable)?
            .map_or(self.config.hud_product.is_none(), |row| {
                active(&row) && row["session_uid"] == uid && row["session_key"] == key
            }))
    }

    async fn hud_cas(&self, old: &Value, new: &Value) -> Result<bool> {
        self.store
            .catalog_commit(
                &self.config.tenant,
                &product_key(row_handle(old)?),
                Some(old),
                new,
                None,
            )
            .await
            .map_err(unavailable)
    }

    async fn hud_start(
        &self,
        owner: &str,
        gesture: Uuid,
        selected: &BTreeSet<String>,
    ) -> Result<(StatusCode, Value)> {
        if selected.is_empty()
            || selected
                .iter()
                .any(|r| !matches!(r.as_str(), "coach" | "understanding"))
        {
            return Err(Failure::INVALID);
        }
        let cfg = self.config.hud_product.as_ref().ok_or(Failure::MISSING)?;
        let profiles = &self
            .config
            .sessions
            .as_ref()
            .ok_or(Failure::UNAVAILABLE)?
            .profiles;
        let tenant = &self.config.tenant;
        let index = format!(
            "hud-gesture#{:x}",
            Sha256::digest(json!([owner, gesture]).to_string())
        );
        for _ in 0..5 {
            if let Some(link) = self
                .store
                .catalog_get(tenant, &index)
                .await
                .map_err(unavailable)?
            {
                let row = self.hud_get(row_handle(&link)?).await?;
                if row["owner"] != owner {
                    return Err(Failure::MISSING);
                }
                if link["roles"] != json!(selected) {
                    return Err(Failure::CONFLICT);
                }
                return Ok((StatusCode::OK, row));
            }
            if self
                .store
                .catalog_get(tenant, "hud-tenant#v1")
                .await
                .map_err(unavailable)?
                != Some(json!({"tenant":tenant, "version":1}))
            {
                return Err(Failure::MISSING);
            }
            if !self.config.accept_new {
                return Err(Failure::UNAVAILABLE);
            }
            let now = Utc::now().timestamp_millis();
            let expires =
                (now + cfg.ttl_seconds * 1000).min(self.config.proxy_deadline.timestamp_millis());
            if expires <= now + 150_000 {
                return Err(Failure::UNAVAILABLE);
            }
            let handle = Uuid::new_v4();
            let mut roles = json!({});
            for (role, profile) in &cfg.roles {
                roles[role] = json!({"profile":profile,"profile_uid":profiles[profile],"generation":1,"requested":selected.contains(role),
                    "execution_id":Uuid::new_v4(),"parent_execution_id":null});
            }
            let row = json!({"tenant":tenant,"owner":owner,"handle":handle,"epoch":Uuid::new_v4(),
                "session_key":format!("hud-{handle}"),"session_uid":null,"instance":Uuid::new_v4(),"expires_ms":expires,
                "closed":false,"cleanup_complete":false,"roles":roles,
                "proxy_key":self.config.proxy_key,"broker_policy":self.config.broker_selector});
            if self
                .store
                .catalog_commit(
                    tenant,
                    &product_key(handle),
                    None,
                    &row,
                    Some((&index, &json!({"handle":handle,"roles":selected}))),
                )
                .await
                .map_err(unavailable)?
            {
                return Ok((StatusCode::CREATED, row));
            }
        }
        Err(Failure::CONFLICT)
    }

    async fn hud_close(&self, row: &Value) -> Result<Option<Value>> {
        if row["closed"] == true {
            return Ok(Some(row.clone()));
        }
        let tenant = &self.config.tenant;
        let epoch = row["epoch"].as_str().ok_or(Failure::UNAVAILABLE)?;
        let key = format!("hud-session#{epoch}");
        let old = self
            .store
            .catalog_get(tenant, &key)
            .await
            .map_err(unavailable)?;
        let mut warm = old.clone().unwrap_or_else(
            || json!({"tenant":tenant,"session":row["session_uid"],"epoch":epoch,"roles":{}}),
        );
        // A closed epoch is a permanent fence against an in-flight or retried first assignment.
        warm["closed"] = json!(true);
        warm["roles"] = json!({});
        let mut next = row.clone();
        next["closed"] = json!(true);
        let ok = self
            .store
            .catalog_compare_and_swap(
                tenant,
                &product_key(row_handle(row)?),
                Some(row),
                &next,
                Some((&key, old.as_ref(), &warm)),
                &[],
            )
            .await
            .map_err(unavailable)?;
        Ok(ok.then_some(next))
    }

    async fn hud_op(&self, request: Request) -> Result<(StatusCode, Value)> {
        let owner = request.owner;
        if let Operation::Start { gesture, roles } = request.operation {
            let (status, row) = self.hud_start(&owner, gesture, &roles).await?;
            return Ok((status, self.hud_status(&row).await?));
        }
        let handle = match request.operation {
            Operation::Status { handle }
            | Operation::Stop { handle }
            | Operation::Investigate { handle, .. }
            | Operation::Credential { handle, .. } => handle,
            _ => unreachable!(),
        };
        for _ in 0..8 {
            let row = self.hud_get(handle).await?;
            if row["owner"] != owner {
                return Err(Failure::MISSING);
            }
            match &request.operation {
                Operation::Status { .. } => {
                    return Ok((StatusCode::OK, self.hud_status(&row).await?));
                }
                Operation::Stop { .. } => {
                    if let Some(closed) = self.hud_close(&row).await? {
                        return Ok((StatusCode::ACCEPTED, self.hud_status(&closed).await?));
                    }
                }
                Operation::Credential { role, .. } => {
                    if !active(&row)
                        || !ROLES.contains(&role.as_str())
                        || row["roles"][role]["requested"] != true
                        || row["session_uid"].is_null()
                    {
                        return Err(Failure::CONFLICT);
                    }
                    // This internal reply is consumed by the trusted role-token issuer only.
                    return Ok((StatusCode::OK, row));
                }
                Operation::Investigate {
                    parent_execution_id,
                    ..
                } => {
                    if !active(&row) {
                        return Err(Failure::CONFLICT);
                    }
                    let parent = json!(parent_execution_id);
                    if !["coach", "understanding"].iter().any(|role| {
                        row["roles"][role]["execution_id"] == parent
                            && row["roles"][role]["requested"] == true
                    }) {
                        return Err(Failure::MISSING);
                    }
                    let slot = &row["roles"]["investigation"];
                    if slot["requested"] == true {
                        if slot["parent_execution_id"] != parent {
                            return Err(Failure::CONFLICT);
                        }
                        return Ok((StatusCode::OK, self.hud_status(&row).await?));
                    }
                    let mut next = row.clone();
                    next["roles"]["investigation"]["requested"] = json!(true);
                    next["roles"]["investigation"]["parent_execution_id"] = parent;
                    if self.hud_cas(&row, &next).await? {
                        return Ok((StatusCode::ACCEPTED, self.hud_status(&next).await?));
                    }
                }
                _ => unreachable!(),
            }
        }
        Err(Failure::CONFLICT)
    }

    pub(crate) async fn hud_status(&self, row: &Value) -> Result<Value> {
        let open = active(row);
        let mut roles = json!({});
        for role in ROLES {
            let observed = if open
                && row["roles"][role]["requested"] == true
                && row["session_uid"].is_string()
                && self
                    .config
                    .sessions
                    .as_ref()
                    .is_some_and(|cfg| cfg.dynamic.is_some())
            {
                self.hud_worker_observation(row, role).await?
            } else {
                Value::Null
            };
            roles[role] = role_status(&row["roles"][role], &observed, open);
        }
        Ok(
            json!({"handle":row["handle"],"epoch":row["epoch"],"expires_ms":row["expires_ms"],"session_uid":row["session_uid"],
            "closed":!open,"roles":roles,"revocation":if open{"active"}else{"revoked"},
            "cleanup":if open{"active"}else if row["cleanup_complete"]==true{"complete"}else{"pending"}}),
        )
    }

    pub(crate) async fn reconcile_hud_products(&self) {
        if self.config.hud_product.is_none() {
            return;
        }
        let Ok(rows) = self
            .store
            .catalog_list(&self.config.tenant, "hud-product#")
            .await
        else {
            eprintln!("HUD session catalog unavailable");
            return;
        };
        for row in rows {
            if row["cleanup_complete"] != true && self.reconcile_hud_product(&row).await.is_err() {
                eprintln!("HUD session reconciliation deferred");
            }
        }
    }

    pub(crate) async fn reconcile_hud_product(&self, row: &Value) -> Result<()> {
        if !active(row) && row["closed"] == false {
            self.hud_close(row).await?;
            return Ok(());
        }
        let key = row["session_key"].as_str().ok_or(Failure::UNAVAILABLE)?;
        let api = self.sessions_api();
        let existing = api.get_opt(key).await.map_err(unavailable)?;
        let spec = json!({"tenant":row["tenant"],"proxyKey":row["proxy_key"],"brokerPolicy":row["broker_policy"],
            "expiresAt":DateTime::from_timestamp_millis(row["expires_ms"].as_i64().ok_or(Failure::UNAVAILABLE)?).ok_or(Failure::UNAVAILABLE)?.to_rfc3339(),
            "profiles": ROLES.iter().map(|role|json!({"name":row["roles"][role]["profile"],"uid":row["roles"][role]["profile_uid"]})).collect::<Vec<_>>()});
        let bound = row["session_uid"].as_str();
        let instance = row["instance"].as_str().ok_or(Failure::UNAVAILABLE)?;
        let current =
            existing.filter(|cr| bound.is_none_or(|uid| cr.uid().as_deref() == Some(uid)));
        if let Some(cr) = current {
            let uid = cr.uid().ok_or(Failure::UNAVAILABLE)?;
            let owned = cr
                .annotations()
                .get(INSTANCE)
                .is_some_and(|nonce| nonce == instance)
                && bound.is_none_or(|pin| pin == uid)
                && cr.data["spec"] == spec;
            if !owned {
                self.hud_close(row).await?;
                return Err(Failure::CONFLICT);
            }
            if row["closed"] == true {
                if cr.metadata.deletion_timestamp.is_none() {
                    api.delete(
                        key,
                        &DeleteParams {
                            preconditions: Some(Preconditions {
                                uid: Some(uid),
                                resource_version: cr.resource_version(),
                            }),
                            ..Default::default()
                        },
                    )
                    .await
                    .map_err(unavailable)?;
                }
            } else if cr.metadata.deletion_timestamp.is_some() {
                self.hud_close(row).await?;
            } else if bound.is_none() {
                let mut next = row.clone();
                next["session_uid"] = json!(uid);
                self.hud_cas(row, &next).await?;
            } else if self
                .config
                .sessions
                .as_ref()
                .is_some_and(|s| s.dynamic.is_some())
            {
                // One role's provisioning failure must not block other requested roles.
                let mut outcome = Ok(());
                for role in ROLES {
                    if row["roles"][role]["requested"] == true
                        && let Err(err) = self.ensure_hud_worker(row, role).await
                    {
                        outcome = Err(err);
                    }
                }
                outcome?;
            }
        } else if row["closed"] == true {
            let mut clean = true;
            if self
                .config
                .sessions
                .as_ref()
                .is_some_and(|s| s.dynamic.is_some())
            {
                clean = self.retire_hud_placements(row).await?;
            } else if let Some(uid) = bound {
                let namespaces =
                    kube::Api::<k8s_openapi::api::core::v1::Namespace>::all(self.kube.clone());
                for role in ROLES {
                    let profile_uid = row["roles"][role]["profile_uid"]
                        .as_str()
                        .ok_or(Failure::UNAVAILABLE)?;
                    let name =
                        crate::session::session_namespace(&self.config.tenant, uid, profile_uid);
                    if namespaces
                        .get_opt(&name)
                        .await
                        .map_err(unavailable)?
                        .is_some()
                    {
                        clean = false;
                    }
                }
            }
            if clean {
                let mut next = row.clone();
                next["cleanup_complete"] = json!(true);
                self.hud_cas(row, &next).await?;
            }
        } else if bound.is_none() {
            let cr:DynamicObject=serde_json::from_value(json!({"apiVersion":"agent-control-plane.io/v1alpha1","kind":"TenantSession",
                "metadata":{"name":key,"namespace":self.config.namespace,"annotations":{INSTANCE:instance}},
                "spec":spec})).map_err(unavailable)?;
            api.create(&PostParams::default(), &cr)
                .await
                .map_err(unavailable)?;
        } else {
            // A missing pinned UID cannot be replaced by another incarnation.
            self.hud_close(row).await?;
        }
        Ok(())
    }
}
