//! Tenant-isolated warm-session storage and the live Pod binding used to dispatch work.
use crate::{
    Service, label,
    management::{Failure, authenticated},
};
use acp_pilot_lifecycle::Reservation;
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use chrono::Utc;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use uuid::Uuid;

type Result<T> = std::result::Result<T, Failure>;

pub(crate) fn signing_key(psk: &[u8]) -> String {
    let mut digest = Sha256::new();
    digest.update(b"meeting-hud.semantic.signing-key.v1\0");
    digest.update(psk);
    format!("{:x}", digest.finalize())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Binding {
    run_key: String,
    grant_id: Uuid,
}
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Op {
    Read {
        epoch: Uuid,
    },
    Pending,
    Resolve {
        run_key: String,
    },
    Binding {
        binding: Binding,
    },
    Commit {
        epoch: Uuid,
        previous: Option<Value>,
        next: Value,
        binding: Option<Binding>,
        link: Option<String>,
    },
}
fn product_assignment_matches(
    execution: &Value,
    run: &Reservation,
    session: &Value,
    link: Option<&str>,
) -> bool {
    let Some(role) = execution["role"].as_str() else {
        return false;
    };
    let slot = &session["roles"][role];
    session["tenant"] == execution["tenant"]
        && session["session"] == execution["session_uid"]
        && session["epoch"] == execution["epoch"]
        && slot["generation"] == execution["generation"]
        && slot["execution_id"] == execution["execution_id"]
        && slot["parent_execution_id"] == execution["parent_execution_id"]
        && slot["binding"]["run_key"] == run.resource.key
        && slot["binding"]["grant_id"] == run.wire_fields["binding"]["grant_id"]
        && link.is_none_or(|new_role| new_role == role)
}
pub(crate) async fn handle(
    State(s): State<Arc<Service>>,
    h: HeaderMap,
    Json(op): Json<Op>,
) -> Response {
    if !authenticated(&h, &s.token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    if !s
        .config
        .renewal
        .as_ref()
        .is_some_and(|c| c.warm_sessions && c.ingress_image.is_some())
    {
        return Failure::MISSING.into_response();
    }
    match s.warm_op(op).await {
        Ok(v) => Json(v).into_response(),
        Err(e) => e.into_response(),
    }
}
impl Service {
    async fn warm_run(&self, b: &Binding) -> Result<Reservation> {
        if !label(&b.run_key) {
            return Err(Failure::MISSING);
        }
        let row = self.load(&b.run_key).await?;
        if row.wire_fields["warm_session"] != true
            || !crate::renewal::ingress(&row)
            || row.wire_fields["binding"]["grant_id"] != json!(b.grant_id)
            || !self.binding_current(&row).await?
        {
            return Err(Failure::MISSING);
        }
        Ok(row)
    }

    async fn warm_op(&self, op: Op) -> Result<Value> {
        let t = &self.config.tenant;
        match op {
            Op::Read { epoch } => Ok(self
                .store
                .catalog_get(t, &format!("hud-session#{epoch}"))
                .await
                .map_err(|_| Failure::UNAVAILABLE)?
                .unwrap_or(Value::Null)),
            Op::Pending => {
                let rows = self
                    .store
                    .catalog_list(t, "hud-session#")
                    .await
                    .map_err(|_| Failure::UNAVAILABLE)?;
                let now = Utc::now().timestamp_millis();
                let mut ready = Vec::new();
                for row in rows {
                    if row["closed"] != false {
                        continue;
                    }
                    let Some(roles) = row["roles"].as_object() else {
                        continue;
                    };
                    for (name, role) in roles {
                        let Some(records) = role["records"].as_array() else {
                            continue;
                        };
                        let mut expire = false;
                        for r in records {
                            if r["deadline_ms"].as_i64().is_none_or(|d| d <= now) {
                                if matches!(
                                    r["state"].as_str(),
                                    Some("queued" | "delivered" | "completed")
                                ) {
                                    expire = true;
                                }
                            } else if r["cancel_requested"] == true {
                                ready.push(json!([row["epoch"], name, r["id"], "cancel"]));
                            } else if r["state"] == "queued" {
                                ready.push(json!([row["epoch"], name, r["id"], "dispatch"]));
                            }
                        }
                        if expire {
                            ready.push(json!([row["epoch"], name, null, "expire"]));
                        }
                    }
                }
                Ok(json!(ready))
            }
            Op::Resolve { run_key } => {
                if !label(&run_key) {
                    return Err(Failure::MISSING);
                }
                let row = self.load(&run_key).await?;
                if row.wire_fields["warm_session"] != true || !self.binding_current(&row).await? {
                    return Err(Failure::MISSING);
                }
                Ok(
                    json!({"binding":{"run_key":run_key,"grant_id":row.wire_fields["binding"]["grant_id"]},"expires_ms":row.resource.expires_at.timestamp_millis(),"hud_execution":row.wire_fields["hud_execution"]}),
                )
            }
            Op::Binding { binding } => {
                let row = self.warm_run(&binding).await?;
                Ok(
                    json!({"route":self.managed_route(&row).await?, "expires_ms":row.resource.expires_at.timestamp_millis()}),
                )
            }
            Op::Commit {
                epoch,
                previous,
                next,
                binding,
                link,
            } => {
                if next["epoch"] != json!(epoch)
                    || next["tenant"] != *t
                    || next.to_string().len() > 256_000
                {
                    return Err(Failure::INVALID);
                }
                let row = match binding.as_ref() {
                    Some(b) => Some(self.warm_run(b).await?),
                    None => None,
                };
                if let Some(run) = row.as_ref()
                    && let Some(execution) = run.wire_fields.get("hud_execution")
                    && !product_assignment_matches(execution, run, &next, link.as_deref())
                {
                    return Err(Failure::DENIED);
                }
                let second = match (link, binding.as_ref()) {
                    (Some(role), Some(b))
                        if ["understanding", "investigation", "coach"].contains(&role.as_str()) =>
                    {
                        let generation = next["roles"][&role]["generation"]
                            .as_u64()
                            .ok_or(Failure::INVALID)?;
                        Some((
                            format!("hud-grant#{}", b.grant_id),
                            json!({"epoch":epoch,"role":role,"generation":generation}),
                        ))
                    }
                    (None, _) => None,
                    _ => return Err(Failure::INVALID),
                };
                let committed = self
                    .store
                    .catalog_bound_commit(
                        t,
                        &format!("hud-session#{epoch}"),
                        previous.as_ref(),
                        &next,
                        second.as_ref().map(|(k, v)| (k.as_str(), None, v)),
                        &[],
                        row.as_ref().map(|r| (r.resource.key.as_str(), r.version)),
                    )
                    .await
                    .map_err(|_| Failure::UNAVAILABLE)?;
                if !committed {
                    return Err(Failure::CONFLICT);
                }
                Ok(json!({}))
            }
        }
    }

    pub(crate) async fn warm_worker_scope(&self, grant: &str) -> Result<Option<Value>> {
        let t = &self.config.tenant;
        let Some(link) = self
            .store
            .catalog_get(t, &format!("hud-grant#{grant}"))
            .await
            .map_err(|_| Failure::UNAVAILABLE)?
        else {
            return Ok(None);
        };
        let epoch = link["epoch"].as_str().ok_or(Failure::UNAVAILABLE)?;
        let role = link["role"].as_str().ok_or(Failure::UNAVAILABLE)?;
        let Some(row) = self
            .store
            .catalog_get(t, &format!("hud-session#{epoch}"))
            .await
            .map_err(|_| Failure::UNAVAILABLE)?
        else {
            return Ok(None);
        };
        let slot = &row["roles"][role];
        if row["closed"] != false
            || slot["binding"]["grant_id"] != grant
            || slot["generation"] != link["generation"]
            || !slot["expires_ms"]
                .as_i64()
                .is_some_and(|d| d > Utc::now().timestamp_millis())
        {
            return Ok(None);
        }
        let evidence = slot["evidence"].as_object().ok_or(Failure::UNAVAILABLE)?;
        let mut scope = json!({"tenant":t,"session":row["session"],"epoch":epoch,"role":role,"generation":slot["generation"],
            "expires_ms":slot["expires_ms"],"model_alias":slot["model_alias"],
            "evidence":evidence.iter().map(|(id,rev)|json!({"id":id,"revision":rev})).collect::<Vec<_>>()
        });
        if slot["source"] == "apple.on-device.transcript.v1" {
            for key in ["source", "execution_id", "parent_execution_id"] {
                scope[key] = slot[key].clone();
            }
            let now = Utc::now().timestamp_millis();
            let mut active = serde_json::Map::new();
            for record in slot["records"].as_array().ok_or(Failure::UNAVAILABLE)? {
                if record["state"] == "delivered"
                    && record["deadline_ms"].as_i64().is_some_and(|d| d > now)
                {
                    let work_id = record["id"].as_str().ok_or(Failure::UNAVAILABLE)?;
                    let refs = record["evidence"].as_array().ok_or(Failure::UNAVAILABLE)?;
                    let mut excerpts = Vec::new();
                    for reference in refs {
                        let id = reference["id"].as_str().ok_or(Failure::UNAVAILABLE)?;
                        let segment = &row["segments"][id];
                        if segment["revision"] != reference["revision"]
                            || slot["evidence"][id] != reference["revision"]
                        {
                            return Err(Failure::DENIED);
                        }
                        excerpts.push(json!({"id":id, "revision":reference["revision"], "sha256":segment["sha256"]}));
                    }
                    active.insert(
                        work_id.to_owned(),
                        json!({"deadline_ms":record["deadline_ms"],"excerpts":excerpts}),
                    );
                }
            }
            scope["live_work"] = Value::Object(active);
        }
        Ok(Some(scope))
    }

    pub(crate) async fn attach_warm_scope(
        &self,
        row: &Reservation,
        grant: &mut Value,
    ) -> Result<()> {
        if row.wire_fields["warm_session"] == true {
            if !self
                .config
                .renewal
                .as_ref()
                .is_some_and(|c| c.warm_sessions)
            {
                return Err(Failure::MISSING);
            }
            let id = grant["grant_id"].as_str().ok_or(Failure::MISSING)?;
            let mut scope = self.warm_worker_scope(id).await?.ok_or(Failure::MISSING)?;
            let expires = scope["expires_ms"]
                .as_i64()
                .and_then(chrono::DateTime::from_timestamp_millis)
                .ok_or(Failure::MISSING)?;
            grant["expires_at"] = json!(
                expires.min(
                    grant["expires_at"]
                        .as_str()
                        .and_then(|v| v.parse().ok())
                        .ok_or(Failure::MISSING)?
                )
            );
            let fields = scope.as_object_mut().ok_or(Failure::UNAVAILABLE)?;
            fields.remove("evidence");
            fields.remove("expires_ms");
            grant["hud_scope"] = scope;
        }
        Ok(())
    }
}

#[cfg(test)]
mod product_binding_tests {
    use super::*;

    #[test]
    fn product_assignment_is_limited_to_its_execution_and_role() {
        let id = Uuid::new_v4();
        let grant = Uuid::new_v4();
        let execution = json!({"tenant":"default","session_uid":"session-uid","role":"coach","generation":1,
            "epoch":"epoch-one","execution_id":id,"parent_execution_id":null});
        let run:Reservation=serde_json::from_value(json!({"resource":{"tenant_id":"default","key":"worker","id":id,
            "spec":{"runtime_profile":"coach"},"proxy_id":Uuid::new_v4(),"expires_at":Utc::now()},
            "fingerprint":"test","profileUid":"profile-id","version":1,"binding":{"grant_id":grant}})).unwrap();
        let session = json!({"tenant":"default","session":"session-uid","epoch":"epoch-one","roles":{"coach":{
            "generation":1,"execution_id":id,"parent_execution_id":null,"binding":{"run_key":"worker","grant_id":grant}
        }}});
        assert!(product_assignment_matches(
            &execution,
            &run,
            &session,
            Some("coach")
        ));
        for (pointer, value) in [
            ("/tenant", json!("other")),
            ("/epoch", json!("epoch-two")),
            ("/session", json!("replacement")),
            ("/roles/coach/generation", json!(2)),
            ("/roles/coach/execution_id", json!(Uuid::new_v4())),
            ("/roles/coach/parent_execution_id", json!(Uuid::new_v4())),
            ("/roles/coach/binding/grant_id", json!(Uuid::new_v4())),
        ] {
            let mut changed = session.clone();
            *changed.pointer_mut(pointer).unwrap() = value;
            assert!(
                !product_assignment_matches(&execution, &run, &changed, None),
                "{pointer}"
            );
        }
        assert!(!product_assignment_matches(
            &execution,
            &run,
            &session,
            Some("investigation")
        ));
    }
}
