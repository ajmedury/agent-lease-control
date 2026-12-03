//! Dynamic namespaces belong to an exact product epoch, profile and namespace UID.
use crate::{Service, management::Failure, session::session_namespace};
use acp_pilot_lifecycle::{Reservation, RunResource, RunSpec, SessionScope};
use chrono::{DateTime, Utc};
use kube::{
    Api, ResourceExt,
    api::{ApiResource, DeleteParams, DynamicObject, GroupVersionKind, PostParams, Preconditions},
};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

type Result<T> = std::result::Result<T, Failure>;
const PREFIX: &str = "agent-control-plane.io/";
const RBAC: &str = "rbac.authorization.k8s.io";
const NS_KIND: (&str, &str, &str) = ("", "Namespace", "namespaces");
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Dynamic {
    pub controller_account: String,
    pub worker_cluster_role: String,
}

fn unavailable<E>(_: E) -> Failure {
    Failure::UNAVAILABLE
}
fn field<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v[key]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or(Failure::UNAVAILABLE)
}
fn identity(product: &Value, role: &str) -> Result<Value> {
    let r = &product["roles"][role];
    Ok(
        json!({"tenant":field(product,"tenant")?, "session_uid":field(product,"session_uid")?,
        "epoch":field(product,"epoch")?, "role":role, "generation":r["generation"].as_u64().filter(|n| *n>0).ok_or(Failure::UNAVAILABLE)?,
        "execution_id":field(r,"execution_id")?, "parent_execution_id":r["parent_execution_id"]}),
    )
}
fn namespace_labels(product: &Value, role: &str) -> Result<Value> {
    let mut labels = json!({});
    for (key, val) in [
        ("placement", "hud"),
        ("tenant", field(product, "tenant")?),
        ("session-uid", field(product, "session_uid")?),
        ("epoch", field(product, "epoch")?),
        ("instance", field(product, "instance")?),
        (
            "profile-uid",
            field(&product["roles"][role], "profile_uid")?,
        ),
        ("role", role),
    ] {
        labels[format!("{PREFIX}{key}")] = json!(val);
    }
    Ok(labels)
}
fn matches_labels(ns: &DynamicObject, expected: &Value) -> bool {
    expected.as_object().is_some_and(|keys| {
        keys.iter()
            .all(|(k, v)| ns.labels().get(k).map(String::as_str) == v.as_str())
    })
}
pub(crate) fn product_handle(key: &str) -> Option<Uuid> {
    let handle = key.strip_prefix("hud-")?;
    let id = Uuid::parse_str(handle).ok()?;
    (handle == id.to_string()).then_some(id)
}
fn worker_key(product: &Value, role: &str) -> Result<String> {
    Ok(format!("{}-{role}", field(product, "session_key")?))
}
impl Service {
    fn placement_api(
        &self,
        (group, kind, plural): (&str, &str, &str),
        ns: Option<&str>,
    ) -> Api<DynamicObject> {
        let resource =
            ApiResource::from_gvk_with_plural(&GroupVersionKind::gvk(group, "v1", kind), plural);
        match ns {
            Some(ns) => Api::namespaced_with(self.kube.clone(), ns, &resource),
            None => Api::all_with(self.kube.clone(), &resource),
        }
    }
    async fn ensure_placement_object(
        api: &Api<DynamicObject>,
        object: Value,
    ) -> Result<DynamicObject> {
        let desired: DynamicObject = serde_json::from_value(object).map_err(unavailable)?;
        let name = desired.name_any();
        let found = match api.get_opt(&name).await.map_err(unavailable)? {
            Some(found) => found,
            None => match api.create(&PostParams::default(), &desired).await {
                Ok(found) => found,
                Err(kube::Error::Api(e)) if e.code == 409 => {
                    api.get(&name).await.map_err(unavailable)?
                }
                Err(e) => return Err(unavailable(e)),
            },
        };
        if found.metadata.deletion_timestamp.is_some()
            || found.uid().is_none()
            || found.owner_references() != desired.owner_references()
            || !desired
                .labels()
                .iter()
                .all(|(k, v)| found.labels().get(k) == Some(v))
            || !desired
                .data
                .as_object()
                .is_none_or(|fields| fields.iter().all(|(k, v)| found.data.get(k) == Some(v)))
        {
            return Err(Failure::CONFLICT);
        }
        Ok(found)
    }
    fn placement_name(&self, product: &Value, role: &str) -> Result<String> {
        let name = session_namespace(
            &self.config.tenant,
            field(product, "session_uid")?,
            field(&product["roles"][role], "profile_uid")?,
        );
        let sessions = self.config.sessions.as_ref().ok_or(Failure::INVALID)?;
        if sessions.dynamic.is_none()
            || sessions.namespaces.contains(&name)
            || name == self.config.namespace
            || name == self.config.proxy_namespace
            || name == self.config.gateway_namespace
        {
            return Err(Failure::CONFLICT);
        }
        Ok(name)
    }
    async fn provision_hud_namespace(&self, product: &Value, role: &str) -> Result<String> {
        let r = &product["roles"][role];
        let name = self.placement_name(product, role)?;
        let api = self.placement_api(NS_KIND, None);
        let labels = namespace_labels(product, role)?;
        let ns = if let Some(uid) = r["namespace_uid"].as_str() {
            let ns = api.get(&name).await.map_err(unavailable)?;
            if ns.uid().as_deref() != Some(uid)
                || ns.metadata.deletion_timestamp.is_some()
                || !matches_labels(&ns, &labels)
            {
                return Err(Failure::CONFLICT);
            }
            ns
        } else {
            let ns=Self::ensure_placement_object(&api,json!({"apiVersion":"v1","kind":"Namespace","metadata":{"name":name,"labels":labels}})).await?;
            let mut pinned = product.clone();
            pinned["roles"][role]["namespace_uid"] = json!(ns.uid());
            self.store
                .catalog_commit(
                    &self.config.tenant,
                    &format!("hud-product#{}", field(product, "handle")?),
                    Some(product),
                    &pinned,
                    None,
                )
                .await
                .map_err(unavailable)?;
            // Re-enter using the committed product and verify the pinned UID before creating children.
            return Err(Failure::CONFLICT);
        };
        let owner = json!([{"apiVersion":"v1","kind":"Namespace","name":name,"uid":ns.uid(),"controller":true}]);
        let config = self
            .config
            .sessions
            .as_ref()
            .and_then(|s| s.dynamic.as_ref())
            .ok_or(Failure::INVALID)?;
        let meta = |key: &str| json!({"name":key,"namespace":name,"ownerReferences":owner});
        let objects = [
            (
                (RBAC, "RoleBinding", "rolebindings"),
                json!({"apiVersion":"rbac.authorization.k8s.io/v1","kind":"RoleBinding","metadata":meta("hud-controller"),
                "subjects":[{"kind":"ServiceAccount","name":config.controller_account,"namespace":self.config.gateway_namespace}],
                "roleRef":{"apiGroup":RBAC,"kind":"ClusterRole","name":config.worker_cluster_role}}),
            ),
            (
                ("networking.k8s.io", "NetworkPolicy", "networkpolicies"),
                json!({"apiVersion":"networking.k8s.io/v1","kind":"NetworkPolicy","metadata":meta("hud-default-deny"),
                "spec":{"podSelector":{},"policyTypes":["Ingress","Egress"]}}),
            ),
            (
                ("", "ServiceAccount", "serviceaccounts"),
                json!({"apiVersion":"v1","kind":"ServiceAccount","metadata":meta(&self.config.service_account),
                "automountServiceAccountToken":false}),
            ),
        ];
        for (kind, obj) in objects {
            Self::ensure_placement_object(&self.placement_api(kind, Some(&name)), obj).await?;
        }
        if let Some(secret_name) = self
            .config
            .renewal
            .as_ref()
            .and_then(|r| r.runtime_secret.as_deref())
        {
            let kind = ("", "Secret", "secrets");
            let source = self
                .placement_api(kind, Some(&self.config.namespace))
                .get(secret_name)
                .await
                .map_err(unavailable)?;
            let ca = field(&source.data["data"], "broker.crt")?;
            Self::ensure_placement_object(
                &self.placement_api(kind, Some(&name)),
                json!({"apiVersion":"v1","kind":"Secret",
                "metadata":meta(secret_name),"type":"Opaque","data":{"broker.crt":ca}}),
            )
            .await?;
        }
        Ok(name)
    }

    pub(crate) async fn ensure_hud_worker(
        &self,
        product: &Value,
        role: &str,
    ) -> Result<Reservation> {
        let c = &self.config;
        let r = &product["roles"][role];
        let handle = field(product, "handle")?;
        let session_key = field(product, "session_key")?;
        let profile = field(r, "profile")?;
        let profile_uid = field(r, "profile_uid")?;
        let deadline = DateTime::from_timestamp_millis(
            product["expires_ms"].as_i64().ok_or(Failure::INVALID)?,
        )
        .ok_or(Failure::INVALID)?;
        if !c.accept_new
            || product["tenant"] != c.tenant
            || product["closed"] != false
            || r["requested"] != true
            || product_handle(session_key)
                .map(|h| h.to_string())
                .as_deref()
                != Some(handle)
            || !matches!(role, "coach" | "understanding" | "investigation")
            || deadline > c.proxy_deadline
            || deadline <= Utc::now()
            || !c
                .renewal
                .as_ref()
                .is_some_and(|cfg| cfg.warm_sessions && cfg.ingress_image.is_some())
            || self.worker_profile_uid(profile, true) != Some(profile_uid)
            || self.profile(profile, profile_uid).await?.is_none()
        {
            return Err(Failure::INVALID);
        }
        let scope = self
            .session_scope(session_key, profile, profile_uid, deadline)
            .await?
            .ok_or(Failure::DENIED)?;
        if scope.uid != field(product, "session_uid")? {
            return Err(Failure::CONFLICT);
        }
        let key = worker_key(product, role)?;
        let execution = identity(product, role)?;
        let id = Uuid::parse_str(field(r, "execution_id")?).map_err(unavailable)?;
        let name = self.provision_hud_namespace(product, role).await?;
        if name != scope.namespace {
            return Err(Failure::CONFLICT);
        }
        if let Some(row) = self.store.get(&c.tenant, &key).await.map_err(unavailable)? {
            if row.resource.id != id
                || row.wire_fields["hud_execution"] != execution
                || row.profile_uid != profile_uid
            {
                return Err(Failure::CONFLICT);
            }
            return Ok(row);
        }
        if deadline.timestamp() - Utc::now().timestamp() <= crate::renewal::DELIVERY_LEAD_SECONDS {
            return Err(Failure::DENIED);
        }
        let now = Utc::now();
        let candidate = Reservation {
            resource: RunResource {
                tenant_id: c.tenant.clone(),
                key,
                id,
                expires_at: deadline,
                spec: RunSpec {
                    runtime_profile: profile.to_owned(),
                    session_key: Some(session_key.to_owned()),
                    wire_fields: json!({"guardrail_proxy_key":c.proxy_key,"sandbox_policy":c.sandbox_selector,"warm_session":true}),
                },
                proxy_id: c.proxy_id,
                session: Some(scope),
                wire_fields: json!({"kind":"agents","created_at":now,"broker_policy":c.broker_policy,"sandbox_policy":c.sandbox_policy}),
            },
            fingerprint: id.to_string(),
            profile_uid: profile_uid.to_owned(),
            version: 0,
            intent_uid: None,
            closed: false,
            cleaned: false,
            wire_fields: json!({"caller":"hud-controller","hud_execution":execution,"namespace_uid":r["namespace_uid"],"managed_passport":true,"managed_ingress":true,"warm_session":true}),
        };
        self.store
            .write_with_proxy_guard(
                candidate,
                "reserved",
                None,
                Some((&format!("hud-product#{handle}"), product)),
            )
            .await
            .map_err(unavailable)?
            .ok_or(Failure::CONFLICT)
    }

    pub(crate) async fn hud_execution_current(
        &self,
        row: &Reservation,
        scope: &SessionScope,
    ) -> Result<bool> {
        if row.wire_fields.get("hud_execution").is_none() {
            return Ok(self
                .config
                .sessions
                .as_ref()
                .is_some_and(|s| s.namespaces.contains(&scope.namespace)));
        }
        let Some(handle) = row
            .resource
            .spec
            .session_key
            .as_deref()
            .and_then(product_handle)
        else {
            return Ok(false);
        };
        let Some(product) = self
            .store
            .catalog_get(&self.config.tenant, &format!("hud-product#{handle}"))
            .await
            .map_err(unavailable)?
        else {
            return Ok(false);
        };
        let execution = &row.wire_fields["hud_execution"];
        let Some(role) = execution["role"].as_str() else {
            return Ok(false);
        };
        let r = &product["roles"][role];
        if product["closed"] != false
            || product["tenant"] != self.config.tenant
            || product["session_uid"] != scope.uid
            || product["expires_ms"].as_i64().is_none_or(|t| {
                t <= Utc::now().timestamp_millis() || t < row.resource.expires_at.timestamp_millis()
            })
            || r["requested"] != true
            || r["profile"] != row.resource.spec.runtime_profile
            || r["profile_uid"] != row.profile_uid
            || r["execution_id"] != json!(row.resource.id)
            || *execution != identity(&product, role)?
            || worker_key(&product, role)? != row.resource.key
            || self.placement_name(&product, role)? != scope.namespace
            || !r["namespace_uid"].is_string()
            || r["namespace_uid"] != row.wire_fields["namespace_uid"]
        {
            return Ok(false);
        }
        let ns = self
            .placement_api(NS_KIND, None)
            .get_opt(&scope.namespace)
            .await
            .map_err(unavailable)?;
        Ok(ns.is_some_and(|ns| {
            ns.uid().as_deref() == r["namespace_uid"].as_str()
                && ns.metadata.deletion_timestamp.is_none()
                && namespace_labels(&product, role).is_ok_and(|labels| matches_labels(&ns, &labels))
        }))
    }

    // Namespace disappearance also removes its RoleBinding. A replacement namespace belongs
    // to a different placement and must never receive workload reads, patches or deletes.
    pub(crate) async fn hud_namespace_gone(&self, row: &Reservation) -> Result<bool> {
        let Some(pinned) = row.wire_fields["namespace_uid"].as_str() else {
            return Ok(false);
        };
        let Some(scope) = &row.resource.session else {
            return Err(Failure::UNAVAILABLE);
        };
        let current = self
            .placement_api(NS_KIND, None)
            .get_opt(&scope.namespace)
            .await
            .map_err(unavailable)?;
        Ok(current.and_then(|ns| ns.uid()).as_deref() != Some(pinned))
    }

    pub(crate) async fn hud_worker_observation(
        &self,
        product: &Value,
        role: &str,
    ) -> Result<Value> {
        let key = worker_key(product, role)?;
        let Some(row) = self
            .store
            .get(&self.config.tenant, &key)
            .await
            .map_err(unavailable)?
        else {
            return Ok(Value::Null);
        };
        if row.wire_fields["hud_execution"] != identity(product, role)?
            || self.hud_namespace_gone(&row).await?
        {
            return Ok(Value::Null);
        }
        let Some(pod) = self.pod(&row).await? else {
            return Ok(Value::Null);
        };
        let running = pod.status.as_ref().and_then(|s| s.phase.as_deref()) == Some("Running");
        let mut observation = json!({"pod_running":running});
        if !running || !self.route_ready(&row).await? {
            return Ok(observation);
        }
        let Some(grant) = row.wire_fields["binding"]["grant_id"].as_str() else {
            return Ok(observation);
        };
        let Some(scope) = self.warm_worker_scope(grant).await? else {
            return Ok(observation);
        };
        let execution = &row.wire_fields["hud_execution"];
        if scope["session"] != execution["session_uid"]
            || scope["epoch"] != execution["epoch"]
            || scope["role"] != role
            || scope["generation"] != execution["generation"]
            || scope["execution_id"] != execution["execution_id"]
            || scope["parent_execution_id"] != execution["parent_execution_id"]
        {
            return Ok(observation);
        }
        observation["worker_authorized"] =
            json!(self.hud_passport_projected(&row, &pod, &scope).await?);
        let doc = self
            .store
            .catalog_get(
                &self.config.tenant,
                &format!("hud-session#{}", field(product, "epoch")?),
            )
            .await
            .map_err(unavailable)?;
        observation["result_observed"] =
            json!(
                doc.is_some_and(|doc| doc["roles"][role]["records"].as_array().is_some_and(
                    |records| records.iter().any(|record| {
                        let result = &record["result"];
                        record["state"] == "completed"
                            && result["execution_id"] == execution["execution_id"]
                            && result["generation"] == execution["generation"]
                            && result["provenance"]["pod_uid"]
                                == row.wire_fields["binding"]["pod_uid"]
                            && result["provenance"]["grant_id"] == grant
                    })
                ))
            );
        Ok(observation)
    }

    pub(crate) async fn retire_hud_placements(&self, product: &Value) -> Result<bool> {
        if product["closed"] != true
            && product["expires_ms"]
                .as_i64()
                .is_none_or(|t| t > Utc::now().timestamp_millis())
        {
            return Err(Failure::DENIED);
        }
        if product["session_uid"].is_null() {
            return Ok(true);
        }
        let api = self.placement_api(NS_KIND, None);
        let mut clean = true;
        for (role, r) in product["roles"].as_object().ok_or(Failure::UNAVAILABLE)? {
            let name = self.placement_name(product, role)?;
            let Some(ns) = api.get_opt(&name).await.map_err(unavailable)? else {
                continue;
            };
            if let Some(pin) = r["namespace_uid"].as_str()
                && ns.uid().as_deref() != Some(pin)
            {
                // The pinned namespace is gone. The current name belongs to a different object.
                continue;
            }
            if !matches_labels(&ns, &namespace_labels(product, role)?) || ns.uid().is_none() {
                // A colliding preexisting object was never ours. For a pinned UID, a changed
                // ownership marker requires operator intervention before deletion.
                if r["namespace_uid"].is_string() {
                    return Err(Failure::CONFLICT);
                }
                continue;
            }
            clean = false;
            if ns.metadata.deletion_timestamp.is_none() {
                api.delete(
                    &name,
                    &DeleteParams {
                        preconditions: Some(Preconditions {
                            uid: ns.uid(),
                            resource_version: ns.resource_version(),
                        }),
                        ..Default::default()
                    },
                )
                .await
                .map_err(unavailable)?;
            }
        }
        Ok(clean)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::{Method, Response};
    use http_body_util::{BodyExt, Full};
    use std::{
        convert::Infallible,
        sync::{Arc, Mutex},
    };
    use tower::service_fn;

    #[tokio::test]
    async fn lost_creation_reply_recovers_only_the_exact_owned_object() {
        let state = Arc::new(Mutex::new(None::<Value>));
        let service = {
            let state = state.clone();
            service_fn(move |request: http::Request<kube::client::Body>| {
                let state = state.clone();
                async move {
                    let (code, body) = if request.method() == Method::POST {
                        let mut object: Value = serde_json::from_slice(
                            &request.into_body().collect().await.unwrap().to_bytes(),
                        )
                        .unwrap();
                        object["metadata"]["uid"] = json!("account-uid");
                        assert!(state.lock().unwrap().replace(object).is_none());
                        (
                            500,
                            json!({"kind":"Status","apiVersion":"v1","status":"Failure","message":"lost","code":500,"reason":"InternalError"}),
                        )
                    } else if let Some(object) = state.lock().unwrap().as_ref() {
                        (200, object.clone())
                    } else {
                        (
                            404,
                            json!({"kind":"Status","apiVersion":"v1","status":"Failure","message":"absent","code":404,"reason":"NotFound"}),
                        )
                    };
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(code)
                            .header("content-type", "application/json")
                            .body(Full::new(body.to_string().into()))
                            .unwrap(),
                    )
                }
            })
        };
        let api = Api::namespaced_with(
            kube::Client::new(service, "default"),
            "placement",
            &ApiResource::from_gvk_with_plural(
                &GroupVersionKind::gvk("", "v1", "ServiceAccount"),
                "serviceaccounts",
            ),
        );
        let desired = json!({"apiVersion":"v1","kind":"ServiceAccount","metadata":{"name":"leased-worker","namespace":"placement","ownerReferences":[
            {"apiVersion":"v1","kind":"Namespace","name":"placement","uid":"original-namespace","controller":true}]},"automountServiceAccountToken":false});
        assert!(
            Service::ensure_placement_object(&api, desired.clone())
                .await
                .is_err()
        );
        assert_eq!(
            Service::ensure_placement_object(&api, desired.clone())
                .await
                .unwrap()
                .uid()
                .as_deref(),
            Some("account-uid")
        );
        state.lock().unwrap().as_mut().unwrap()["metadata"]["ownerReferences"][0]["uid"] =
            json!("replacement-namespace");
        assert_eq!(
            Service::ensure_placement_object(&api, desired)
                .await
                .unwrap_err(),
            Failure::CONFLICT
        );
    }
}
