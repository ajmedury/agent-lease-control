use chrono::{SecondsFormat, Utc};
use kube::api::{ApiResource, DynamicObject, GroupVersionKind, Patch, PatchParams, PostParams};
use kube::{Api, Client, ResourceExt};
use serde_json::json;
use thiserror::Error;

use crate::Reservation;
use crate::store::{Store, StoreError};

#[derive(Debug, Error)]
pub enum IntentError {
    #[error(transparent)]
    Storage(#[from] StoreError),
    #[error("AgentRun request failed")]
    Kubernetes(#[from] kube::Error),
    #[error("AgentRun disappeared during creation")]
    Disappeared,
    #[error("AgentRun identity does not match the reservation")]
    IdentityMismatch,
}

/// Submit or recover an AgentRun and pin its UID under the reservation revision.
/// A successful return records intent only. Workload creation and grant issuance
/// must check authoritative state again at their own authorization boundary.
pub async fn ensure(
    client: Client,
    namespace: &str,
    store: &Store,
    reservation: &Reservation,
) -> Result<bool, IntentError> {
    ensure_with(client, namespace, store, reservation).await
}

trait IntentStore {
    async fn current(&self, reservation: &Reservation) -> Result<Option<Reservation>, StoreError>;
    async fn pin(&self, reservation: Reservation) -> Result<Option<Reservation>, StoreError>;
}

impl IntentStore for Store {
    async fn current(&self, reservation: &Reservation) -> Result<Option<Reservation>, StoreError> {
        self.get(&reservation.resource.tenant_id, &reservation.resource.key)
            .await
    }

    async fn pin(&self, reservation: Reservation) -> Result<Option<Reservation>, StoreError> {
        self.write(reservation, "intent_admitted").await
    }
}

pub fn agent_runs() -> ApiResource {
    ApiResource::from_gvk_with_plural(
        &GroupVersionKind::gvk("agent-control-plane.io", "v1alpha1", "AgentRun"),
        "agentruns",
    )
}

async fn ensure_with(
    client: Client,
    namespace: &str,
    store: &impl IntentStore,
    reservation: &Reservation,
) -> Result<bool, IntentError> {
    let Some(current) = store.current(reservation).await? else {
        return Ok(false);
    };
    if current.resource.id != reservation.resource.id {
        return Ok(false);
    }
    let namespace = current
        .resource
        .session
        .as_ref()
        .map_or(namespace, |session| &session.namespace);
    let runs = Api::namespaced_with(client, namespace, &agent_runs());
    let Some(run) = submit(&runs, namespace, &current).await? else {
        return Ok(false);
    };
    let uid = run.uid().ok_or(IntentError::IdentityMismatch)?;
    if current.active(Utc::now())
        && current.intent_uid.is_none()
        && run.data["spec"]["active"] == true
        && run.metadata.deletion_timestamp.is_none()
    {
        let mut admitted = current.clone();
        admitted.intent_uid = Some(uid.clone());
        // DELETE changes the revision before cleanup. A stale create cannot
        // publish its intent UID after that write wins.
        store.pin(admitted).await?;
    }
    let latest = store.current(&current).await?;
    if let Some(latest) = latest
        .filter(|record| record.resource.id == current.resource.id && record.active(Utc::now()))
    {
        return Ok(latest.intent_uid.as_ref() == Some(&uid)
            && run.data["spec"]["active"] == true
            && run.metadata.deletion_timestamp.is_none());
    }

    // Repair a CR submitted concurrently with revocation. Match the observed
    // resource version so cleanup cannot change a replacement under this name.
    if run.data["spec"]["active"] == true {
        let version = run
            .resource_version()
            .ok_or(IntentError::IdentityMismatch)?;
        runs.patch(
            &run.name_any(),
            &PatchParams::default(),
            &Patch::Merge(json!({
                "metadata": { "resourceVersion": version },
                "spec": { "active": false },
            })),
        )
        .await?;
    }
    Ok(false)
}

async fn submit(
    runs: &Api<DynamicObject>,
    namespace: &str,
    reservation: &Reservation,
) -> Result<Option<DynamicObject>, IntentError> {
    let resource = &reservation.resource;
    let name = reservation.intent_name();
    let current = runs.get_opt(&name).await?;
    if let Some(uid) = &reservation.intent_uid {
        match &current {
            Some(run) if run.uid().as_ref() == Some(uid) => {}
            _ => return Ok(None),
        }
    }

    let mut expected = json!({
        "tenant": resource.tenant_id,
        "key": resource.key,
        "profile": resource.spec.runtime_profile,
        "profileUid": reservation.profile_uid,
        "proxyId": resource.proxy_id,
        "expiresAt": resource.expires_at.to_rfc3339_opts(SecondsFormat::Millis, true),
    });
    if let Some(session) = &resource.session {
        expected["sessionUid"] = json!(session.uid);
    }
    if let Some(execution) = reservation.wire_fields.get("hud_execution") {
        expected["hudExecution"] = execution.clone();
    }
    let run = match current {
        Some(run) => run,
        None if !reservation.active(Utc::now()) => return Ok(None),
        None => {
            let mut spec = expected.clone();
            spec["active"] = json!(reservation.active(Utc::now()));
            let request = DynamicObject::new(&name, &agent_runs())
                .within(namespace)
                .data(json!({ "spec": spec }));
            match runs.create(&PostParams::default(), &request).await {
                Ok(run) => run,
                Err(kube::Error::Api(error)) if error.code == 409 => {
                    runs.get_opt(&name).await?.ok_or(IntentError::Disappeared)?
                }
                Err(error) => return Err(error.into()),
            }
        }
    };
    let spec = &run.data["spec"];
    let matches = expected.as_object().is_some_and(|fields| {
        fields
            .iter()
            .all(|(field, value)| spec.get(field) == Some(value))
    });
    if !matches
        || run.uid().is_none()
        || spec.get("sessionUid") != expected.get("sessionUid")
        || spec.get("hudExecution") != expected.get("hudExecution")
    {
        return Err(IntentError::IdentityMismatch);
    }
    Ok(Some(run))
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::{Method, Response, StatusCode};
    use http_body_util::{BodyExt, Full};
    use serde_json::Value;
    use std::convert::Infallible;
    use std::sync::{Arc, Mutex};
    use tower::service_fn;

    #[tokio::test]
    async fn retries_an_interrupted_create_under_the_same_name() {
        let current = Arc::new(Mutex::new(None::<Value>));
        let service = {
            let current = Arc::clone(&current);
            service_fn(move |request: http::Request<kube::client::Body>| {
                let current = Arc::clone(&current);
                async move {
                    assert!(request.uri().path().starts_with(
                        "/apis/agent-control-plane.io/v1alpha1/namespaces/acme-agents/agentruns"
                    ));
                    let (status, body) = if request.method() == Method::POST {
                        let bytes = request.into_body().collect().await.unwrap().to_bytes();
                        let mut run: Value = serde_json::from_slice(&bytes).unwrap();
                        assert_eq!(run["metadata"]["namespace"], "acme-agents");
                        run["metadata"]["uid"] = json!("original-uid");
                        assert!(current.lock().unwrap().replace(run).is_none());
                        // Simulate a successful create whose response was lost.
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            status(500, "InternalError"),
                        )
                    } else {
                        match current.lock().unwrap().clone() {
                            Some(run) => (StatusCode::OK, run),
                            None => (StatusCode::NOT_FOUND, status(404, "NotFound")),
                        }
                    };
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(status)
                            .header("content-type", "application/json")
                            .body(Full::new(body.to_string().into()))
                            .unwrap(),
                    )
                }
            })
        };
        let runs = Api::namespaced_with(
            Client::new(service, "acme-agents"),
            "acme-agents",
            &agent_runs(),
        );
        let now = Utc::now();
        let mut reservation: Reservation = serde_json::from_value(json!({
            "resource": {
                "tenant_id": "acme",
                "key": "one",
                "id": uuid::Uuid::new_v4(),
                "spec": { "runtime_profile": "worker-v1" },
                "proxy_id": uuid::Uuid::new_v4(),
                "expires_at": now + chrono::Duration::minutes(1),
            },
            "fingerprint": "spec",
            "profileUid": "test-profile",
            "version": 1,
        }))
        .unwrap();

        assert!(submit(&runs, "acme-agents", &reservation).await.is_err());
        let run = submit(&runs, "acme-agents", &reservation)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(run.name_any(), reservation.intent_name());
        reservation.intent_uid = run.uid();
        assert_eq!(reservation.intent_uid.as_deref(), Some("original-uid"));
        // A foreign object recreated under the deterministic name cannot be adopted.
        current.lock().unwrap().as_mut().unwrap()["metadata"]["uid"] = json!("replacement-uid");
        assert!(
            submit(&runs, "acme-agents", &reservation)
                .await
                .unwrap()
                .is_none()
        );
    }

    struct FixtureStore(Mutex<Reservation>);

    impl IntentStore for FixtureStore {
        async fn current(&self, _: &Reservation) -> Result<Option<Reservation>, StoreError> {
            Ok(Some(self.0.lock().unwrap().clone()))
        }

        async fn pin(&self, mut next: Reservation) -> Result<Option<Reservation>, StoreError> {
            let mut current = self.0.lock().unwrap();
            if current.version != next.version {
                return Ok(None);
            }
            next.version += 1;
            *current = next.clone();
            Ok(Some(next))
        }
    }

    #[tokio::test]
    async fn revocation_during_submit_fences_admission_and_stops_the_intent() {
        let reservation: Reservation = serde_json::from_value(json!({
            "resource": {
                "tenant_id": "acme",
                "key": "one",
                "id": uuid::Uuid::new_v4(),
                "spec": { "runtime_profile": "worker-v1" },
                "proxy_id": uuid::Uuid::new_v4(),
                "expires_at": Utc::now() + chrono::Duration::minutes(1),
            },
            "fingerprint": "spec",
            "profileUid": "test-profile",
            "version": 1,
        }))
        .unwrap();
        let store = Arc::new(FixtureStore(Mutex::new(reservation.clone())));
        let stopped = Arc::new(Mutex::new(false));
        let service = {
            let store = Arc::clone(&store);
            let stopped = Arc::clone(&stopped);
            service_fn(move |request: http::Request<kube::client::Body>| {
                let store = Arc::clone(&store);
                let stopped = Arc::clone(&stopped);
                async move {
                    let method = request.method().clone();
                    let (status_code, body) = match method {
                        Method::GET => (StatusCode::NOT_FOUND, status(404, "NotFound")),
                        Method::POST => {
                            let bytes = request.into_body().collect().await.unwrap().to_bytes();
                            let mut run: Value = serde_json::from_slice(&bytes).unwrap();
                            assert_eq!(run["spec"]["active"], true);
                            let mut current = store.0.lock().unwrap();
                            current.version += 1;
                            current.closed = true;
                            run["metadata"]["uid"] = json!("revoked-uid");
                            run["metadata"]["resourceVersion"] = json!("42");
                            (StatusCode::CREATED, run)
                        }
                        Method::PATCH => {
                            let bytes = request.into_body().collect().await.unwrap().to_bytes();
                            let patch: Value = serde_json::from_slice(&bytes).unwrap();
                            assert_eq!(patch["spec"]["active"], false);
                            assert_eq!(patch["metadata"]["resourceVersion"], "42");
                            *stopped.lock().unwrap() = true;
                            (
                                StatusCode::OK,
                                json!({"metadata": {}, "spec": {"active": false}}),
                            )
                        }
                        _ => panic!("unexpected method {method}"),
                    };
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(status_code)
                            .header("content-type", "application/json")
                            .body(Full::new(body.to_string().into()))
                            .unwrap(),
                    )
                }
            })
        };
        let client = Client::new(service, "acme-agents");
        assert!(
            !ensure_with(client, "acme-agents", store.as_ref(), &reservation)
                .await
                .unwrap()
        );
        let current = store.0.lock().unwrap();
        assert!(current.closed);
        assert_eq!(current.version, 2);
        assert!(current.intent_uid.is_none());
        assert!(*stopped.lock().unwrap());
    }

    fn status(code: u16, reason: &str) -> Value {
        json!({
            "apiVersion": "v1", "kind": "Status", "status": "Failure", "code": code,
            "reason": reason, "message": reason,
        })
    }
}
