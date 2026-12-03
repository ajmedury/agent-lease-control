use std::{collections::BTreeSet, sync::Arc};

use acp_pilot_lifecycle::Reservation;
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, Utc};
use kube::{
    Api, ResourceExt,
    api::{DynamicObject, Patch, PatchParams},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::{
    Service, label,
    management::{Failure, authenticated},
};

type Result<T> = std::result::Result<T, Failure>;
const FINALIZER: &str = "agent-control-plane.io/session-results";
const HOOK: &str = "session-writes.agent-control-plane.io";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Admission {
    pub registration: String,
    pub writer: String,
    pub service: String,
    pub port: u16,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Intent {
    key: String,
    run_id: Uuid,
    grant_id: Uuid,
    base_version: String,
}

fn unavailable<T>(_: T) -> Failure {
    Failure::UNAVAILABLE
}

fn patch_failure(error: kube::Error) -> Failure {
    match error {
        kube::Error::Api(reply) if reply.code == 409 => Failure::CONFLICT,
        kube::Error::Api(reply) if reply.code == 403 => Failure::DENIED,
        kube::Error::Api(reply) if reply.code == 422 => Failure::INVALID,
        _ => Failure::UNAVAILABLE,
    }
}

fn changes(before: &Value, after: &Value) -> BTreeSet<String> {
    before
        .as_object()
        .into_iter()
        .flatten()
        .chain(after.as_object().into_iter().flatten())
        .filter(|(key, _)| before.get(key) != after.get(key))
        .map(|(key, _)| key.clone())
        .collect()
}

fn valid_base64(value: &str, limit: usize) -> Result<Vec<u8>> {
    if value.len() > limit.div_ceil(3) * 4 {
        return Err(Failure::INVALID);
    }
    let bytes = STANDARD.decode(value).map_err(|_| Failure::INVALID)?;
    if bytes.len() > limit || STANDARD.encode(&bytes) != value {
        return Err(Failure::INVALID);
    }
    Ok(bytes)
}

fn valid_entry(entry: &str) -> bool {
    entry.len() <= 63
        && entry
            .as_bytes()
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && entry
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_result(digest: &str, artifact: Option<&str>) -> Result<()> {
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Failure::INVALID);
    }
    if let Some(artifact) = artifact {
        let bytes = valid_base64(artifact, 16 * 1024)?;
        if format!("{:x}", Sha256::digest(bytes)) != digest {
            return Err(Failure::INVALID);
        }
    }
    Ok(())
}

fn lease_open(session: &Value, run_deadline: DateTime<Utc>, now: DateTime<Utc>) -> bool {
    run_deadline > now
        && session["spec"]["expiresAt"]
            .as_str()
            .and_then(|expiry| expiry.parse::<DateTime<Utc>>().ok())
            .is_some_and(|expiry| expiry > now)
}

fn registration_matches(
    config: &Admission,
    authority: &str,
    namespace: &str,
    hook: &Value,
) -> bool {
    let client = &hook["clientConfig"];
    let service = &client["service"];
    hook["failurePolicy"] == "Fail"
        && client["url"].is_null()
        && client["caBundle"]
            .as_str()
            .is_some_and(|value| !value.is_empty())
        && service
            == &json!({"name":config.service,"namespace":namespace,"path":"/validate-session-write","port":config.port})
        && hook["namespaceSelector"]
            == json!({"matchLabels":{"kubernetes.io/metadata.name":authority}})
        && (hook["objectSelector"].is_null() || hook["objectSelector"] == json!({}))
        && (hook["matchConditions"].is_null() || hook["matchConditions"] == json!([]))
        && hook["admissionReviewVersions"]
            .as_array()
            .is_some_and(|versions| versions.contains(&json!("v1")))
        && hook["rules"].as_array().is_some_and(|rules| {
            rules.iter().any(|rule| {
                rule["scope"] == "Namespaced"
                    && [
                        ("operations", "UPDATE"),
                        ("apiGroups", "agent-control-plane.io"),
                        ("apiVersions", "v1alpha1"),
                        ("resources", "tenantsessions/status"),
                    ]
                    .iter()
                    .all(|(field, value)| {
                        rule[field]
                            .as_array()
                            .is_some_and(|items| items.contains(&json!(value)))
                    })
            })
        })
}

fn checked_delta(before: &Value, after: &Value, scope: &str, run: &str, pod: &Value) -> Result<()> {
    if changes(before, after)
        .iter()
        .any(|field| !matches!(field.as_str(), "writeIntent" | "workspaces" | "receipts"))
    {
        return Err(Failure::DENIED);
    }
    let scopes = changes(&before["workspaces"], &after["workspaces"]);
    let receipts = changes(&before["receipts"], &after["receipts"]);
    if scopes.is_empty() && receipts.is_empty() {
        return Ok(());
    }
    if scopes.len() == 1 && scopes.contains(scope) && receipts.is_empty() {
        let entries = &after["workspaces"][scope];
        let keys = changes(&before["workspaces"][scope], entries);
        if keys.len() == 1
            && entries
                .as_object()
                .is_some_and(|entries| entries.len() <= 8)
            && let Some(entry) = keys.first().filter(|key| valid_entry(key))
            && let Some(content) = entries[entry].as_str()
        {
            return valid_base64(content, 1024).map(|_| ());
        }
    }
    if scopes.is_empty()
        && receipts.len() == 1
        && receipts.contains(run)
        && before["receipts"][run].is_null()
        && after["receipts"]
            .as_object()
            .is_some_and(|receipts| receipts.len() <= 16)
    {
        let receipt = &after["receipts"][run];
        let value = &receipt["value"];
        if receipt.as_object().is_some_and(|fields| fields.len() == 2)
            && receipt["podUid"] == *pod
            && pod.is_string()
            && value.as_object().is_some_and(|fields| {
                fields
                    .keys()
                    .all(|key| matches!(key.as_str(), "sha256" | "artifact_base64"))
            })
            && let Some(digest) = value["sha256"].as_str()
            && (value.get("artifact_base64").is_none() || value["artifact_base64"].is_string())
        {
            return valid_result(digest, value["artifact_base64"].as_str());
        }
    }
    Err(Failure::DENIED)
}

fn admission_review(uid: &str, allowed: bool) -> Value {
    let mut response = json!({"uid": uid, "allowed": allowed});
    if !allowed {
        // Kubernetes defaults a denial without a status code to HTTP 400.
        response["status"] = json!({"status": "Failure", "reason": "Forbidden", "code": 403});
    }
    json!({"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "response": response})
}

pub(crate) async fn handle(
    State(service): State<Arc<Service>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    if !authenticated(&headers, &service.token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let request = &body["request"];
    let Some(uid) = request["uid"].as_str() else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    match service.admit_session_status(request).await {
        Ok(allowed) => Json(admission_review(uid, allowed)).into_response(),
        Err(_) => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

impl Service {
    fn admission(&self) -> Option<&Admission> {
        self.config.sessions.as_ref()?.admission.as_ref()
    }

    pub(crate) fn session_writes(&self, row: &Reservation) -> bool {
        row.resource.session.is_some() && self.admission().is_some()
    }

    async fn registered_session_admission(&self) -> Result<()> {
        use k8s_openapi::api::admissionregistration::v1::ValidatingWebhookConfiguration;
        let config = self.admission().ok_or(Failure::UNAVAILABLE)?;
        let registration = Api::<ValidatingWebhookConfiguration>::all(self.kube.clone())
            .get(&config.registration)
            .await
            .map_err(unavailable)?;
        let value = serde_json::to_value(registration).map_err(unavailable)?;
        if value["webhooks"].as_array().is_some_and(|hooks| {
            hooks.iter().any(|hook| {
                hook["name"] == HOOK
                    && registration_matches(
                        config,
                        &self.config.namespace,
                        &self.config.gateway_namespace,
                        hook,
                    )
            })
        }) {
            Ok(())
        } else {
            Err(Failure::UNAVAILABLE)
        }
    }

    async fn admit_session_status(&self, request: &Value) -> Result<bool> {
        let Some(config) = self.admission() else {
            return Ok(false);
        };
        if request["operation"] != "UPDATE"
            || request["resource"]
                != json!({"group":"agent-control-plane.io","version":"v1alpha1","resource":"tenantsessions"})
            || request["subResource"] != "status"
            || request["namespace"] != self.config.namespace
            || request["userInfo"]["username"] != config.writer
        {
            return Ok(false);
        }
        let old = &request["oldObject"];
        let before = &old["status"];
        let after = &request["object"]["status"];
        let fields = changes(before, after);
        if !fields.contains("writeIntent") {
            // Reconciliation may update fences and remove archived receipts.
            return Ok(!fields.contains("workspaces")
                && changes(&before["receipts"], &after["receipts"])
                    .iter()
                    .all(|id| after["receipts"].get(id).is_none()));
        }
        let Ok(intent) = serde_json::from_value::<Intent>(after["writeIntent"].clone()) else {
            return Ok(false);
        };
        let id = intent.run_id.to_string();
        if old["metadata"]["resourceVersion"] != intent.base_version
            || !old["metadata"]["deletionTimestamp"].is_null()
            || old["spec"]["tenant"] != self.config.tenant
            || before["runFences"][&id] != json!(intent.grant_id)
        {
            return Ok(false);
        }
        let Some(row) = self
            .store
            .get(&self.config.tenant, &intent.key)
            .await
            .map_err(unavailable)?
        else {
            return Ok(false);
        };
        let Some(scope) = &row.resource.session else {
            return Ok(false);
        };
        let binding = &row.wire_fields["binding"];
        if row.resource.id != intent.run_id
            || row.closed
            || row.cleaned
            || old["metadata"]["uid"] != scope.uid
            || row.resource.spec.session_key.as_deref() != request["name"].as_str()
            || binding["grant_id"] != json!(intent.grant_id)
            || checked_delta(before, after, &scope.namespace, &id, &binding["pod_uid"]).is_err()
        {
            return Ok(false);
        }
        // Check before binding lookup as well, which itself rejects expired runs.
        if !lease_open(old, row.resource.expires_at, Utc::now()) {
            eprintln!("session write denied: lease expired run_id={id}");
            return Ok(false);
        }
        let current = self.current_binding(&row).await?.is_some();
        if !lease_open(old, row.resource.expires_at, Utc::now()) {
            eprintln!("session write denied: lease expired run_id={id}");
            return Ok(false);
        }
        Ok(current && self.config.proxy_deadline > Utc::now())
    }

    async fn bound_session(&self, row: &Reservation) -> Result<Option<DynamicObject>> {
        let (Some(scope), Some(key)) = (&row.resource.session, &row.resource.spec.session_key)
        else {
            return Ok(None);
        };
        Ok(self
            .sessions_api()
            .get_opt(key)
            .await
            .map_err(unavailable)?
            .filter(|session| session.metadata.uid.as_ref() == Some(&scope.uid)))
    }

    async fn patch_session(&self, session: &DynamicObject, status: Value) -> Result<()> {
        self.sessions_api().patch_status(&session.name_any(), &PatchParams::default(), &Patch::Merge(json!({
            "metadata":{"resourceVersion":session.resource_version().ok_or(Failure::UNAVAILABLE)?},
            "status":status
        }))).await.map_err(patch_failure)?;
        Ok(())
    }

    async fn finalizers(
        &self,
        session: &DynamicObject,
        finalizers: Vec<String>,
    ) -> Result<DynamicObject> {
        self.sessions_api().patch(&session.name_any(), &PatchParams::default(), &Patch::Merge(json!({
            "metadata":{"resourceVersion":session.resource_version().ok_or(Failure::UNAVAILABLE)?,"finalizers":finalizers}
        }))).await.map_err(patch_failure)
    }

    pub(crate) async fn write_fence(&self, row: &Reservation, state: &str) -> Result<bool> {
        if !self.session_writes(row) {
            return Ok(true);
        }
        let Some(session) = self.bound_session(row).await? else {
            return Ok(state == "closed");
        };
        if session.metadata.deletion_timestamp.is_some() {
            return Ok(state == "closed");
        }
        let id = row.resource.id.to_string();
        let current = &session.data["status"]["runFences"][&id];
        if current == "closed" {
            return Ok(state == "closed");
        }
        let latest = self.load(&row.resource.key).await?;
        if latest.cleaned {
            return Ok(state == "closed");
        }
        if state != "closed"
            && (!latest.active(Utc::now())
                || latest.wire_fields["binding"] != row.wire_fields["binding"])
        {
            return Ok(false);
        }
        if current != state {
            self.patch_session(&session, json!({"runFences":{(id):state}}))
                .await?;
        }
        Ok(true)
    }

    pub(crate) async fn session_binding_fenced(&self, row: &Reservation) -> Result<bool> {
        if !self.session_writes(row) {
            return Ok(true);
        }
        let grant = &row.wire_fields["binding"]["grant_id"];
        Ok(grant.is_string()
            && self.bound_session(row).await?.is_some_and(|session| {
                session.metadata.deletion_timestamp.is_none()
                    && session.data["status"]["runFences"][row.resource.id.to_string()] == *grant
            }))
    }

    pub(crate) async fn session_closed_fence(&self, row: &Reservation) -> Result<bool> {
        Ok(self.session_writes(row)
            && self.bound_session(row).await?.is_some_and(|session| {
                session.data["status"]["runFences"][row.resource.id.to_string()] == "closed"
            }))
    }

    pub(crate) async fn retire_session_fence(&self, row: &Reservation) -> Result<()> {
        if self.session_writes(row)
            && row.cleaned
            && let Some(session) = self.bound_session(row).await?
            && session.metadata.deletion_timestamp.is_none()
        {
            let id = row.resource.id.to_string();
            if session.data["status"]["runFences"].get(&id).is_some() {
                self.patch_session(&session, json!({"runFences":{(id):null}}))
                    .await?;
            }
        }
        Ok(())
    }

    pub(crate) async fn archive_session_receipt(&self, row: &Reservation) -> Result<()> {
        if !self.session_writes(row) {
            return Ok(());
        }
        let Some(session) = self.bound_session(row).await? else {
            return Ok(());
        };
        let id = row.resource.id.to_string();
        let receipts = &session.data["status"]["receipts"];
        if let Some(receipt) = receipts.get(&id) {
            let mut latest = self.load(&row.resource.key).await?;
            if latest.wire_fields["publishedResult"].is_null() {
                latest.wire_fields["publishedResult"] = receipt["value"].clone();
                latest.wire_fields["caller"] = receipt["podUid"].clone();
                self.store
                    .write(latest, "result_recorded")
                    .await
                    .map_err(unavailable)?
                    .ok_or(Failure::CONFLICT)?;
            } else if latest.wire_fields["publishedResult"] != receipt["value"] {
                return Err(Failure::CONFLICT);
            }
            return self
                .patch_session(&session, json!({"receipts":{(id):null}}))
                .await;
        }
        if session.metadata.deletion_timestamp.is_some()
            && receipts.as_object().is_none_or(|values| values.is_empty())
            && session.finalizers().iter().any(|value| value == FINALIZER)
        {
            self.finalizers(
                &session,
                session
                    .finalizers()
                    .iter()
                    .filter(|value| *value != FINALIZER)
                    .cloned()
                    .collect(),
            )
            .await?;
        }
        Ok(())
    }

    async fn session_operation(&self, row: &Reservation, assertion: &str) -> Result<DynamicObject> {
        if !self.session_writes(row) || self.current_binding(row).await?.is_none() {
            return Err(Failure::MISSING);
        }
        self.review(row, assertion).await?;
        let session = self.bound_session(row).await?.ok_or(Failure::MISSING)?;
        if session.metadata.deletion_timestamp.is_some()
            || self.current_binding(row).await?.is_none()
        {
            return Err(Failure::MISSING);
        }
        Ok(session)
    }

    async fn admit_write(
        &self,
        session: &DynamicObject,
        row: &Reservation,
        mut status: Value,
    ) -> Result<()> {
        self.registered_session_admission().await?;
        status["writeIntent"] = json!({"key":row.resource.key,"runId":row.resource.id,
            "grantId":row.wire_fields["binding"]["grant_id"],"baseVersion":session.resource_version().ok_or(Failure::UNAVAILABLE)?});
        self.patch_session(session, status).await
    }

    pub(crate) async fn session_workspace(
        &self,
        key: &str,
        assertion: &str,
        entry: &str,
        content: Option<String>,
    ) -> Result<Option<Value>> {
        if !label(key) || !valid_entry(entry) {
            return Err(Failure::MISSING);
        }
        let row = self.load(key).await?;
        let session = self.session_operation(&row, assertion).await?;
        let namespace = self.worker_namespace(&row);
        let entries = &session.data["status"]["workspaces"][namespace];
        let Some(content) = content else {
            let value = entries[entry].as_str().ok_or(Failure::MISSING)?;
            return Ok(Some(json!({"content_base64":value})));
        };
        valid_base64(&content, 1024)?;
        if entries.get(entry).is_none()
            && entries.as_object().is_some_and(|values| values.len() >= 8)
        {
            return Err(Failure::INVALID);
        }
        // An identical PUT still goes through admission.
        self.admit_write(
            &session,
            &row,
            json!({"workspaces":{(namespace):{(entry):content}}}),
        )
        .await?;
        Ok(None)
    }

    pub(crate) async fn session_result(
        &self,
        row: &Reservation,
        assertion: &str,
        digest: &str,
        artifact: Option<&str>,
    ) -> Result<Option<Value>> {
        valid_result(digest, artifact)?;
        let mut session = self.session_operation(row, assertion).await?;
        let mut value = json!({"sha256":digest});
        if let Some(artifact) = artifact {
            value["artifact_base64"] = json!(artifact);
        }
        let id = row.resource.id.to_string();
        if !session.finalizers().iter().any(|name| name == FINALIZER) {
            self.registered_session_admission().await?;
            let mut finalizers = session.finalizers().to_vec();
            finalizers.push(FINALIZER.to_owned());
            session = self.finalizers(&session, finalizers).await?;
        }
        let latest = self.load(&row.resource.key).await?;
        let archived = &latest.wire_fields["publishedResult"];
        let accepted = &session.data["status"]["receipts"][&id]["value"];
        for existing in [archived, accepted] {
            if !existing.is_null() && *existing != value {
                return Err(Failure::CONFLICT);
            }
        }
        if !archived.is_null() {
            return Ok(None);
        }
        if accepted.is_null() {
            self.admit_write(
                &session,
                row,
                json!({"receipts":{(id):{
                    "podUid":row.wire_fields["binding"]["pod_uid"],"value":&value
                }}}),
            )
            .await?;
        }
        self.archive_session_receipt(row).await?;
        if self.load(&row.resource.key).await?.wire_fields["publishedResult"] != value {
            return Err(Failure::UNAVAILABLE);
        }
        Ok(None)
    }

    pub(crate) async fn retained_result(&self, key: &str) -> Result<Option<Value>> {
        if !label(key) {
            return Err(Failure::MISSING);
        }
        let row = self.load(key).await?;
        let mut value = row.wire_fields["publishedResult"].clone();
        if row.resource.session.is_none() || !value.is_object() {
            return Err(Failure::MISSING);
        }
        value["session_key"] = json!(row.resource.spec.session_key);
        Ok(Some(value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_denial_is_forbidden() {
        let review = admission_review("request-id", false);
        assert_eq!(review["apiVersion"], "admission.k8s.io/v1");
        assert_eq!(review["kind"], "AdmissionReview");
        assert_eq!(review["response"]["uid"], "request-id");
        assert_eq!(review["response"]["allowed"], false);
        assert_eq!(
            review["response"]["status"],
            json!({"status": "Failure", "reason": "Forbidden", "code": 403})
        );
        assert!(
            admission_review("request-id", true)["response"]
                .get("status")
                .is_none()
        );
    }

    #[test]
    fn patch_denial_and_failure_have_distinct_public_statuses() {
        for (code, expected) in [
            (403, StatusCode::FORBIDDEN),
            (400, StatusCode::SERVICE_UNAVAILABLE),
            (500, StatusCode::SERVICE_UNAVAILABLE),
            (503, StatusCode::SERVICE_UNAVAILABLE),
        ] {
            let error = kube::Error::Api(kube::error::ErrorResponse {
                status: "Failure".into(),
                message: String::new(),
                reason: String::new(),
                code,
            });
            assert_eq!(patch_failure(error).into_response().status(), expected);
        }
    }
}
