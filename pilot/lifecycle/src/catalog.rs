use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use kube::{
    Api, ResourceExt,
    api::{ApiResource, DeleteParams, DynamicObject, GroupVersionKind, PostParams, Preconditions},
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{path::PathBuf, process::Stdio, sync::Arc, time::Duration};
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use crate::{
    Service, label,
    management::{Failure, authenticated},
};
type Result<T> = std::result::Result<T, Failure>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Operation {
    tenant: String,
    roles: Vec<String>,
    method: String,
    collection: String,
    key: Option<String>,
    versions: bool,
    version: Option<String>,
    body: Option<Value>,
    limit: Option<String>,
    cursor: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Validators {
    dogwood: Option<PathBuf>,
    openshell: Option<PathBuf>,
    #[serde(default)]
    openshift: Vec<Value>,
    openshift_assignments: Option<NetworkApprovals>,
}

const NETWORK_ASSIGNMENT: &str = "acp-tenant-assignment";
const NETWORK_OWNER: &str = "agent-control-plane.io/network-tenant";
const NETWORK_GENERATION: &str = "agent-control-plane.io/network-generation";

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
struct NetworkApprovals {
    #[serde(default)]
    agents: Vec<Value>,
    #[serde(default)]
    guardrail_proxies: Vec<Value>,
}

impl Validators {
    pub(crate) fn valid_network_scopes(&self, agents: &str, proxies: &str, gateway: &str) -> bool {
        self.openshift_assignments.as_ref().is_none_or(|rules| {
            // Both targets use the same NetworkPolicy name in their respective namespaces.
            if agents == proxies && !rules.agents.is_empty() && !rules.guardrail_proxies.is_empty()
            {
                return false;
            }
            [
                (agents, proxies, &rules.agents, crate::reconcile::RUN_LABEL),
                (
                    proxies,
                    agents,
                    &rules.guardrail_proxies,
                    crate::proxy::INSTANCE,
                ),
            ]
            .into_iter()
            .all(|(namespace, other, policies, label)| {
                (namespace != other && namespace != gateway)
                    || policies
                        .iter()
                        .all(|spec| requires_pod_label(&spec["podSelector"], label))
            })
        })
    }
}

fn requires_pod_label(selector: &Value, label: &str) -> bool {
    selector["matchLabels"]
        .get(label)
        .is_some_and(Value::is_string)
        || selector["matchExpressions"]
            .as_array()
            .is_some_and(|expressions| {
                expressions.iter().any(|e| {
                    e["key"].as_str() == Some(label)
                        && match e["operator"].as_str() {
                            Some("Exists") => e
                                .get("values")
                                .is_none_or(|v| v.as_array().is_some_and(Vec::is_empty)),
                            Some("In") => e["values"]
                                .as_array()
                                .is_some_and(|v| !v.is_empty() && v.iter().all(Value::is_string)),
                            _ => false,
                        }
                })
            })
}

fn network_rule_matches(mut actual: Value, mut desired: Value) -> bool {
    for value in [&mut actual, &mut desired] {
        if let Some(fields) = value.as_object_mut() {
            if fields
                .get("policyTypes")
                .is_none_or(|v| v.as_array().is_some_and(Vec::is_empty))
            {
                let egress = fields
                    .get("egress")
                    .is_some_and(|v| v.as_array().is_some_and(|v| !v.is_empty()));
                fields.insert(
                    "policyTypes".into(),
                    if egress {
                        json!(["Ingress", "Egress"])
                    } else {
                        json!(["Ingress"])
                    },
                );
            }
            for name in ["ingress", "egress"] {
                if fields
                    .get(name)
                    .is_some_and(|entry| entry.as_array().is_some_and(Vec::is_empty))
                {
                    fields.remove(name);
                }
                if let Some(rules) = fields.get_mut(name).and_then(Value::as_array_mut) {
                    for rule in rules {
                        if let Some(ports) = rule["ports"].as_array_mut() {
                            for port in ports.iter_mut().filter_map(Value::as_object_mut) {
                                if !port.contains_key("protocol") {
                                    port.insert("protocol".into(), json!("TCP"));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    actual == desired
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
        || operation.key.as_deref().is_some_and(|key| !label(key))
    {
        return Failure::MISSING.into_response();
    }
    let has = |role: &str| operation.roles.iter().any(|value| value == role);
    let result = match operation.collection.as_str() {
        "policies"
            if (operation.method == "GET" && (has("manager") || has("policy-publisher")))
                || (operation.method == "PUT" && has("policy-publisher")) =>
        {
            service.policy(&operation).await
        }
        "guardrail-proxies" if has("manager") => service.proxy(&operation, None).await,
        "network-policy-assignments" if has("tenant-operator") => {
            service.assign_network(&operation).await
        }
        _ => Err(Failure::MISSING),
    };
    match result {
        Ok((status, result)) => (status, Json(result)).into_response(),
        Err(error) => error.into_response(),
    }
}

fn unavailable<T>(_: T) -> Failure {
    Failure::UNAVAILABLE
}

fn version(raw: &str) -> Option<u64> {
    let version: u64 = raw.parse().ok()?;
    (version > 0 && version <= 9_007_199_254_740_991 && version.to_string() == raw)
        .then_some(version)
}

fn page(op: &Operation, rows: Vec<(Value, Value)>) -> Result<Value> {
    let limit: usize = op
        .limit
        .as_deref()
        .unwrap_or("50")
        .parse()
        .map_err(|_| Failure::PAGINATION)?;
    if !(1..=100).contains(&limit) {
        return Err(Failure::PAGINATION);
    }
    let mut scope = vec![op.tenant.as_str(), op.collection.as_str()];
    if op.versions {
        scope.extend([op.key.as_deref().ok_or(Failure::MISSING)?, "versions"]);
    }
    let after = if let Some(cursor) = &op.cursor {
        if cursor.len() > 1024 {
            return Err(Failure::PAGINATION);
        }
        let decoded = URL_SAFE_NO_PAD
            .decode(cursor)
            .map_err(|_| Failure::PAGINATION)?;
        let value: Value = serde_json::from_slice(&decoded).map_err(|_| Failure::PAGINATION)?;
        if value["scope"] != json!(scope)
            || (if op.versions {
                !value["after"]
                    .as_u64()
                    .is_some_and(|n| n > 0 && n <= 9_007_199_254_740_991)
            } else {
                !value["after"].as_str().is_some_and(label)
            })
        {
            return Err(Failure::PAGINATION);
        }
        value["after"].clone()
    } else if op.versions {
        json!(0)
    } else {
        json!("")
    };
    let mut selected = rows
        .into_iter()
        .filter(|(position, _)| {
            if op.versions {
                position.as_u64() > after.as_u64()
            } else {
                position.as_str() > after.as_str()
            }
        })
        .take(limit + 1)
        .collect::<Vec<_>>();
    let next = if selected.len() > limit {
        selected.pop();
        Some(URL_SAFE_NO_PAD.encode(json!({"scope":scope,"after":selected[limit-1].0}).to_string()))
    } else {
        None
    };
    Ok(
        json!({"items":selected.into_iter().map(|(_, row)| row).collect::<Vec<_>>(),"next_cursor":next}),
    )
}

fn network_spec(media: &str, content: &str) -> Result<Value> {
    let parsed: Value = serde_json::from_str(content).map_err(|_| Failure::INVALID)?;
    let spec = &parsed["spec"];
    if media != "application/json"
        || parsed.as_object().map(|fields| fields.len()) != Some(3)
        || parsed["apiVersion"] != "networking.k8s.io/v1"
        || parsed["kind"] != "NetworkPolicy"
        || !spec["podSelector"].is_object()
        || !spec.as_object().is_some_and(|fields| {
            fields.keys().all(|key| {
                matches!(
                    key.as_str(),
                    "podSelector" | "policyTypes" | "ingress" | "egress"
                )
            })
        })
    {
        return Err(Failure::INVALID);
    }
    Ok(spec.clone())
}

impl Service {
    async fn validate_policy(&self, artifact: &Value) -> Result<()> {
        let engine = artifact["engine"].as_str().ok_or(Failure::INVALID)?;
        let media = artifact["media_type"].as_str().ok_or(Failure::INVALID)?;
        let content = artifact["content"].as_str().ok_or(Failure::INVALID)?;
        let validators = self
            .config
            .policy_validators
            .as_ref()
            .ok_or(Failure::UNAVAILABLE)?;
        if engine == "openshift" {
            let spec = network_spec(media, content)?;
            if let Some(approvals) = &validators.openshift_assignments {
                let mut valid = false;
                for (rules, namespace) in [
                    (&approvals.agents, &self.config.namespace),
                    (&approvals.guardrail_proxies, &self.config.proxy_namespace),
                ] {
                    if rules.contains(&spec) {
                        self.preview_network(namespace, &spec).await?;
                        valid = true;
                    }
                }
                return if valid { Ok(()) } else { Err(Failure::INVALID) };
            }
            if !validators.openshift.contains(&spec) {
                return Err(Failure::INVALID);
            }
            return self.preview_network(&self.config.namespace, &spec).await;
        }
        let executable = match engine {
            "dogwood" if media == "text/plain" => &validators.dogwood,
            "dogwood" => return Err(Failure::INVALID),
            "openshell" => &validators.openshell,
            _ => return Err(Failure::INVALID),
        }
        .as_ref()
        .filter(|path| path.is_absolute())
        .ok_or(Failure::UNAVAILABLE)?;
        let _permit = self.validator_slots.try_acquire().map_err(unavailable)?;
        let mut child = tokio::process::Command::new(executable)
            .arg("validate")
            .kill_on_drop(true)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(unavailable)?;
        let mut stdin = child.stdin.take().ok_or(Failure::UNAVAILABLE)?;
        let status = tokio::time::timeout(Duration::from_secs(5), async {
            let _ = stdin.write_all(content.as_bytes()).await;
            drop(stdin);
            child.wait().await
        })
        .await
        .map_err(unavailable)?
        .map_err(unavailable)?;
        match status.code() {
            Some(0) => Ok(()),
            Some(2) => Err(Failure::INVALID),
            _ => Err(Failure::UNAVAILABLE),
        }
    }

    fn network_target(&self, target: &str) -> Option<(&str, &[Value])> {
        // Session scopes require their own network approvals and do not inherit
        // a namespace-level additive allowlist.
        if self.config.sessions.is_some() {
            return None;
        }
        let approvals = self
            .config
            .policy_validators
            .as_ref()?
            .openshift_assignments
            .as_ref()?;
        match target {
            "agents" if !approvals.agents.is_empty() => {
                Some((&self.config.namespace, &approvals.agents))
            }
            "guardrail-proxies" if !approvals.guardrail_proxies.is_empty() => {
                Some((&self.config.proxy_namespace, &approvals.guardrail_proxies))
            }
            _ => None,
        }
    }

    fn network_api(&self, namespace: &str) -> Api<DynamicObject> {
        Api::namespaced_with(
            self.kube.clone(),
            namespace,
            &ApiResource::from_gvk_with_plural(
                &GroupVersionKind::gvk("networking.k8s.io", "v1", "NetworkPolicy"),
                "networkpolicies",
            ),
        )
    }

    fn network_object(&self, name: &str, spec: &Value, owner: &str) -> Result<DynamicObject> {
        serde_json::from_value(json!({
            "apiVersion":"networking.k8s.io/v1", "kind":"NetworkPolicy",
            "metadata":{"name":name,"annotations":{(NETWORK_OWNER):owner}},
            "spec":spec,
        }))
        .map_err(|_| Failure::INVALID)
    }

    async fn preview_network(&self, namespace: &str, spec: &Value) -> Result<()> {
        match self
            .network_api(namespace)
            .create(
                &PostParams {
                    dry_run: true,
                    ..Default::default()
                },
                &self.network_object(
                    &format!("acp-validation-{}", Uuid::new_v4()),
                    spec,
                    &self.config.tenant,
                )?,
            )
            .await
        {
            Ok(_) => Ok(()),
            Err(kube::Error::Api(error)) if matches!(error.code, 400 | 422) => {
                Err(Failure::INVALID)
            }
            Err(_) => Err(Failure::UNAVAILABLE),
        }
    }

    async fn assign_network(&self, op: &Operation) -> Result<(StatusCode, Value)> {
        let target = op.key.as_deref().ok_or(Failure::MISSING)?;
        let (namespace, approved) = self.network_target(target).ok_or(Failure::MISSING)?;
        let key = format!("network-assignment#{target}");
        if op.method == "GET" {
            let row = self
                .store
                .catalog_get(&op.tenant, &key)
                .await
                .map_err(unavailable)?
                .ok_or(Failure::MISSING)?;
            return Ok((
                StatusCode::OK,
                json!({"policy":row["policy"],"applied":row["applied"]}),
            ));
        }
        if op.method != "PUT" {
            return Err(Failure::MISSING);
        }
        let body = op.body.as_ref().ok_or(Failure::INVALID)?;
        let policy_key = body["key"]
            .as_str()
            .filter(|key| label(key))
            .ok_or(Failure::INVALID)?;
        let revision = body["version"]
            .as_u64()
            .filter(|v| (1..=9_007_199_254_740_991).contains(v))
            .ok_or(Failure::INVALID)?;
        if body.as_object().map(|fields| fields.len()) != Some(2) {
            return Err(Failure::INVALID);
        }
        let artifact = self
            .store
            .catalog_get(
                &op.tenant,
                &format!("policy-version#{policy_key}#{revision:016}"),
            )
            .await
            .map_err(unavailable)?
            .filter(|a| a["engine"] == "openshift")
            .ok_or(Failure::INVALID)?;
        let spec = network_spec(
            artifact["media_type"].as_str().ok_or(Failure::INVALID)?,
            artifact["content"].as_str().ok_or(Failure::INVALID)?,
        )?;
        if !approved.contains(&spec) {
            return Err(Failure::INVALID);
        }
        self.preview_network(namespace, &spec).await?;
        let policy = json!({"id":artifact["id"],"version":artifact["version"],"engine":artifact["engine"],"sha256":artifact["sha256"]});
        for _ in 0..8 {
            let old = self
                .store
                .catalog_get(&op.tenant, &key)
                .await
                .map_err(unavailable)?;
            let applied = old
                .as_ref()
                .map_or(Value::Null, |row| row["applied"].clone());
            let generation = old
                .as_ref()
                .and_then(|row| row["generation"].as_u64())
                .unwrap_or_default()
                .checked_add(1)
                .ok_or(Failure::CONFLICT)?;
            let row =
                json!({"policy":policy,"applied":applied,"spec":spec,"generation":generation});
            if self
                .store
                .catalog_commit(&op.tenant, &key, old.as_ref(), &row, None)
                .await
                .map_err(unavailable)?
            {
                return Ok((
                    StatusCode::ACCEPTED,
                    json!({"policy":policy,"applied":applied}),
                ));
            }
        }
        Err(Failure::CONFLICT)
    }

    async fn reconcile_network_target(&self, target: &str) -> Result<()> {
        let key = format!("network-assignment#{target}");
        let tenant = &self.config.tenant;
        let Some(row) = self
            .store
            .catalog_get(tenant, &key)
            .await
            .map_err(unavailable)?
        else {
            return Ok(());
        };
        let namespace = if target == "agents" {
            &self.config.namespace
        } else {
            &self.config.proxy_namespace
        };
        let owner = format!("{tenant}/{target}");
        let api = self.network_api(namespace);
        let old = api.get_opt(NETWORK_ASSIGNMENT).await.map_err(unavailable)?;
        let is_approved = self
            .network_target(target)
            .is_some_and(|(_, rules)| rules.contains(&row["spec"]));
        let generation = row["generation"].as_u64().ok_or(Failure::UNAVAILABLE)?;
        let observed_generation = old
            .as_ref()
            .and_then(|obj| obj.annotations().get(NETWORK_GENERATION))
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or_default();
        if observed_generation > generation {
            return Ok(());
        }
        let applied = if is_approved {
            let mut desired = self.network_object(NETWORK_ASSIGNMENT, &row["spec"], &owner)?;
            desired
                .annotations_mut()
                .insert(NETWORK_GENERATION.into(), generation.to_string());
            if let Some(old) = old {
                if old.annotations().get(NETWORK_OWNER) != Some(&owner) {
                    return Err(Failure::CONFLICT);
                }
                if observed_generation != generation
                    || !network_rule_matches(old.data["spec"].clone(), row["spec"].clone())
                {
                    desired.metadata.resource_version = old.metadata.resource_version;
                    api.replace(NETWORK_ASSIGNMENT, &PostParams::default(), &desired)
                        .await
                        .map_err(unavailable)?;
                }
            } else {
                api.create(&PostParams::default(), &desired)
                    .await
                    .map_err(unavailable)?;
            }
            row["policy"].clone()
        } else {
            if let Some(old) =
                old.filter(|obj| obj.annotations().get(NETWORK_OWNER) == Some(&owner))
            {
                let params = DeleteParams {
                    preconditions: Some(Preconditions {
                        uid: old.metadata.uid,
                        resource_version: old.metadata.resource_version,
                    }),
                    ..Default::default()
                };
                match api.delete(NETWORK_ASSIGNMENT, &params).await {
                    Ok(_) => (),
                    Err(kube::Error::Api(error)) if error.code == 404 => (),
                    Err(_) => return Err(Failure::UNAVAILABLE),
                }
            }
            Value::Null
        };
        if row["applied"] != applied {
            let mut next = row.clone();
            next["applied"] = applied;
            self.store
                .catalog_commit(tenant, &key, Some(&row), &next, None)
                .await
                .map_err(unavailable)?;
        }
        Ok(())
    }

    pub(crate) async fn reconcile_network_assignments(&self) {
        for target in ["agents", "guardrail-proxies"] {
            if self.reconcile_network_target(target).await.is_err() {
                eprintln!("network policy assignment deferred target={target}");
            }
        }
    }

    async fn policy(&self, op: &Operation) -> Result<(StatusCode, Value)> {
        let Some(key) = &op.key else {
            let rows = self
                .store
                .catalog_list(&op.tenant, "policy#")
                .await
                .map_err(unavailable)?;
            return Ok((
                StatusCode::OK,
                page(
                    op,
                    rows.into_iter()
                        .map(|row| (row["key"].clone(), row))
                        .collect(),
                )?,
            ));
        };
        let index = format!("policy#{key}");
        let prefix = format!("policy-version#{key}#");
        let head = self
            .store
            .catalog_get(&op.tenant, &index)
            .await
            .map_err(unavailable)?;
        if !op.versions {
            return Ok((StatusCode::OK, head.ok_or(Failure::MISSING)?));
        }
        let Some(raw) = &op.version else {
            head.ok_or(Failure::MISSING)?;
            let rows = self
                .store
                .catalog_list(&op.tenant, &prefix)
                .await
                .map_err(unavailable)?;
            let metadata = rows
                .into_iter()
                .map(|mut row| {
                    row.as_object_mut()
                        .expect("validated policy record")
                        .remove("content");
                    (row["version"].clone(), row)
                })
                .collect();
            return Ok((StatusCode::OK, page(op, metadata)?));
        };
        let revision = version(raw).ok_or(if op.method == "PUT" {
            Failure::INVALID
        } else {
            Failure::MISSING
        })?;
        let version_key = format!("{prefix}{revision:016}");
        let mut existing = self
            .store
            .catalog_get(&op.tenant, &version_key)
            .await
            .map_err(unavailable)?;
        if op.method == "GET" {
            return Ok((StatusCode::OK, existing.ok_or(Failure::MISSING)?));
        }
        let body = op.body.as_ref().ok_or(Failure::INVALID)?;
        let content = body["content"]
            .as_str()
            .filter(|s| !s.is_empty() && s.len() <= 65536)
            .ok_or(Failure::INVALID)?;
        let media = body["media_type"].as_str().ok_or(Failure::INVALID)?;
        if body.as_object().map(|fields| fields.len()) != Some(3)
            || !matches!(
                body["engine"].as_str(),
                Some("dogwood" | "openshell" | "openshift")
            )
            || !media.split_once('/').is_some_and(|(a, b)| {
                [a, b].iter().all(|part| {
                    !part.is_empty()
                        && part
                            .bytes()
                            .all(|c| c.is_ascii_alphanumeric() || b"_.+-".contains(&c))
                })
            })
        {
            return Err(Failure::INVALID);
        }
        let mut validated = false;
        for _ in 0..4 {
            if let Some(old) = existing {
                if ["engine", "media_type", "content"]
                    .iter()
                    .all(|field| old[*field] == body[*field])
                {
                    return Ok((StatusCode::OK, old));
                }
                return Err(Failure::CONFLICT);
            }
            if !self.config.accept_new {
                return Err(Failure::UNAVAILABLE);
            }
            let current = self
                .store
                .catalog_get(&op.tenant, &index)
                .await
                .map_err(unavailable)?;
            if revision
                != current
                    .as_ref()
                    .and_then(|head| head["latest_version"].as_u64())
                    .unwrap_or(0)
                    + 1
                || current
                    .as_ref()
                    .is_some_and(|head| head["engine"] != body["engine"])
            {
                existing = self
                    .store
                    .catalog_get(&op.tenant, &version_key)
                    .await
                    .map_err(unavailable)?;
                if existing.is_some() {
                    continue;
                }
                return Err(Failure::CONFLICT);
            }
            if !validated {
                self.validate_policy(body).await?;
                validated = true;
            }
            let id = current
                .as_ref()
                .map(|head| head["id"].clone())
                .unwrap_or_else(|| json!(Uuid::new_v4()));
            let metadata =
                json!({"key":key,"id":id,"engine":body["engine"],"latest_version":revision});
            let artifact = json!({"id":id,"version":revision,"engine":body["engine"],"media_type":media,
                "content":content,"sha256":format!("{:x}",Sha256::digest(content.as_bytes()))});
            if self
                .store
                .catalog_commit(
                    &op.tenant,
                    &index,
                    current.as_ref(),
                    &metadata,
                    Some((&version_key, &artifact)),
                )
                .await
                .map_err(unavailable)?
            {
                return Ok((StatusCode::CREATED, artifact));
            }
            existing = self
                .store
                .catalog_get(&op.tenant, &version_key)
                .await
                .map_err(unavailable)?;
        }
        Err(Failure::UNAVAILABLE)
    }
}

impl Service {
    pub(crate) async fn proxy(
        &self,
        op: &Operation,
        guard: Option<&crate::booking_crawl::ClaimGuard<'_>>,
    ) -> Result<(StatusCode, Value)> {
        let Some(key) = &op.key else {
            let rows = self
                .store
                .catalog_list(&op.tenant, "proxy#")
                .await
                .map_err(unavailable)?;
            return Ok((
                StatusCode::OK,
                page(
                    op,
                    rows.into_iter()
                        .map(|row| (row["key"].clone(), expose_proxy(row)))
                        .collect(),
                )?,
            ));
        };
        let storage_key = format!("proxy#{key}");
        for _ in 0..5 {
            let current = self
                .store
                .catalog_get(&op.tenant, &storage_key)
                .await
                .map_err(unavailable)?;
            if matches!(op.method.as_str(), "PUT" | "DELETE")
                && current
                    .as_ref()
                    .is_some_and(|row| row["booking_owner"] != json!(guard.map(|g| g.owner)))
            {
                return Err(Failure::MISSING);
            }
            if op.method == "PUT"
                && current.is_none()
                && guard.is_none()
                && self
                    .config
                    .booking
                    .as_ref()
                    .and_then(|b| b.crawl.as_ref())
                    .is_some()
                && crate::booking_crawl::owned_proxy_key(key)
            {
                return Err(Failure::MISSING);
            }
            match op.method.as_str() {
                "GET" => {
                    return Ok((
                        StatusCode::OK,
                        expose_proxy(current.ok_or(Failure::MISSING)?),
                    ));
                }
                "PUT" => {
                    let value = op.body.as_ref().ok_or(Failure::INVALID)?;
                    let ttl = value["ttl_seconds"]
                        .as_i64()
                        .filter(|v| (1..=crate::default_max_ttl_seconds()).contains(v))
                        .ok_or(Failure::INVALID)?;
                    let policy = &value["policy"];
                    let policy_key = policy["key"]
                        .as_str()
                        .filter(|k| label(k))
                        .ok_or(Failure::INVALID)?;
                    let revision = policy["version"]
                        .as_u64()
                        .filter(|v| *v > 0 && *v <= 9_007_199_254_740_991)
                        .ok_or(Failure::INVALID)?;
                    if value.as_object().map(|v| v.len()) != Some(2)
                        || policy.as_object().map(|v| v.len()) != Some(2)
                    {
                        return Err(Failure::INVALID);
                    }
                    if let Some(old) = current {
                        return if old["spec"] == *value {
                            Ok((StatusCode::OK, expose_proxy(old)))
                        } else {
                            Err(Failure::CONFLICT)
                        };
                    }
                    if !self.config.accept_new {
                        return Err(Failure::UNAVAILABLE);
                    }
                    if guard.is_none() && ttl > self.config.max_ttl_seconds {
                        return Err(Failure::INVALID);
                    }
                    if self.config.dynamic_proxy.is_none() {
                        return Err(Failure::UNAVAILABLE);
                    }
                    if key == &self.config.proxy_key {
                        return Err(Failure::CONFLICT);
                    }
                    let artifact = self
                        .store
                        .catalog_get(
                            &op.tenant,
                            &format!("policy-version#{policy_key}#{revision:016}"),
                        )
                        .await
                        .map_err(unavailable)?
                        .filter(|a| a["engine"] == "dogwood")
                        .ok_or(Failure::INVALID)?;
                    let now = chrono::Utc::now();
                    let mut row = json!({"id": Uuid::new_v4(), "tenant_id":op.tenant,"kind":"guardrail-proxies","key":key,
                        "desired":"active","status":"pending","reason":"awaiting_reconciliation","created_at":now,"updated_at":now,
                        "expires_at":guard.map(|g|g.deadline + chrono::Duration::seconds(60)).unwrap_or(now+chrono::Duration::seconds(ttl)),"endpoint":null,"spec":value,"assignment_epoch":0,
                        "broker_policy":{"id":artifact["id"],"version":artifact["version"],"engine":artifact["engine"],"sha256":artifact["sha256"]}});
                    if let Some(g) = guard {
                        row["booking_owner"] = json!(g.owner);
                    }
                    if self
                        .store
                        .catalog_guarded_commit(
                            &op.tenant,
                            &storage_key,
                            None,
                            &row,
                            None,
                            &guard
                                .map(|g| (g.key, g.record))
                                .into_iter()
                                .collect::<Vec<_>>(),
                        )
                        .await
                        .map_err(unavailable)?
                    {
                        return Ok((StatusCode::CREATED, expose_proxy(row)));
                    }
                }
                "DELETE" => {
                    let old = current.ok_or(Failure::MISSING)?;
                    if !proxy_active(&old) {
                        return Ok((StatusCode::ACCEPTED, expose_proxy(old)));
                    }
                    let workers = self.store.list(&op.tenant).await.map_err(unavailable)?;
                    if workers.iter().any(|row| {
                        json!(row.resource.proxy_id) == old["id"] && row.active(chrono::Utc::now())
                    }) {
                        return Err(Failure::CONFLICT);
                    }
                    let mut updated = old.clone();
                    updated["desired"] = json!("terminated");
                    updated["status"] = json!("terminating");
                    updated["reason"] = json!("requested");
                    updated["endpoint"] = Value::Null;
                    updated["updated_at"] = json!(chrono::Utc::now());
                    if self
                        .store
                        .catalog_commit(&op.tenant, &storage_key, Some(&old), &updated, None)
                        .await
                        .map_err(unavailable)?
                    {
                        return Ok((StatusCode::ACCEPTED, expose_proxy(updated)));
                    }
                }
                _ => return Err(Failure::MISSING),
            }
        }
        Err(Failure::UNAVAILABLE)
    }
}

pub(crate) fn proxy_active(row: &Value) -> bool {
    row["desired"] == "active"
        && row["expires_at"]
            .as_str()
            .and_then(|value| chrono::DateTime::parse_from_rfc3339(value).ok())
            .is_some_and(|deadline| deadline > chrono::Utc::now())
}

fn expose_proxy(mut row: Value) -> Value {
    if row["desired"] == "active" && !proxy_active(&row) {
        row["status"] = json!("terminating");
        row["reason"] = json!("lease_expired");
        row["endpoint"] = Value::Null;
    }
    if let Some(record) = row.as_object_mut() {
        record.remove("assignment_epoch");
        record.remove("booking_owner");
    }
    row
}

#[cfg(test)]
mod network_scope_tests {
    use super::*;
    use crate::{proxy::INSTANCE, reconcile::RUN_LABEL};

    fn approvals(target: &str, selectors: Vec<Value>) -> Validators {
        let policies: Vec<_> = selectors.into_iter().map(|selector| {
            json!({"podSelector": selector, "policyTypes":["Egress"], "egress":[{}]})
        }).collect();
        serde_json::from_value(json!({"openshift_assignments":{(target):policies}})).unwrap()
    }

    #[test]
    fn shared_namespace_approvals_must_select_only_the_target_workloads() {
        for (target, label, other) in [
            ("agents", RUN_LABEL, INSTANCE),
            ("guardrail-proxies", INSTANCE, RUN_LABEL),
        ] {
            let scoped = json!({"matchExpressions":[{"key":label,"operator":"Exists"}]});
            let by_id = json!({"matchLabels":{(label):"abc"}});
            let by_list =
                json!({"matchExpressions":[{"key":label,"operator":"In","values":["abc"]}]});
            let ok = approvals(target, vec![scoped.clone(), by_id, by_list]);
            assert!(ok.valid_network_scopes("same", "same", "gateway"));
            assert!(ok.valid_network_scopes("agents", "proxies", "agents"));
            assert!(ok.valid_network_scopes("agents", "proxies", "proxies"));
            for unsafe_selector in [
                json!({}),
                json!({"matchLabels":{(other):"abc"}}),
                json!({"matchExpressions":[{"key":label,"operator":"NotIn","values":["abc"]}]}),
                json!({"matchExpressions":[{"key":label,"operator":"DoesNotExist"}]}),
            ] {
                let rules = approvals(target, vec![scoped.clone(), unsafe_selector]);
                assert!(!rules.valid_network_scopes("same", "same", "gateway"));
                let gateway = if target == "agents" {
                    "agents"
                } else {
                    "proxies"
                };
                assert!(!rules.valid_network_scopes("agents", "proxies", gateway));
                assert!(rules.valid_network_scopes("agents", "proxies", "gateway"));
            }
        }
    }
}
