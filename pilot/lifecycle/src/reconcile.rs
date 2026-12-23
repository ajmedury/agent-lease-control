use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use acp_pilot_lifecycle::{Reservation, intent};
use chrono::{SecondsFormat, Utc};
use k8s_openapi::api::core::v1::{Endpoints, Pod, Service as KubeService, ServiceAccount};
use kube::{
    Api, ResourceExt,
    api::{
        ApiResource, DeleteParams, DynamicObject, GroupVersionKind, Patch, PatchParams, PostParams,
        Preconditions,
    },
};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{Service, management::Failure};
type Result<T> = std::result::Result<T, Failure>;

pub(crate) const RUN_LABEL: &str = "agent-control-plane.io/run";
const BOUND_LABEL: &str = "agent-control-plane.io/bound";

fn resource(group: &str, version: &str, kind: &str, plural: &str) -> ApiResource {
    ApiResource::from_gvk_with_plural(&GroupVersionKind::gvk(group, version, kind), plural)
}

fn unavailable<T>(_: T) -> Failure {
    Failure::UNAVAILABLE
}

impl Service {
    fn runs(&self, namespace: &str) -> Api<DynamicObject> {
        Api::namespaced_with(self.kube.clone(), namespace, &intent::agent_runs())
    }

    pub(crate) async fn profile(&self, name: &str, uid: &str) -> Result<Option<Value>> {
        let api = Api::all_with(
            self.kube.clone(),
            &resource(
                "agent-control-plane.io",
                "v1alpha1",
                "AgentProfile",
                "agentprofiles",
            ),
        );
        Ok(api
            .get_opt(name)
            .await
            .map_err(unavailable)?
            .filter(|p: &DynamicObject| {
                p.uid().as_deref() == Some(uid) && p.metadata.deletion_timestamp.is_none()
            })
            .map(|p| p.data["spec"].clone())
            .filter(|spec| {
                spec["workloadClass"] == "leased-worker"
                    && if self
                        .config
                        .booking
                        .as_ref()
                        .and_then(|b| b.crawl.as_ref())
                        .and_then(|c| c.uid_for(name))
                        == Some(uid)
                    {
                        spec["inputContract"] == "booking/simulate-v1"
                            && spec["resultContract"] == "booking/result-v1"
                    } else {
                        spec["inputContract"] == "http/v1" && spec["resultContract"] == "sha256/v1"
                    }
                    && spec["policies"]["broker"] == self.config.broker_selector
                    && spec["policies"]["sandbox"] == self.config.sandbox_selector
            }))
    }

    fn eligible(&self, row: &Reservation) -> bool {
        let scoped = row.resource.session.is_some();
        let expects_managed = self.config.managed_worker_profile(
            &row.resource.spec.runtime_profile,
            &row.profile_uid,
            scoped,
        );
        // Scoped runs created before renewal was enabled keep their original
        // exchange mode and immutable Pod spec until their lease ends.
        row.active(Utc::now())
            && (crate::renewal::managed(row) == expects_managed
                || (scoped && !crate::renewal::managed(row)))
            && (row.resource.proxy_id != self.config.proxy_id
                || self.config.proxy_deadline > Utc::now())
            && self.worker_profile_uid(
                &row.resource.spec.runtime_profile,
                row.resource.session.is_some(),
            ) == Some(row.profile_uid.as_str())
    }

    pub(crate) async fn dynamic_assignment(&self, row: &Reservation) -> Result<Option<Value>> {
        if self.config.dynamic_proxy.is_none() {
            return Ok(None);
        }
        let key = row.resource.spec.wire_fields["guardrail_proxy_key"]
            .as_str()
            .ok_or(Failure::UNAVAILABLE)?;
        Ok(self
            .store
            .catalog_get(&row.resource.tenant_id, &format!("proxy#{key}"))
            .await
            .map_err(unavailable)?
            .filter(|proxy| {
                proxy["id"] == json!(row.resource.proxy_id)
                    && proxy["broker_policy"] == row.resource.wire_fields["broker_policy"]
                    && crate::catalog::proxy_active(proxy)
            }))
    }

    async fn run(&self, row: &Reservation) -> Result<Option<DynamicObject>> {
        Ok(self
            .runs(self.worker_namespace(row))
            .get_opt(&row.intent_name())
            .await
            .map_err(unavailable)?
            .filter(|run| run.uid().is_some() && run.uid() == row.intent_uid))
    }

    async fn current_reservation(&self, row: &Reservation) -> Result<Option<Reservation>> {
        if !self.eligible(row)
            || row.intent_uid.is_none()
            || !self.session_current(row).await?
            || self
                .profile(&row.resource.spec.runtime_profile, &row.profile_uid)
                .await?
                .is_none()
        {
            return Ok(None);
        }
        if row.resource.proxy_id != self.config.proxy_id {
            let Some(proxy) = self.dynamic_assignment(row).await? else {
                return Ok(None);
            };
            if !self.proxy_ready(&proxy).await? {
                return Ok(None);
            }
        }
        let run = self.run(row).await?;
        if !run.is_some_and(|run| {
            run.data["spec"]["active"] == true && run.metadata.deletion_timestamp.is_none()
        }) {
            return Ok(None);
        }
        Ok(self
            .store
            .get(&self.config.tenant, &row.resource.key)
            .await
            .map_err(unavailable)?
            .filter(|latest| {
                latest.resource.id == row.resource.id
                    && latest.intent_uid == row.intent_uid
                    && self.eligible(latest)
            }))
    }

    async fn current(&self, row: &Reservation) -> Result<bool> {
        Ok(self
            .current_reservation(row)
            .await?
            .is_some_and(|latest| latest.version == row.version))
    }

    pub(crate) async fn observe(&self, row: &Reservation) -> Result<Value> {
        let mut value = serde_json::to_value(&row.resource).map_err(unavailable)?;
        if row.resource.spec.wire_fields.get("prompt").is_some() {
            value["spec"]
                .as_object_mut()
                .ok_or(Failure::UNAVAILABLE)?
                .remove("runtime_profile");
        }
        let expired = row.resource.expires_at <= Utc::now();
        let observed = if self.hud_namespace_gone(row).await? {
            Value::Null
        } else {
            self.run(row)
                .await?
                .map(|run| run.data["status"].clone())
                .unwrap_or(Value::Null)
        };
        let ready = observed["phase"] == "ready"
            && observed["podUid"] == row.wire_fields["binding"]["pod_uid"]
            && self.ready_binding(row).await?;
        let (desired, status, reason) = if expired || row.closed {
            let desired = if row.closed { "terminated" } else { "expired" };
            (
                desired,
                if row.cleaned { desired } else { "terminating" },
                if row.closed {
                    "requested"
                } else {
                    "lease_expired"
                },
            )
        } else if ready {
            ("active", "ready", "ready")
        } else {
            ("active", "pending", "awaiting_reconciliation")
        };
        value["desired"] = json!(desired);
        value["status"] = json!(status);
        value["reason"] = json!(reason);
        value["updated_at"] = observed
            .get("updatedAt")
            .cloned()
            .unwrap_or_else(|| value["created_at"].clone());
        value["endpoint"] = if ready {
            json!(format!(
                "https://{}.{}",
                row.resource.id, self.config.agent_domain
            ))
        } else {
            Value::Null
        };
        Ok(value)
    }

    fn children(
        &self,
        namespace: &str,
        group: &str,
        version: &str,
        kind: &str,
        plural: &str,
    ) -> Api<DynamicObject> {
        Api::namespaced_with(
            self.kube.clone(),
            namespace,
            &resource(group, version, kind, plural),
        )
    }

    async fn child(
        &self,
        row: &Reservation,
        group: &str,
        version: &str,
        kind: &str,
        plural: &str,
        spec: Value,
    ) -> Result<()> {
        let api = self.children(self.worker_namespace(&row), group, version, kind, plural);
        let name = row.intent_name();
        if let Some(existing) = api.get_opt(&name).await.map_err(unavailable)? {
            return if owned(&existing, row) {
                Ok(())
            } else {
                Err(Failure::UNAVAILABLE)
            };
        }
        if !self.current(row).await? {
            return Err(Failure::UNAVAILABLE);
        }
        let mut annotations = serde_json::Map::new();
        if let Some(execution) = row.wire_fields.get("hud_execution") {
            annotations.insert(
                "agent-control-plane.io/hud-execution".into(),
                json!(execution.to_string()),
            );
        }
        let object: DynamicObject = serde_json::from_value(json!({
            "apiVersion": if group.is_empty() { version.to_owned() } else { format!("{group}/{version}") },
            "kind": kind,
            "metadata": { "name": name, "namespace": self.worker_namespace(row),
                "labels": { (RUN_LABEL): row.resource.id }, "annotations":annotations,
                "ownerReferences": [{"apiVersion": "agent-control-plane.io/v1alpha1", "kind": "AgentRun",
                    "name": name, "uid": row.intent_uid, "controller": true}] },
            "spec": spec,
        })).map_err(unavailable)?;
        match api.create(&PostParams::default(), &object).await {
            Ok(_) => Ok(()),
            Err(kube::Error::Api(error)) if error.code == 409 => {
                if api
                    .get_opt(&name)
                    .await
                    .map_err(unavailable)?
                    .is_some_and(|object| owned(&object, row))
                {
                    Ok(())
                } else {
                    Err(Failure::UNAVAILABLE)
                }
            }
            Err(error) => Err(unavailable(error)),
        }
    }

    pub(crate) async fn pod(&self, row: &Reservation) -> Result<Option<Pod>> {
        let pods: Api<Pod> = Api::namespaced(self.kube.clone(), self.worker_namespace(row));
        Ok(pods
            .get_opt(&row.intent_name())
            .await
            .map_err(unavailable)?
            .filter(|pod| {
                owned(pod, row)
                    && pod.metadata.deletion_timestamp.is_none()
                    && pod
                        .spec
                        .as_ref()
                        .and_then(|spec| spec.service_account_name.as_deref())
                        == Some(&self.config.service_account)
            }))
    }

    pub(crate) async fn current_binding(&self, row: &Reservation) -> Result<Option<Reservation>> {
        if !self.session_binding_fenced(row).await? {
            return Ok(None);
        }
        let Some(pod) = self.pod(row).await? else {
            return Ok(None);
        };
        if pod.uid().map(Value::String).as_ref() != row.wire_fields["binding"].get("pod_uid") {
            return Ok(None);
        }
        let accounts: Api<ServiceAccount> =
            Api::namespaced(self.kube.clone(), self.worker_namespace(row));
        let account = accounts
            .get_opt(&self.config.service_account)
            .await
            .map_err(unavailable)?;
        if account.and_then(|sa| sa.uid()).map(Value::String).as_ref()
            != row.wire_fields["binding"].get("service_account_uid")
        {
            return Ok(None);
        }
        Ok(self
            .current_reservation(row)
            .await?
            .filter(|latest| latest.wire_fields["binding"] == row.wire_fields["binding"]))
    }

    pub(crate) async fn binding_current(&self, row: &Reservation) -> Result<bool> {
        Ok(self
            .current_binding(row)
            .await?
            .is_some_and(|latest| latest.version == row.version))
    }

    pub(crate) async fn route_ready(&self, row: &Reservation) -> Result<bool> {
        let Some(run) = self.run(row).await? else {
            return Ok(false);
        };
        Ok(run.data["status"]["phase"] == "ready"
            && run.data["status"]["observedGeneration"].as_i64() == run.metadata.generation
            && run.data["status"]["podUid"] == row.wire_fields["binding"]["pod_uid"]
            && self.ready_binding(row).await?)
    }

    pub(crate) async fn worker_service_address(
        &self,
        row: &Reservation,
        port: u16,
    ) -> Result<Option<SocketAddr>> {
        let services: Api<KubeService> =
            Api::namespaced(self.kube.clone(), self.worker_namespace(row));
        let service = services
            .get_opt(&row.intent_name())
            .await
            .map_err(unavailable)?;
        Ok(service
            .filter(|service| owned(service, row) && service.metadata.deletion_timestamp.is_none())
            .and_then(|service| service.spec)
            .filter(|spec| {
                spec.ports
                    .as_ref()
                    .is_some_and(|ports| ports.len() == 1 && ports[0].port == i32::from(port))
            })
            .and_then(|spec| spec.cluster_ip)
            .and_then(|ip| ip.parse::<IpAddr>().ok())
            .map(|ip| SocketAddr::new(ip, port)))
    }

    pub(crate) async fn ready_binding(&self, row: &Reservation) -> Result<bool> {
        let Some(uid) = row.wire_fields["binding"]["pod_uid"].as_str() else {
            return Ok(false);
        };
        if !self.pod(row).await?.is_some_and(|pod| {
            pod.uid().as_deref() == Some(uid)
                && pod
                    .status
                    .and_then(|status| status.conditions)
                    .is_some_and(|conditions| {
                        conditions.iter().any(|condition| {
                            condition.type_ == "Ready" && condition.status == "True"
                        })
                    })
        }) {
            return Ok(false);
        }
        let endpoints: Api<Endpoints> =
            Api::namespaced(self.kube.clone(), self.worker_namespace(row));
        let endpoint = endpoints
            .get_opt(&row.intent_name())
            .await
            .map_err(unavailable)?;
        let targets_bound_pod = endpoint
            .and_then(|e| e.subsets)
            .into_iter()
            .flatten()
            .flat_map(|subset| subset.addresses.into_iter().flatten())
            .any(|address| {
                address.target_ref.is_some_and(|target| {
                    target.kind.as_deref() == Some("Pod")
                        && target.name.as_deref() == Some(&row.intent_name())
                        && target.uid.as_deref() == Some(uid)
                })
            });
        Ok(targets_bound_pod && self.binding_current(row).await?)
    }

    async fn status(
        &self,
        run: &DynamicObject,
        phase: &str,
        reason: &str,
        pod_uid: Value,
    ) -> Result<()> {
        let expected = json!({"observedGeneration": run.metadata.generation, "phase": phase,
            "reason": reason, "podUid": pod_uid});
        if expected.as_object().is_some_and(|fields| {
            fields
                .iter()
                .all(|(key, value)| run.data["status"].get(key).unwrap_or(&Value::Null) == value)
        }) {
            return Ok(());
        }
        let mut status = expected;
        status["updatedAt"] = json!(Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true));
        self.runs(run.metadata.namespace.as_deref().ok_or(Failure::UNAVAILABLE)?).patch_status(&run.name_any(), &PatchParams::default(), &Patch::Merge(json!({
            "metadata": {"resourceVersion": run.resource_version().ok_or(Failure::UNAVAILABLE)?}, "status": status
        }))).await.map_err(unavailable)?;
        Ok(())
    }

    async fn cleanup(&self, mut row: Reservation) -> Result<()> {
        self.write_fence(&row, "closed").await?;
        let run = self.run(&row).await?;
        if !row.closed && row.resource.expires_at > Utc::now() {
            row.closed = true;
            row.wire_fields["binding"] = Value::Null;
            let Some(closed) = self
                .store
                .write(row, "revoke_observed")
                .await
                .map_err(unavailable)?
            else {
                return Ok(());
            };
            row = closed;
        }
        if row.resource.session.is_some() && row.intent_uid.is_none() {
            // A scoped intent can land while session deletion is closing an unpinned reservation.
            intent::ensure(self.kube.clone(), &self.config.namespace, &self.store, &row)
                .await
                .map_err(unavailable)?;
        }
        if let Some(run) = &run {
            if run.data["spec"]["active"] == true {
                self.runs(self.worker_namespace(&row)).patch(&run.name_any(), &PatchParams::default(), &Patch::Merge(json!({
                    "metadata": {"resourceVersion": run.resource_version().ok_or(Failure::UNAVAILABLE)?},
                    "spec": {"active": false}
                }))).await.map_err(unavailable)?;
            }
        }
        let mut remaining = false;
        for (group, version, kind, plural) in [
            ("", "v1", "Service", "services"),
            ("", "v1", "Pod", "pods"),
            (
                "networking.k8s.io",
                "v1",
                "NetworkPolicy",
                "networkpolicies",
            ),
        ] {
            let api = self.children(self.worker_namespace(&row), group, version, kind, plural);
            let Some(child) = api.get_opt(&row.intent_name()).await.map_err(unavailable)? else {
                continue;
            };
            if !owned(&child, &row) {
                return Err(Failure::UNAVAILABLE);
            }
            remaining = true;
            // A Pod DELETE only requests termination. Observe its absence in
            // a later scan before withdrawing the per-run network policy.
            if kind == "Pod" && child.metadata.deletion_timestamp.is_some() {
                return Ok(());
            }
            let result = api
                .delete(
                    &child.name_any(),
                    &DeleteParams {
                        preconditions: Some(Preconditions {
                            uid: child.uid(),
                            resource_version: None,
                        }),
                        ..DeleteParams::default()
                    },
                )
                .await;
            if !matches!(
                result,
                Ok(_)
                    | Err(kube::Error::Api(kube::error::ErrorResponse {
                        code: 404,
                        ..
                    }))
            ) {
                return Err(Failure::UNAVAILABLE);
            }
            if kind == "Pod" {
                return Ok(());
            }
        }
        if !remaining && row.cleaned {
            self.retire_session_fence(&row).await?;
        } else if !remaining {
            if let Some(run) = self.run(&row).await? {
                let (phase, reason) = if row.closed {
                    ("terminated", "requested")
                } else {
                    ("expired", "lease_expired")
                };
                self.status(&run, phase, reason, Value::Null).await?;
            }
            row.cleaned = true;
            row.wire_fields["binding"] = Value::Null;
            self.store
                .write(row, "cleanup_completed")
                .await
                .map_err(unavailable)?;
        }
        Ok(())
    }

    async fn reconcile(&self, mut row: Reservation) -> Result<()> {
        self.archive_session_receipt(&row).await?;
        if self.hud_namespace_gone(&row).await? {
            if !row.cleaned {
                self.write_fence(&row, "closed").await?;
                row.closed = true;
                row.cleaned = true;
                row.wire_fields["binding"] = Value::Null;
                self.store
                    .write(row, "cleanup_completed")
                    .await
                    .map_err(unavailable)?;
            } else {
                self.retire_session_fence(&row).await?;
            }
            return Ok(());
        }
        if row.cleaned || self.session_closed_fence(&row).await? {
            // A Kubernetes create already in flight may land after cleanup observed absence.
            return self.cleanup(row).await;
        }
        if row.resource.proxy_id != self.config.proxy_id
            && self.dynamic_assignment(&row).await?.is_none()
        {
            return self.cleanup(row).await;
        }
        if !self.eligible(&row)
            || !self.session_current(&row).await?
            || self
                .profile(&row.resource.spec.runtime_profile, &row.profile_uid)
                .await?
                .is_none()
        {
            // Repair a CR left by an interrupted, unpinned submission as well.
            if !row.active(Utc::now()) {
                intent::ensure(self.kube.clone(), &self.config.namespace, &self.store, &row)
                    .await
                    .map_err(unavailable)?;
            }
            return self.cleanup(row).await;
        }
        if !intent::ensure(self.kube.clone(), &self.config.namespace, &self.store, &row)
            .await
            .map_err(unavailable)?
        {
            let latest = self.load_reconcile(&row).await?;
            if latest.intent_uid.is_some() || !self.eligible(&latest) {
                return self.cleanup(latest).await;
            }
            return Ok(());
        }
        row = self.load_reconcile(&row).await?;
        if !self.current(&row).await? {
            return Ok(());
        }
        let Some(profile) = self
            .profile(&row.resource.spec.runtime_profile, &row.profile_uid)
            .await?
        else {
            return Ok(());
        };
        let port = profile["port"]
            .as_u64()
            .and_then(|port| u16::try_from(port).ok())
            .filter(|port| *port != 0)
            .ok_or(Failure::UNAVAILABLE)?;
        let readiness = profile["readinessPath"].as_str().unwrap_or("/healthz");
        let c = &self.config;
        let proxy_url = if row.resource.proxy_id == c.proxy_id {
            c.proxy_url.clone()
        } else {
            let proxy = self
                .dynamic_assignment(&row)
                .await?
                .ok_or(Failure::UNAVAILABLE)?;
            let name = crate::proxy::name(&proxy)?;
            format!("http://{name}.{}.svc:{}", c.proxy_namespace, c.proxy_port)
        };

        let ingress_image = if crate::renewal::ingress(&row) {
            Some(
                c.renewal
                    .as_ref()
                    .and_then(|cfg| cfg.ingress_image.as_deref())
                    .ok_or(Failure::DENIED)?,
            )
        } else {
            None
        };
        let route_port = if ingress_image.is_some() {
            if port == crate::renewal::INGRESS_PORT {
                return Err(Failure::DENIED);
            }
            crate::renewal::INGRESS_PORT
        } else {
            port
        };
        let mut network_policy = json!({
            "podSelector":{"matchLabels":{(RUN_LABEL):row.resource.id}}, "policyTypes":["Ingress","Egress"],
            "ingress":[{"from":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":c.gateway_namespace}},
                "podSelector":{"matchLabels":{"app":"acp-rust-pilot"}}}],"ports":[{"port":route_port,"protocol":"TCP"}]}],
            "egress":[
                    {"to":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":c.gateway_namespace}},
                        "podSelector":{"matchLabels":{"app":"acp-rust-pilot"}}}],"ports":[{"port":8443,"protocol":"TCP"}]},
                    {"to":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":c.proxy_namespace}},
                        "podSelector":{"matchLabels":{"agent-control-plane.io/instance":row.resource.proxy_id}}}],"ports":[{"port":c.proxy_port,"protocol":"TCP"}]},
                    {"to":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"kube-system"}},
                        "podSelector":{"matchLabels":{"k8s-app":"kube-dns"}}}],"ports":[{"port":53,"protocol":"UDP"},{"port":53,"protocol":"TCP"}]}
                ]
        });
        if row.resource.session.is_some() && !crate::renewal::ingress(&row) {
            // Managed ingress only accepts assignment traffic from the gateway sidecar path.
            // A podSelector without a namespaceSelector selects peers only in
            // this policy's session/profile namespace.
            let local =
                json!({"podSelector":{"matchExpressions":[{"key":RUN_LABEL,"operator":"Exists"}]}});
            network_policy["ingress"]
                .as_array_mut()
                .expect("ingress rules")
                .push(json!({"from":[local],"ports":[{"port":port,"protocol":"TCP"}]}));
            network_policy["egress"]
                .as_array_mut()
                .expect("egress rules")
                .push(json!({"to":[local],"ports":[{"port":port,"protocol":"TCP"}]}));
        }
        self.child(
            &row,
            "networking.k8s.io",
            "v1",
            "NetworkPolicy",
            "networkpolicies",
            network_policy,
        )
        .await?;
        let mut container = json!({
            "name":"agent", "image":profile["image"], "resources":profile["resources"],
            "env":[{"name":"PORT","value":port.to_string()},{"name":"AGENT_RUN_ID","value":row.resource.id},
                {"name":"GUARDRAIL_PROXY_URL","value":proxy_url},
                {"name":"PASSPORT_URL","value":c.passport_url},{"name":"AGENT_ASSERTION_FILE","value":"/run/agent-identity/token"}],
            "ports":[{"containerPort":port}],"readinessProbe":{"httpGet":{"path":readiness,"port":port}},
            "securityContext":{"runAsUser":1000,"allowPrivilegeEscalation":false,"readOnlyRootFilesystem":true,
                "capabilities":{"drop":["ALL"]}},
            "volumeMounts":[{"name":"identity","mountPath":"/run/agent-identity","readOnly":true}]
        });
        let env = container["env"].as_array_mut().expect("worker environment");
        if let Some(prompt) = row.resource.spec.wire_fields["prompt"].as_str() {
            env.push(json!({"name":"AGENT_PROMPT","value":prompt}));
            env.push(json!({"name":"AGENT_TOOLS","value":row.resource.spec.wire_fields["tools"].to_string()}));
        } else {
            env.push(
                json!({"name":"AGENT_RUNTIME_PROFILE","value":row.resource.spec.runtime_profile}),
            );
        }
        for field in ["command", "args"] {
            if let Some(value) = profile.get(field) {
                container[field] = value.clone();
            }
        }
        let mut volumes = vec![
            json!({"name":"identity","projected":{"sources":[{"serviceAccountToken":{
            "path":"token","audience":c.exchange_audience,"expirationSeconds":600}}]}}),
        ];
        mount_workspace(&profile, &mut container, &mut volumes)?;
        if crate::renewal::managed(&row) {
            crate::renewal::mount(
                &row,
                c.renewal
                    .as_ref()
                    .and_then(|cfg| cfg.runtime_secret.as_deref()),
                row.wire_fields["warm_session"] == true,
                &mut container,
                &mut volumes,
            )?;
        }
        let mut containers = vec![container];
        if let Some(image) = ingress_image {
            containers.push(crate::renewal::sidecar(image, port));
        }
        self.child(
            &row,
            "",
            "v1",
            "Pod",
            "pods",
            json!({
                "serviceAccountName":c.service_account, "automountServiceAccountToken":false,
                "securityContext":{"runAsNonRoot":true,"seccompProfile":{"type":"RuntimeDefault"}},
                "containers":containers,"volumes":volumes
            }),
        )
        .await?;
        let Some(pod) = self.pod(&row).await? else {
            return Ok(());
        };
        let uid = pod.uid().ok_or(Failure::UNAVAILABLE)?;
        let accounts: Api<ServiceAccount> =
            Api::namespaced(self.kube.clone(), self.worker_namespace(&row));
        let sa_uid = accounts
            .get(&c.service_account)
            .await
            .map_err(unavailable)?
            .uid()
            .ok_or(Failure::UNAVAILABLE)?;
        if row.wire_fields["binding"]["pod_uid"] != uid
            || row.wire_fields["binding"]["service_account_uid"] != sa_uid
        {
            if !self.current(&row).await? || !self.write_fence(&row, "rebinding").await? {
                return Ok(());
            }
            row.wire_fields["binding"] =
                json!({"pod_uid":uid,"service_account_uid":sa_uid,"grant_id":Uuid::new_v4()});
            row.wire_fields["result"] = Value::Null;
            let Some(bound) = self
                .store
                .write(row, "pod_bound")
                .await
                .map_err(unavailable)?
            else {
                return Ok(());
            };
            row = bound;
        }
        let grant = row.wire_fields["binding"]["grant_id"]
            .as_str()
            .ok_or(Failure::UNAVAILABLE)?;
        if !self.write_fence(&row, grant).await? {
            return Ok(());
        }
        if crate::renewal::managed(&row) {
            self.renew_managed_passport(row.clone(), &pod).await?;
            if ingress_image.is_none() {
                return Ok(());
            }
            let Some(latest) = self.current_binding(&row).await? else {
                return Ok(());
            };
            row = latest;
        }
        if pod
            .metadata
            .labels
            .as_ref()
            .and_then(|labels| labels.get(BOUND_LABEL))
            .map(String::as_str)
            != Some("true")
        {
            if !self.binding_current(&row).await? {
                return Ok(());
            }
            let pods: Api<Pod> = Api::namespaced(self.kube.clone(), self.worker_namespace(&row));
            pods.patch(&pod.name_any(), &PatchParams::default(), &Patch::Merge(json!({
                "metadata":{"resourceVersion":pod.resource_version().ok_or(Failure::UNAVAILABLE)?,
                    "labels":{(BOUND_LABEL):"true"}}
            }))).await.map_err(unavailable)?;
        }
        self.child(
            &row,
            "",
            "v1",
            "Service",
            "services",
            json!({
                "selector":{(RUN_LABEL):row.resource.id, (BOUND_LABEL):"true"}, "ports":[{"port":route_port,"targetPort":route_port}]
            }),
        )
        .await?;
        if let Some(run) = self.run(&row).await? {
            let status = &run.data["status"];
            // Probe once per binding before publishing readiness. The reconciler
            // and the gateway share a Pod network namespace.
            if (status["phase"] != "ready"
                || status["podUid"] != json!(uid)
                || status["observedGeneration"].as_i64() != run.metadata.generation)
                && self.ready_binding(&row).await?
                && let Some(address) = self.worker_service_address(&row, route_port).await?
                && matches!(
                    tokio::time::timeout(
                        Duration::from_millis(500),
                        tokio::net::TcpStream::connect(address)
                    )
                    .await,
                    Ok(Ok(_))
                )
                && self.binding_current(&row).await?
            {
                self.status(&run, "ready", "ready", json!(uid)).await?;
            }
        }
        Ok(())
    }

    async fn load_reconcile(&self, row: &Reservation) -> Result<Reservation> {
        self.store
            .get(&self.config.tenant, &row.resource.key)
            .await
            .map_err(unavailable)?
            .ok_or(Failure::UNAVAILABLE)
    }

    pub(crate) async fn reconcile_all(&self) {
        match self.store.list(&self.config.tenant).await {
            Ok(rows) => {
                for row in rows {
                    let id = row.resource.id;
                    if self.reconcile(row).await.is_err() {
                        eprintln!("pilot reconcile deferred run_id={id}");
                    }
                }
            }
            Err(_) => eprintln!("pilot reservation scan unavailable"),
        }
    }
}

/// Give a worker Pod-local scratch space when its profile asks for it. The root
/// filesystem stays read-only, and a replacement Pod starts with an empty one.
fn mount_workspace(profile: &Value, container: &mut Value, volumes: &mut Vec<Value>) -> Result<()> {
    let Some(workspace) = profile.get("workspace") else {
        return Ok(());
    };
    let size = workspace["sizeLimit"].as_str().ok_or(Failure::INVALID)?;
    volumes.push(json!({"name":"workspace","emptyDir":{"sizeLimit":size}}));
    container["volumeMounts"]
        .as_array_mut()
        .ok_or(Failure::UNAVAILABLE)?
        .push(json!({"name":"workspace","mountPath":"/workspace"}));
    Ok(())
}

fn owned<K: kube::Resource>(object: &K, row: &Reservation) -> bool {
    row.intent_uid.is_some()
        && object.owner_references().iter().any(|owner| {
            Some(&owner.uid) == row.intent_uid.as_ref()
                && owner.kind == "AgentRun"
                && owner.api_version == "agent-control-plane.io/v1alpha1"
                && owner.name == row.intent_name()
                && owner.controller == Some(true)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_is_mounted_only_when_the_profile_declares_one() {
        let original = json!({"volumeMounts":[{"name":"identity"}]});
        let mut container = original.clone();
        let mut volumes = Vec::new();
        mount_workspace(&json!({"port":8080}), &mut container, &mut volumes).unwrap();
        assert_eq!((&container, volumes.len()), (&original, 0));

        let profile = json!({"workspace":{"sizeLimit":"2Gi"}});
        mount_workspace(&profile, &mut container, &mut volumes).unwrap();
        assert_eq!(
            volumes,
            [json!({"name":"workspace","emptyDir":{"sizeLimit":"2Gi"}})]
        );
        assert_eq!(
            container["volumeMounts"][1],
            json!({"name":"workspace","mountPath":"/workspace"})
        );
        // An unbounded volume could fill the node.
        assert!(mount_workspace(&json!({"workspace":{}}), &mut container, &mut volumes).is_err());
    }
}
