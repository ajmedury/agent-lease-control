use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::Utc;
use hmac::{Hmac, KeyInit, Mac};
use kube::{
    Api, ResourceExt,
    api::{ApiResource, DeleteParams, DynamicObject, GroupVersionKind, PostParams, Preconditions},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::PathBuf;

use crate::{Service, catalog::proxy_active, management::Failure};
type Result<T> = std::result::Result<T, Failure>;
pub(crate) const INSTANCE: &str = "agent-control-plane.io/instance";
const PROXY: &str = "agent-control-plane.io/dynamic-proxy";

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Template {
    image: String,
    #[serde(default)]
    command: Vec<String>,
    #[serde(default)]
    args: Vec<String>,
    broker_key_file: PathBuf,
}

fn unavailable<T>(_: T) -> Failure {
    Failure::UNAVAILABLE
}

pub(crate) fn name(row: &Value) -> Result<String> {
    let id = row["id"]
        .as_str()
        .and_then(|value| value.parse::<uuid::Uuid>().ok())
        .ok_or(Failure::UNAVAILABLE)?;
    Ok(format!("acp-proxy-{id}"))
}

impl Service {
    fn proxy_api(&self, group: &str, kind: &str, plural: &str) -> Api<DynamicObject> {
        Api::namespaced_with(
            self.kube.clone(),
            &self.config.proxy_namespace,
            &ApiResource::from_gvk_with_plural(&GroupVersionKind::gvk(group, "v1", kind), plural),
        )
    }

    pub(crate) async fn proxy_for_id(&self, id: &str) -> Result<Option<Value>> {
        Ok(self
            .store
            .catalog_list(&self.config.tenant, "proxy#")
            .await
            .map_err(unavailable)?
            .into_iter()
            .find(|row| row["id"] == id))
    }

    pub(crate) async fn proxy_ready(&self, row: &Value) -> Result<bool> {
        if !proxy_active(row) {
            return Ok(false);
        }
        let name = name(row)?;
        let pods = self.proxy_api("", "Pod", "pods");
        let Some(pod) = pods.get_opt(&name).await.map_err(unavailable)? else {
            return Ok(false);
        };
        if pod.metadata.deletion_timestamp.is_some() || !owns(&pod, row) {
            return Ok(false);
        }
        let pod_uid = pod.uid().ok_or(Failure::UNAVAILABLE)?;
        let endpoints = self.proxy_api("", "Endpoints", "endpoints");
        let assigned = endpoints.get_opt(&name).await.map_err(unavailable)?;
        let ready = assigned.is_some_and(|ep| {
            ep.data["subsets"]
                .as_array()
                .into_iter()
                .flatten()
                .flat_map(|subset| subset["addresses"].as_array().into_iter().flatten())
                .any(|address| address["targetRef"]["uid"] == pod_uid)
        });
        if !ready {
            return Ok(false);
        }
        let key = row["key"].as_str().ok_or(Failure::UNAVAILABLE)?;
        Ok(self
            .store
            .catalog_get(&self.config.tenant, &format!("proxy#{key}"))
            .await
            .map_err(unavailable)?
            .is_some_and(|current| current["id"] == row["id"] && proxy_active(&current)))
    }

    async fn reconcile_proxy(&self, key: &str, row: Value, template: &Template) -> Result<()> {
        let (image, digest) = template
            .image
            .rsplit_once("@sha256:")
            .ok_or(Failure::UNAVAILABLE)?;
        if image.is_empty()
            || digest.len() != 64
            || !digest
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        {
            return Err(Failure::UNAVAILABLE);
        }
        let name = name(&row)?;
        let namespace = &self.config.proxy_namespace;
        let tenant = &self.config.tenant;
        let port = self.config.proxy_port;
        let groups = [
            ("", "Service", "services"),
            ("", "Pod", "pods"),
            ("networking.k8s.io", "NetworkPolicy", "networkpolicies"),
            ("", "Secret", "secrets"),
        ];
        let mut updated = row.clone();
        if !proxy_active(&row) {
            let mut awaiting_removal = false;
            for (group, kind, plural) in groups {
                let api = self.proxy_api(group, kind, plural);
                let Some(object) = api.get_opt(&name).await.map_err(unavailable)? else {
                    continue;
                };
                awaiting_removal = true;
                if !owns(&object, &row) {
                    return Err(Failure::UNAVAILABLE);
                }
                if object.metadata.deletion_timestamp.is_none() {
                    let uid = object.uid().ok_or(Failure::UNAVAILABLE)?;
                    match api
                        .delete(
                            &name,
                            &DeleteParams {
                                preconditions: Some(Preconditions {
                                    uid: Some(uid),
                                    resource_version: None,
                                }),
                                ..Default::default()
                            },
                        )
                        .await
                    {
                        Ok(_) => (),
                        Err(kube::Error::Api(error)) if error.code == 404 => (),
                        Err(_) => return Err(Failure::UNAVAILABLE),
                    }
                }
                // Retain the network policy and credentials until the Pod is gone.
                if kind == "Pod" {
                    return Ok(());
                }
            }
            if awaiting_removal {
                return Ok(());
            }
            let expired = row["desired"] == "active" || row["desired"] == "expired";
            updated["status"] = json!(if expired { "expired" } else { "terminated" });
            updated["desired"] = updated["status"].clone();
            updated["reason"] = json!(if expired {
                "lease_expired"
            } else {
                "requested"
            });
            updated["endpoint"] = Value::Null;
        } else {
            let material = std::fs::read(&template.broker_key_file).map_err(unavailable)?;
            if material.len() < 32 {
                return Err(Failure::UNAVAILABLE);
            }
            let subject = format!(
                "lifecycle.{tenant}.{}",
                row["id"].as_str().ok_or(Failure::UNAVAILABLE)?
            );
            let mut mac = <Hmac<sha2_new::Sha256> as KeyInit>::new_from_slice(&material)
                .map_err(unavailable)?;
            mac.update(subject.as_bytes());
            let token = format!(
                "{subject}.{}",
                URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
            );
            let selector = json!({(INSTANCE):row["id"],(PROXY):"true"});
            let objects = [
                (
                    "networking.k8s.io",
                    "NetworkPolicy",
                    "networkpolicies",
                    json!({"spec":{
                        "podSelector":{"matchLabels":selector},"policyTypes":["Ingress","Egress"],
                        "ingress":[{"from":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":self.config.namespace}},
                            "podSelector":{"matchExpressions":[{"key":"agent-control-plane.io/run","operator":"Exists"}]}}],
                            "ports":[{"port":port,"protocol":"TCP"}]}],
                        "egress":[{"to":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":self.config.gateway_namespace}},
                            "podSelector":{"matchLabels":{"app":"acp-rust-pilot"}}}],"ports":[{"port":8443,"protocol":"TCP"}]},
                            {"to":[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"kube-system"}},
                            "podSelector":{"matchLabels":{"k8s-app":"kube-dns"}}}],"ports":[{"port":53,"protocol":"TCP"},{"port":53,"protocol":"UDP"}]}]
                    }}),
                ),
                (
                    "",
                    "Secret",
                    "secrets",
                    json!({"stringData":{"token":token}}),
                ),
                (
                    "",
                    "Pod",
                    "pods",
                    json!({"spec":{"automountServiceAccountToken":false,
                        "securityContext":{"runAsNonRoot":true,"seccompProfile":{"type":"RuntimeDefault"}},
                        "containers":[{"name":"proxy","image":template.image,"command":template.command,"args":template.args,
                       "resources":{"requests":{"cpu":"25m","memory":"32Mi"},"limits":{"cpu":"500m","memory":"256Mi"}},
                           "ports":[{"containerPort":port}],"readinessProbe":{"tcpSocket":{"port":port}},
                           "securityContext":{"runAsUser":1000,"allowPrivilegeEscalation":false,"readOnlyRootFilesystem":true,"capabilities":{"drop":["ALL"]}},
                           "env":[{"name":"PORT","value":port.to_string()},{"name":"PROXY_ID","value":row["id"]},
                              {"name":"BROKER_TOKEN_FILE","value":"/run/broker/token"},{"name":"PASSPORT_URL","value":self.config.passport_url}],
                           "volumeMounts":[{"name":"broker","mountPath":"/run/broker","readOnly":true}]}],
                        "volumes":[{"name":"broker","secret":{"secretName":name}}]
                    }}),
                ),
                (
                    "",
                    "Service",
                    "services",
                    json!({"spec":{"selector":selector,"ports":[{"port":port,"targetPort":port}]}}),
                ),
            ];
            for (group, kind, plural, mut data) in objects {
                let current = self
                    .store
                    .catalog_get(tenant, key)
                    .await
                    .map_err(unavailable)?;
                if current.as_ref() != Some(&row) || !proxy_active(&row) {
                    return Ok(());
                }
                let api = self.proxy_api(group, kind, plural);
                if let Some(existing) = api.get_opt(&name).await.map_err(unavailable)? {
                    if !owns(&existing, &row) {
                        return Err(Failure::UNAVAILABLE);
                    }
                    continue;
                }
                data["apiVersion"] = json!(if group.is_empty() {
                    "v1".into()
                } else {
                    format!("{group}/v1")
                });
                data["kind"] = json!(kind);
                data["metadata"] = json!({"name":name,"namespace":namespace,"labels":selector});
                match api
                    .create(
                        &PostParams::default(),
                        &serde_json::from_value(data).map_err(unavailable)?,
                    )
                    .await
                {
                    Ok(_) => (),
                    Err(kube::Error::Api(error)) if error.code == 409 => return Ok(()),
                    Err(_) => return Err(Failure::UNAVAILABLE),
                }
            }
            let ready = self.proxy_ready(&row).await?;
            updated["status"] = json!(if ready { "ready" } else { "pending" });
            updated["reason"] = updated["status"].clone();
            updated["endpoint"] = if ready {
                json!(format!("http://{name}.{namespace}.svc:{port}"))
            } else {
                Value::Null
            };
        }
        if updated != row {
            updated["updated_at"] = json!(Utc::now());
            self.store
                .catalog_commit(tenant, key, Some(&row), &updated, None)
                .await
                .map_err(unavailable)?;
        }
        Ok(())
    }

    pub(crate) async fn reconcile_proxies(&self) {
        let Some(template) = &self.config.dynamic_proxy else {
            return;
        };
        if let Ok(rows) = self.store.catalog_list(&self.config.tenant, "proxy#").await {
            for row in rows {
                let Some(key) = row["key"].as_str() else {
                    continue;
                };
                if self
                    .reconcile_proxy(&format!("proxy#{key}"), row.clone(), template)
                    .await
                    .is_err()
                {
                    eprintln!("pilot proxy reconciliation deferred key={key}");
                }
            }
        }
    }
}

fn owns(object: &DynamicObject, row: &Value) -> bool {
    object
        .metadata
        .labels
        .as_ref()
        .and_then(|labels| labels.get(INSTANCE))
        .map(String::as_str)
        == row["id"].as_str()
}
