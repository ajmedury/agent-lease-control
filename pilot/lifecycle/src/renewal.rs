//! Managed Runtime passport issuance and optional per-Pod ingress credentials.
use std::{collections::BTreeMap, path::PathBuf};

use acp_pilot_lifecycle::Reservation;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use chrono::Utc;
use k8s_openapi::{
    ByteString,
    api::{
        authentication::v1::TokenRequest,
        core::v1::{Pod, Secret, ServiceAccount},
    },
    apimachinery::pkg::apis::meta::v1::OwnerReference,
};
use kube::{
    Api, ResourceExt,
    api::{DeleteParams, Patch, PatchParams, PostParams, Preconditions},
};
use ring::{
    rand::{SecureRandom, SystemRandom},
    signature::{RSA_PKCS1_SHA256, RsaKeyPair},
};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{Service, management::Failure};

type Result<T> = std::result::Result<T, Failure>;
// Allow 60 s each for kubelet sync and Secret cache propagation, plus 30 s
// for reconciliation, TokenRequest, TokenReview and the conditional write.
pub(crate) const DELIVERY_LEAD_SECONDS: i64 = 150;

const VOLUME: &str = "managed-passport";
const EXPIRY: &str = "agent-control-plane.io/passport-exp";
pub(crate) const INGRESS_PORT: u16 = 18443;
const INGRESS_KEY: &str = "ingress-key";
const GRANT: &str = "agent-control-plane.io/passport-grant";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    #[serde(default)]
    pub(crate) warm_sessions: bool,
    pub key_file: PathBuf,
    pub issuer: String,
    pub kid: String,
    pub ttl_seconds: i64,
    pub ingress_image: Option<String>,
    pub runtime_secret: Option<String>,
    pub renew_before_seconds: i64,
}

impl Config {
    pub(crate) fn valid(&self) -> bool {
        (!self.warm_sessions || self.ingress_image.is_some())
            && self.issuer.starts_with("https://")
            && self.issuer.len() <= 2048
            && !self.kid.is_empty()
            && self.kid.len() <= 128
            && (DELIVERY_LEAD_SECONDS + 1..=300).contains(&self.ttl_seconds)
            && (DELIVERY_LEAD_SECONDS..self.ttl_seconds).contains(&self.renew_before_seconds)
    }
}

fn unavailable<T>(_: T) -> Failure {
    Failure::UNAVAILABLE
}

pub(crate) fn managed(row: &Reservation) -> bool {
    row.wire_fields["managed_passport"] == true
}

pub(crate) fn ingress(row: &Reservation) -> bool {
    managed(row) && row.wire_fields["managed_ingress"] == true
}

pub(crate) fn sidecar(image: &str, port: u16) -> Value {
    json!({
        "name":"managed-ingress","image":image,"command":["python","/app/managed_sidecar.py",port.to_string()],
        "imagePullPolicy":"Never",
        "ports":[{"containerPort":INGRESS_PORT}],
        "readinessProbe":{"tcpSocket":{"port":INGRESS_PORT},"periodSeconds":1},
        "securityContext":{"runAsUser":1000,"allowPrivilegeEscalation":false,"readOnlyRootFilesystem":true,
            "capabilities":{"drop":["ALL"]}},
        "volumeMounts":[{"name":"managed-ingress","mountPath":"/run/worker-ingress","readOnly":true}]
    })
}

pub(crate) fn mount(
    row: &Reservation,
    runtime_secret: Option<&str>,
    warm: bool,
    container: &mut Value,
    volumes: &mut Vec<Value>,
) -> Result<()> {
    let name = format!(
        "{}-passport-{}",
        row.intent_name(),
        &Uuid::new_v4().simple().to_string()[..12]
    );
    // Each Pod manifest gets its own name. A replacement cannot mount its predecessor's Secret.
    volumes.push(
        json!({"name":VOLUME,"secret":{"secretName":name,"optional":true,
        "items":[{"key":"passport","path":"passport"}]}}),
    );
    if warm {
        // The Pod-specific key and scope are projected apart from the passport so
        // scheduling before assignment does not block passport delivery.
        volumes.push(json!({"name":"warm-scope","secret":{"secretName":name,"optional":true,
            "items":[{"key":"semantic.key","path":"key"},{"key":"semantic.scope","path":"scope.json"}]}}));
        let mounts = container["volumeMounts"]
            .as_array_mut()
            .ok_or(Failure::UNAVAILABLE)?;
        mounts.push(json!({"name":"warm-scope","mountPath":"/run/hud-semantic","readOnly":true}));
        let env = container["env"]
            .as_array_mut()
            .ok_or(Failure::UNAVAILABLE)?;
        env.push(
            json!({"name":"MEETING_HUD_SEMANTIC_SIGNING_KEY_FILE","value":"/run/hud-semantic/key"}),
        );
        env.push(json!({"name":"MEETING_HUD_SEMANTIC_SCOPE_FILE","value":"/run/hud-semantic/scope.json"}));
    }
    if ingress(row)
        && let Some(name) = runtime_secret
    {
        let mut items = vec![json!({"key":"broker.crt","path":"broker.crt"})];
        if row.wire_fields.get("hud_execution").is_none() {
            items.push(json!({"key":"assignment.key","path":"assignment.key"}));
        }
        volumes.push(
            json!({"name":"runtime-configuration","secret":{"secretName":name,"items":items}}),
        );
        container["volumeMounts"].as_array_mut().ok_or(Failure::UNAVAILABLE)?.push(
            json!({"name":"runtime-configuration","mountPath":"/run/meeting-hud","readOnly":true})
        );
    }
    if ingress(row) {
        volumes.push(
            json!({"name":"managed-ingress","secret":{"secretName":name,"optional":true,
            "items":[{"key":INGRESS_KEY,"path":"key"}]}}),
        );
    }
    container["env"]
        .as_array_mut()
        .ok_or(Failure::UNAVAILABLE)?
        .push(json!({"name":"AGENT_PASSPORT_FILE","value":"/run/agent-passport/passport"}));
    container["volumeMounts"]
        .as_array_mut()
        .ok_or(Failure::UNAVAILABLE)?
        .push(json!({"name":VOLUME,"mountPath":"/run/agent-passport","readOnly":true}));
    Ok(())
}

fn secret_name(row: &Reservation, pod: &Pod) -> Option<String> {
    let volume = pod
        .spec
        .as_ref()?
        .volumes
        .as_ref()?
        .iter()
        .find(|volume| volume.name == VOLUME)?;
    let name = volume.secret.as_ref()?.secret_name.as_ref()?;
    let prefix = format!("{}-passport-", row.intent_name());
    let suffix = name.strip_prefix(&prefix)?;
    (suffix.len() == 12 && suffix.bytes().all(|b| b.is_ascii_hexdigit())).then(|| name.clone())
}

fn expiry(now: i64, ttl: i64, source: i64, run: i64, proxy: i64) -> Option<i64> {
    let exp = source.min(now + ttl).min(run).min(proxy);
    (exp - now > DELIVERY_LEAD_SECONDS).then_some(exp)
}

fn needs_renewal(now: i64, before: i64, limit: i64, stored: i64) -> bool {
    stored <= now || (stored < limit && stored <= now + before) || stored > limit
}

fn sign(key: &RsaKeyPair, kid: &str, claims: &Value) -> Result<String> {
    let header = json!({"alg":"RS256","typ":"agent-passport+jwt","kid":kid});
    let input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let mut signature = vec![0; key.public().modulus_len()];
    key.sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        input.as_bytes(),
        &mut signature,
    )
    .map_err(unavailable)?;
    Ok(format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature)))
}

fn ingress_key(secret: &Secret) -> Option<&[u8]> {
    secret
        .data
        .as_ref()?
        .get(INGRESS_KEY)
        .map(|value| value.0.as_slice())
        .filter(|key| key.len() == 32)
}

impl Service {
    pub(crate) async fn managed_route(&self, row: &Reservation) -> Result<Value> {
        if !ingress(row)
            || self
                .config
                .renewal
                .as_ref()
                .and_then(|cfg| cfg.ingress_image.as_ref())
                .is_none()
            || !self.route_ready(row).await?
        {
            return Err(Failure::MISSING);
        }
        let pod = self.pod(row).await?.ok_or(Failure::MISSING)?;
        let uid = pod.uid().ok_or(Failure::MISSING)?;
        let binding = &row.wire_fields["binding"];
        let grant = binding["grant_id"].as_str().ok_or(Failure::MISSING)?;
        let name = secret_name(row, &pod).ok_or(Failure::MISSING)?;
        let secrets: Api<Secret> = Api::namespaced(self.kube.clone(), self.worker_namespace(row));
        let secret = secrets
            .get_opt(&name)
            .await
            .map_err(unavailable)?
            .ok_or(Failure::MISSING)?;
        let address = pod
            .status
            .as_ref()
            .and_then(|status| status.pod_ip.as_deref())
            .and_then(|ip| ip.parse::<std::net::IpAddr>().ok())
            .ok_or(Failure::MISSING)?;
        let owners = secret.owner_references();
        if binding["pod_uid"] != uid
            || owners.len() != 1
            || owners[0].uid != uid
            || owners[0].name != pod.name_any()
            || owners[0].kind != "Pod"
            || !secret
                .annotations()
                .get(GRANT)
                .is_some_and(|value| value == grant)
        {
            return Err(Failure::MISSING);
        }
        let key = ingress_key(&secret).ok_or(Failure::MISSING)?;
        if self.current_binding(row).await?.is_none() {
            return Err(Failure::MISSING);
        }
        Ok(
            json!({"managed":true,"address":address.to_string(),"port":INGRESS_PORT,
            "pod_uid":uid,"grant_id":grant,"key":STANDARD.encode(key)}),
        )
    }

    pub(crate) async fn hud_passport_projected(
        &self,
        row: &Reservation,
        pod: &Pod,
        scope: &Value,
    ) -> Result<bool> {
        let Some(name) = secret_name(row, pod) else {
            return Ok(false);
        };
        let secrets: Api<Secret> = Api::namespaced(self.kube.clone(), self.worker_namespace(row));
        let Some(secret) = secrets.get_opt(&name).await.map_err(unavailable)? else {
            return Ok(false);
        };
        let Some(data) = secret.data.as_ref() else {
            return Ok(false);
        };
        let mut projected = scope.clone();
        let fields = projected.as_object_mut().ok_or(Failure::UNAVAILABLE)?;
        fields.remove("model_alias");
        fields.remove("live_work");
        Ok(secret.owner_references().len() == 1
            && secret.owner_references()[0].kind == "Pod"
            && Some(secret.owner_references()[0].uid.as_str()) == pod.uid().as_deref()
            && secret.annotations().get(GRANT).map(String::as_str)
                == row.wire_fields["binding"]["grant_id"].as_str()
            && secret
                .annotations()
                .get(EXPIRY)
                .and_then(|exp| exp.parse::<i64>().ok())
                .is_some_and(|exp| exp > Utc::now().timestamp())
            && data.contains_key("passport")
            && data.contains_key("semantic.key")
            && ingress_key(&secret).is_some()
            && data
                .get("semantic.scope")
                .and_then(|doc| serde_json::from_slice::<Value>(&doc.0).ok())
                == Some(projected))
    }

    pub(crate) async fn renew_managed_passport(&self, row: Reservation, pod: &Pod) -> Result<()> {
        let cfg = self.config.renewal.as_ref().ok_or(Failure::DENIED)?;
        let key = self.renewal_key.as_ref().ok_or(Failure::DENIED)?;
        if row.resource.proxy_id != self.config.proxy_id || !self.binding_current(&row).await? {
            return Err(Failure::DENIED);
        }
        let uid = pod.uid().ok_or(Failure::DENIED)?;
        let binding = &row.wire_fields["binding"];
        if binding["pod_uid"] != uid {
            return Err(Failure::DENIED);
        }
        let grant = binding["grant_id"].as_str().ok_or(Failure::DENIED)?;
        let namespace = self.worker_namespace(&row);
        let name = secret_name(&row, pod).ok_or(Failure::DENIED)?;
        let owner = OwnerReference {
            api_version: "v1".into(),
            kind: "Pod".into(),
            name: pod.name_any(),
            uid: uid.clone(),
            controller: Some(true),
            block_owner_deletion: None,
        };
        let secrets: Api<Secret> = Api::namespaced(self.kube.clone(), namespace);
        let secret = secrets.get_opt(&name).await.map_err(unavailable)?;
        if let Some(secret) = &secret {
            if secret.owner_references() != [owner.clone()] {
                return Err(Failure::DENIED);
            }
            if row.wire_fields["warm_session"] == true
                && cfg.warm_sessions
                && let Some(psk) = ingress_key(secret)
            {
                let mut document = self.warm_worker_scope(grant).await?.unwrap_or(Value::Null);
                if let Some(fields) = document.as_object_mut() {
                    fields.remove("model_alias");
                    fields.remove("live_work");
                }
                let scope = serde_json::to_vec(&document).map_err(unavailable)?;
                let key = crate::warm::signing_key(&psk);
                if secret
                    .data
                    .as_ref()
                    .and_then(|m| m.get("semantic.scope"))
                    .map(|b| b.0.as_slice())
                    != Some(scope.as_slice())
                    || secret
                        .data
                        .as_ref()
                        .and_then(|m| m.get("semantic.key"))
                        .map(|b| b.0.as_slice())
                        != Some(key.as_bytes())
                {
                    secrets.patch(&name,&PatchParams::default(), &Patch::Merge(json!({
                        "metadata":{"resourceVersion":secret.metadata.resource_version},
                        "data":{"semantic.scope":STANDARD.encode(&scope),"semantic.key":STANDARD.encode(key.as_bytes())}
                    }))).await.map_err(unavailable)?;
                    return Ok(());
                }
            }
            let stored = secret
                .annotations()
                .get(EXPIRY)
                .and_then(|exp| exp.parse().ok())
                .unwrap_or(0);
            let limit = row
                .resource
                .expires_at
                .min(self.config.proxy_deadline)
                .timestamp();
            if secret
                .annotations()
                .get(GRANT)
                .is_some_and(|value| value == grant)
                && secret
                    .data
                    .as_ref()
                    .is_some_and(|data| data.contains_key("passport"))
                && (!ingress(&row) || ingress_key(secret).is_some())
                && !needs_renewal(
                    Utc::now().timestamp(),
                    cfg.renew_before_seconds,
                    limit,
                    stored,
                )
            {
                return Ok(());
            }
        }

        let accounts: Api<ServiceAccount> = Api::namespaced(self.kube.clone(), namespace);
        let request = json!({"apiVersion":"authentication.k8s.io/v1","kind":"TokenRequest","spec":{
            "audiences":[self.config.exchange_audience], "expirationSeconds":600,
            "boundObjectRef":{"apiVersion":"v1","kind":"Pod","name":pod.name_any(),"uid":uid}
        }});
        let reply: TokenRequest = accounts
            .create_subresource(
                "token",
                &self.config.service_account,
                &PostParams::default(),
                serde_json::to_vec(&request).map_err(unavailable)?,
            )
            .await
            .map_err(unavailable)?;
        let source = reply.status.ok_or(Failure::DENIED)?;
        let reviewed = self.review(&row, &source.token).await?;
        let Some(mut latest) = self.current_binding(&row).await? else {
            return Err(Failure::DENIED);
        };
        let now = Utc::now().timestamp();
        let Some(exp) = expiry(
            now,
            cfg.ttl_seconds,
            reviewed.min(source.expiration_timestamp.0.timestamp()),
            latest.resource.expires_at.timestamp(),
            self.config.proxy_deadline.timestamp(),
        ) else {
            return Err(Failure::DENIED);
        };
        let jti = Uuid::new_v4();
        let claims = json!({"iss":cfg.issuer,"aud":self.config.audience,
            "sub":format!("{}/{}",latest.resource.tenant_id,latest.resource.key),
            "cluster_id":self.config.cluster_id,"namespace":namespace,
            "service_account_uid":binding["service_account_uid"],"pod_uid":uid,
            "run_id":latest.resource.id,"grant_id":grant,"exp":exp,"iat":now,"jti":jti});
        let passport = sign(key, &cfg.kid, &claims)?;
        latest.wire_fields["requestId"] = json!(Uuid::new_v4());
        latest.wire_fields["caller"] = json!(uid);
        latest.wire_fields["jti"] = json!(jti);
        let Some(issued) = self
            .store
            .write(latest, "passport_issued")
            .await
            .map_err(unavailable)?
        else {
            return Err(Failure::DENIED);
        };
        if self.current_binding(&issued).await?.is_none() || exp <= Utc::now().timestamp() {
            return Err(Failure::DENIED);
        }
        let mut targets = BTreeMap::from([("passport".into(), ByteString(passport.into_bytes()))]);
        if ingress(&row) {
            let key = match secret.as_ref().and_then(ingress_key) {
                Some(key) => key.to_vec(),
                None => {
                    let mut key = vec![0; 32];
                    SystemRandom::new().fill(&mut key).map_err(unavailable)?;
                    key
                }
            };
            targets.insert(INGRESS_KEY.into(), ByteString(key));
        }
        let annotations = BTreeMap::from([
            (EXPIRY.to_owned(), exp.to_string()),
            (GRANT.to_owned(), grant.to_owned()),
        ]);
        let written = match secret {
            Some(old) => secrets.patch(&name, &PatchParams::default(), &Patch::Merge(json!({
                "metadata":{"resourceVersion":old.resource_version().ok_or(Failure::DENIED)?,"annotations":annotations},
                "data":targets
            }))).await.map_err(unavailable)?,
            None => secrets.create(&PostParams::default(), &Secret {
                metadata: kube::api::ObjectMeta {
                    name: Some(name.clone()), annotations: Some(annotations),
                    owner_references: Some(vec![owner]), ..Default::default()
                },
                data: Some(targets), ..Default::default()
            }).await.map_err(unavailable)?,
        };
        if !matches!(self.current_binding(&issued).await, Ok(Some(_))) {
            // Do not delete a newer renewal that won after this write.
            secrets
                .delete(
                    &name,
                    &DeleteParams {
                        preconditions: Some(Preconditions {
                            uid: Some(written.uid().ok_or(Failure::UNAVAILABLE)?),
                            resource_version: Some(
                                written.resource_version().ok_or(Failure::UNAVAILABLE)?,
                            ),
                        }),
                        ..Default::default()
                    },
                )
                .await
                .map_err(unavailable)?;
            return Err(Failure::DENIED);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renewal_obeys_all_deadlines_and_refresh_window() {
        assert_eq!(expiry(100, 180, 270, 290, 300), Some(270));
        assert_eq!(expiry(100, 180, 300, 260, 290), Some(260));
        assert_eq!(expiry(100, 180, 300, 290, 251), Some(251));
        for (ttl, source, run, proxy) in [
            (150, 300, 300, 300),
            (180, 250, 300, 300),
            (180, 300, 250, 300),
            (180, 300, 300, 250),
        ] {
            assert_eq!(expiry(100, ttl, source, run, proxy), None);
        }
        assert!(needs_renewal(100, 150, 300, 250));
        assert!(!needs_renewal(100, 150, 300, 251));
        assert!(!needs_renewal(100, 150, 240, 240));
        assert!(needs_renewal(100, 150, 240, 241));
    }

    #[test]
    fn configuration_requires_projection_budget() {
        let mut cfg = Config {
            warm_sessions: false,
            key_file: PathBuf::from("fixture.der"),
            issuer: "https://fixture.test".into(),
            kid: "fixture".into(),
            ttl_seconds: 180,
            ingress_image: None,
            runtime_secret: None,
            renew_before_seconds: 149,
        };
        assert!(!cfg.valid());
        cfg.renew_before_seconds = 150;
        assert!(cfg.valid());
        cfg.ttl_seconds = 150;
        assert!(!cfg.valid());
        cfg.ttl_seconds = 151;
        assert!(cfg.valid());
    }
}
