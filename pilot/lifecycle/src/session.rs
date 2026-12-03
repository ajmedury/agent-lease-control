use std::collections::{BTreeMap, BTreeSet};

use acp_pilot_lifecycle::{Reservation, SessionScope};
use chrono::{DateTime, Utc};
use kube::{
    Api, ResourceExt,
    api::{ApiResource, DynamicObject, GroupVersionKind},
};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::{Service, management::Failure};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Sessions {
    pub profiles: BTreeMap<String, String>,
    pub dynamic: Option<crate::hud_placement::Dynamic>,
    #[serde(default)]
    pub namespaces: BTreeSet<String>,
    pub admission: Option<crate::session_write::Admission>,
}

impl Sessions {
    pub(crate) fn valid(&self, authority: &str, tenant: &str, proxy_namespace: &str) -> bool {
        let prefix = format!("{}-", tenant_prefix(tenant));
        !self.profiles.is_empty()
            && self
                .profiles
                .iter()
                .all(|(name, uid)| crate::label(name) && !uid.is_empty())
            && (!self.namespaces.is_empty() || self.dynamic.is_some())
            && self.dynamic.as_ref().is_none_or(|cfg| {
                crate::label(&cfg.controller_account) && crate::label(&cfg.worker_cluster_role)
            })
            && self.namespaces.iter().all(|name| {
                crate::label(name)
                    && name.starts_with(&prefix)
                    && name != authority
                    && name != proxy_namespace
            })
    }
}

fn tenant_prefix(tenant: &str) -> &str {
    tenant.get(..38).unwrap_or(tenant).trim_end_matches('-')
}

pub(crate) fn session_namespace(tenant: &str, uid: &str, profile_uid: &str) -> String {
    let identity = json!([tenant, uid, profile_uid]).to_string();
    let hash = format!("{:x}", Sha256::digest(identity.as_bytes()));
    format!("{}-{}", tenant_prefix(tenant), &hash[..24])
}

impl Service {
    pub(crate) fn sessions_api(&self) -> Api<DynamicObject> {
        let resource = ApiResource::from_gvk_with_plural(
            &GroupVersionKind::gvk("agent-control-plane.io", "v1alpha1", "TenantSession"),
            "tenantsessions",
        );
        Api::namespaced_with(self.kube.clone(), &self.config.namespace, &resource)
    }
    pub(crate) async fn session_scope(
        &self,
        key: &str,
        profile: &str,
        uid: &str,
        deadline: DateTime<Utc>,
    ) -> Result<Option<SessionScope>, Failure> {
        let c = &self.config;
        let Some(sessions) = &c.sessions else {
            return Ok(None);
        };
        if !crate::label(key)
            || sessions
                .profiles
                .get(profile)
                .is_none_or(|allowed| allowed != uid)
        {
            return Ok(None);
        }
        let api = self.sessions_api();
        let Some(session) = api.get_opt(key).await.map_err(|_| Failure::UNAVAILABLE)? else {
            return Ok(None);
        };
        let spec = &session.data["spec"];
        let expires = spec["expiresAt"]
            .as_str()
            .and_then(|v| DateTime::parse_from_rfc3339(v).ok());
        if session.metadata.deletion_timestamp.is_some()
            || spec["tenant"] != c.tenant
            || spec["proxyKey"] != c.proxy_key
            || spec["brokerPolicy"] != c.broker_selector
            || expires.is_none_or(|value| value <= Utc::now() || value < deadline)
            || !spec["profiles"].as_array().is_some_and(|profiles| {
                profiles
                    .iter()
                    .any(|p| p["name"] == profile && p["uid"] == uid)
            })
        {
            return Ok(None);
        }
        let Some(session_uid) = session.uid() else {
            return Ok(None);
        };
        if !self.hud_scope_active(key, &session_uid).await? {
            return Ok(None);
        }
        let namespace = session_namespace(&c.tenant, &session_uid, uid);
        let product =
            sessions.dynamic.is_some() && crate::hud_placement::product_handle(key).is_some();
        Ok(
            (sessions.namespaces.contains(&namespace) || product).then_some(SessionScope {
                uid: session_uid,
                namespace,
            }),
        )
    }

    pub(crate) async fn session_current(&self, row: &Reservation) -> Result<bool, Failure> {
        match (&row.resource.session, &row.resource.spec.session_key) {
            (None, None) => Ok(true),
            (Some(bound), Some(key)) => Ok(self.hud_execution_current(row, bound).await?
                && self
                    .session_scope(
                        key,
                        &row.resource.spec.runtime_profile,
                        &row.profile_uid,
                        row.resource.expires_at,
                    )
                    .await?
                    .is_some_and(|current| {
                        current.uid == bound.uid && current.namespace == bound.namespace
                    })),
            _ => Ok(false),
        }
    }

    pub(crate) fn worker_namespace<'a>(&'a self, row: &'a Reservation) -> &'a str {
        row.resource
            .session
            .as_ref()
            .map_or(&self.config.namespace, |scope| &scope.namespace)
    }

    pub(crate) fn worker_profile_uid(&self, profile: &str, session: bool) -> Option<&str> {
        if session {
            self.config
                .sessions
                .as_ref()?
                .profiles
                .get(profile)
                .map(String::as_str)
        } else {
            if profile == self.config.profile {
                Some(self.config.profile_uid.as_str())
            } else if let Some(uid) = self.config.runtime_profiles.get(profile) {
                Some(uid)
            } else {
                self.config
                    .booking
                    .as_ref()?
                    .crawl
                    .as_ref()?
                    .uid_for(profile)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn namespace_matches_node_and_changes_with_scope() {
        let scope = session_namespace("acme", "session-uid", "profile-uid");
        assert_eq!(scope, "acme-078eee7aad2a9a7a6f6ebdcc");
        assert_ne!(
            scope,
            session_namespace("acme", "other-session", "profile-uid")
        );
        assert_ne!(
            scope,
            session_namespace("acme", "session-uid", "other-profile")
        );
        assert_ne!(
            scope,
            session_namespace("other", "session-uid", "profile-uid")
        );
    }
}
