pub mod intent;
pub mod store;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use store::{Store, StoreError};
use thiserror::Error;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RunResource {
    pub tenant_id: String,
    pub key: String,
    pub id: Uuid,
    pub expires_at: DateTime<Utc>,
    pub spec: RunSpec,
    pub proxy_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session: Option<SessionScope>,
    #[serde(flatten)]
    pub wire_fields: Value,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RunSpec {
    pub runtime_profile: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_key: Option<String>,
    #[serde(flatten)]
    pub wire_fields: Value,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SessionScope {
    pub uid: String,
    pub namespace: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Reservation {
    pub resource: RunResource,
    pub fingerprint: String,
    pub profile_uid: String,
    pub version: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intent_uid: Option<String>,
    #[serde(default)]
    pub closed: bool,
    #[serde(default)]
    pub cleaned: bool,
    #[serde(flatten)]
    pub wire_fields: Value,
}

impl Reservation {
    pub fn active(&self, now: DateTime<Utc>) -> bool {
        !self.closed && !self.cleaned && self.resource.expires_at > now
    }

    pub fn intent_name(&self) -> String {
        format!("acp-{}", self.resource.id)
    }
}

#[derive(Debug, Error)]
pub enum ReserveError {
    #[error("this key is already reserved for a different specification")]
    Conflict,
    #[error("a competing reservation could not be read")]
    MissingWinner,
    #[error(transparent)]
    Storage(#[from] StoreError),
}

/// Commit an already validated admission candidate before submitting its
/// AgentRun. A race is resolved using a strongly consistent read of the winner.
pub async fn reserve(
    store: &Store,
    candidate: Reservation,
) -> Result<(Reservation, bool), ReserveError> {
    let tenant = candidate.resource.tenant_id.clone();
    let key = candidate.resource.key.clone();
    let fingerprint = candidate.fingerprint.clone();
    if candidate.version != 0
        || candidate.closed
        || candidate.cleaned
        || candidate.intent_uid.is_some()
    {
        return Err(StoreError::InvalidRecord.into());
    }
    if let Some(created) = store.write(candidate, "reserved").await? {
        return Ok((created, true));
    }
    let winner = store
        .get(&tenant, &key)
        .await?
        .ok_or(ReserveError::MissingWinner)?;
    if winner.fingerprint != fingerprint {
        return Err(ReserveError::Conflict);
    }
    Ok((winner, false))
}
