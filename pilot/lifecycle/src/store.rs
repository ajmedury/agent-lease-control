use std::time::Duration;

use aws_sdk_dynamodb::Client;
use aws_sdk_dynamodb::config::{BehaviorVersion, Credentials, Region};
use aws_sdk_dynamodb::types::{
    AttributeDefinition, AttributeValue, BillingMode, ConditionCheck, Get, KeySchemaElement,
    KeyType, Put, ScalarAttributeType, TransactGetItem, TransactWriteItem, Update,
};
use chrono::Utc;
use serde_json::json;
use thiserror::Error;
use uuid::Uuid;

use crate::Reservation;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("a local DynamoDB endpoint and table are required")]
    InvalidConfiguration,
    #[error("DynamoDB operation failed")]
    Backend(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("DynamoDB pilot store identity changed or is unavailable")]
    IdentityMismatch,
    #[error("invalid DynamoDB reservation record")]
    InvalidRecord,
    #[error("cannot encode reservation")]
    Encode(#[from] serde_json::Error),
}

pub struct Store {
    client: Client,
    table: String,
    identity: String,
}

impl Store {
    pub fn local(endpoint: &str, table: String, identity: Uuid) -> Result<Self, StoreError> {
        if !(endpoint.starts_with("http://") || endpoint.starts_with("https://"))
            || !(3..=255).contains(&table.len())
            || !table
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
        {
            return Err(StoreError::InvalidConfiguration);
        }
        let config = aws_sdk_dynamodb::Config::builder()
            .behavior_version(BehaviorVersion::latest())
            .endpoint_url(endpoint)
            .region(Region::new("us-east-1"))
            .credentials_provider(Credentials::new(
                "local",
                "local",
                None,
                None,
                "DynamoDB Local",
            ))
            .timeout_config(
                aws_sdk_dynamodb::config::timeout::TimeoutConfig::builder()
                    .operation_timeout(Duration::from_secs(5))
                    .build(),
            )
            .build();
        Ok(Self {
            client: Client::from_conf(config),
            table,
            identity: identity.to_string(),
        })
    }

    /// Bootstrap only a new disposable table, or read an already initialized ID.
    /// An existing table without metadata requires operator investigation.
    pub async fn bootstrap(endpoint: &str, table: String) -> Result<Uuid, StoreError> {
        let identity = Uuid::new_v4();
        let store = Self::local(endpoint, table, identity)?;
        let mut create = store
            .client
            .create_table()
            .table_name(&store.table)
            .billing_mode(BillingMode::PayPerRequest);
        for (name, kind) in [("tenant", KeyType::Hash), ("sort", KeyType::Range)] {
            create = create
                .key_schema(
                    KeySchemaElement::builder()
                        .attribute_name(name)
                        .key_type(kind)
                        .build()
                        .map_err(backend)?,
                )
                .attribute_definitions(
                    AttributeDefinition::builder()
                        .attribute_name(name)
                        .attribute_type(ScalarAttributeType::S)
                        .build()
                        .map_err(backend)?,
                );
        }
        match create.send().await {
            Ok(_) => {
                let mut item = identity_key();
                item.insert("identity".into(), string(identity.to_string()));
                store
                    .client
                    .put_item()
                    .table_name(&store.table)
                    .set_item(Some(item))
                    .condition_expression("attribute_not_exists(sort)")
                    .send()
                    .await
                    .map_err(backend)?;
                Ok(identity)
            }
            Err(error)
                if error
                    .as_service_error()
                    .is_some_and(|e| e.is_resource_in_use_exception()) =>
            {
                let item = store
                    .client
                    .get_item()
                    .table_name(&store.table)
                    .set_key(Some(identity_key()))
                    .consistent_read(true)
                    .send()
                    .await
                    .map_err(backend)?;
                item.item()
                    .and_then(|v| v.get("identity"))
                    .and_then(|v| v.as_s().ok())
                    .and_then(|v| Uuid::parse_str(v).ok())
                    .ok_or(StoreError::IdentityMismatch)
            }
            Err(error) => Err(backend(error)),
        }
    }

    pub async fn audit(
        &self,
        tenant: &str,
        id: Uuid,
    ) -> Result<Vec<serde_json::Value>, StoreError> {
        self.verify_native_tenant(tenant).await?;
        let mut entries = Vec::new();
        let mut cursor = None;
        loop {
            let page = self
                .client
                .query()
                .table_name(&self.table)
                .consistent_read(true)
                .key_condition_expression("tenant = :tenant AND begins_with(sort, :prefix)")
                .expression_attribute_values(":tenant", string(tenant))
                .expression_attribute_values(":prefix", string(format!("audit#{id}#")))
                .set_exclusive_start_key(cursor)
                .send()
                .await
                .map_err(backend)?;
            self.verify_native_tenant(tenant).await?;
            for item in page.items() {
                let revision = item
                    .get("sort")
                    .and_then(|v| v.as_s().ok())
                    .and_then(|v| v.rsplit('#').next())
                    .and_then(|v| v.parse::<u64>().ok())
                    .ok_or(StoreError::InvalidRecord)?;
                let data = item
                    .get("record")
                    .and_then(|v| v.as_s().ok())
                    .ok_or(StoreError::InvalidRecord)?;
                entries.push((revision, serde_json::from_str(data)?));
            }
            cursor = page.last_evaluated_key;
            if cursor.as_ref().is_none_or(|key| key.is_empty()) {
                break;
            }
        }
        entries.sort_by_key(|(revision, _)| *revision);
        if entries
            .iter()
            .enumerate()
            .any(|(index, (revision, _))| *revision != index as u64 + 1)
        {
            return Err(StoreError::InvalidRecord);
        }
        Ok(entries.into_iter().map(|(_, event)| event).collect())
    }

    pub async fn verify_identity(&self) -> Result<(), StoreError> {
        let response = self
            .client
            .get_item()
            .table_name(&self.table)
            .set_key(Some(identity_key()))
            .consistent_read(true)
            .send()
            .await
            .map_err(backend)?;
        self.check_identity(response.item())
    }

    fn check_identity(
        &self,
        item: Option<&std::collections::HashMap<String, AttributeValue>>,
    ) -> Result<(), StoreError> {
        if item
            .and_then(|item| item.get("identity"))
            .and_then(|value| value.as_s().ok())
            != Some(&self.identity)
        {
            return Err(StoreError::IdentityMismatch);
        }
        Ok(())
    }

    fn identity_condition(&self) -> Result<ConditionCheck, StoreError> {
        ConditionCheck::builder()
            .table_name(&self.table)
            .set_key(Some(identity_key()))
            .condition_expression("#storeIdentity = :identity")
            .expression_attribute_names("#storeIdentity", "identity")
            .expression_attribute_values(":identity", string(&self.identity))
            .build()
            .map_err(backend)
    }

    // Previous releases used this tenant row to lock partially transferred stores.
    // Fresh stores create a native owner alongside their first durable write. All
    // other owner states must remain closed, even if an old binary is still running.
    async fn has_native_owner(&self, tenant: &str) -> Result<bool, StoreError> {
        let response = self
            .client
            .get_item()
            .table_name(&self.table)
            .set_key(Some(owner_key(tenant)))
            .consistent_read(true)
            .send()
            .await
            .map_err(backend)?;
        match response.item() {
            None => Ok(false),
            Some(item)
                if item
                    .get("migration")
                    .and_then(|v| v.as_s().ok())
                    .map(String::as_str)
                    == Some("native") =>
            {
                Ok(true)
            }
            Some(_) => Err(StoreError::InvalidRecord),
        }
    }

    pub async fn verify_native_tenant(&self, tenant: &str) -> Result<(), StoreError> {
        self.verify_identity().await?;
        self.has_native_owner(tenant).await?;
        Ok(())
    }

    async fn native_owner_guard(&self, tenant: &str) -> Result<TransactWriteItem, StoreError> {
        let guard = TransactWriteItem::builder();
        if self.has_native_owner(tenant).await? {
            let condition = ConditionCheck::builder()
                .table_name(&self.table)
                .set_key(Some(owner_key(tenant)))
                .condition_expression("migration = :native")
                .expression_attribute_values(":native", string("native"))
                .build()
                .map_err(backend)?;
            Ok(guard.condition_check(condition).build())
        } else {
            let claim = Update::builder()
                .table_name(&self.table)
                .set_key(Some(owner_key(tenant)))
                .condition_expression("attribute_not_exists(sort) OR migration = :native")
                .update_expression("SET migration = :native")
                .expression_attribute_values(":native", string("native"))
                .build()
                .map_err(backend)?;
            Ok(guard.update(claim).build())
        }
    }

    pub async fn get(&self, tenant: &str, key: &str) -> Result<Option<Reservation>, StoreError> {
        self.verify_native_tenant(tenant).await?;
        let read = |key| {
            Get::builder()
                .table_name(&self.table)
                .set_key(Some(key))
                .build()
        };
        let response = self
            .client
            .transact_get_items()
            .transact_items(
                TransactGetItem::builder()
                    .get(read(identity_key()).map_err(backend)?)
                    .build(),
            )
            .transact_items(
                TransactGetItem::builder()
                    .get(
                        read(
                            [
                                ("tenant".into(), string(tenant)),
                                ("sort".into(), string(format!("run#{key}"))),
                            ]
                            .into(),
                        )
                        .map_err(backend)?,
                    )
                    .build(),
            )
            .send()
            .await
            .map_err(backend)?;
        self.verify_native_tenant(tenant).await?;
        self.check_identity(
            response
                .responses()
                .first()
                .and_then(|response| response.item()),
        )?;
        response
            .responses()
            .get(1)
            .and_then(|response| response.item())
            .map(|item| {
                let encoded = item
                    .get("record")
                    .and_then(|value| value.as_s().ok())
                    .ok_or(StoreError::InvalidRecord)?;
                let record: Reservation = serde_json::from_str(encoded)?;
                if record.resource.tenant_id != tenant
                    || record.resource.key != key
                    || item
                        .get("revision")
                        .and_then(|value| value.as_n().ok())
                        .and_then(|value| value.parse::<u64>().ok())
                        != Some(record.version)
                {
                    return Err(StoreError::InvalidRecord);
                }
                Ok(record)
            })
            .transpose()
    }

    pub async fn list(&self, tenant: &str) -> Result<Vec<Reservation>, StoreError> {
        self.verify_native_tenant(tenant).await?;
        let mut rows = Vec::new();
        let mut cursor = None;
        loop {
            self.verify_native_tenant(tenant).await?;
            let page = self
                .client
                .query()
                .table_name(&self.table)
                .consistent_read(true)
                .key_condition_expression("tenant = :tenant AND begins_with(sort, :prefix)")
                .expression_attribute_values(":tenant", string(tenant))
                .expression_attribute_values(":prefix", string("run#"))
                .set_exclusive_start_key(cursor)
                .send()
                .await
                .map_err(backend)?;
            self.verify_native_tenant(tenant).await?;
            for item in page.items() {
                let encoded = item
                    .get("record")
                    .and_then(|value| value.as_s().ok())
                    .ok_or(StoreError::InvalidRecord)?;
                let row: Reservation = serde_json::from_str(encoded)?;
                if row.resource.tenant_id != tenant
                    || item.get("sort").and_then(|v| v.as_s().ok())
                        != Some(&format!("run#{}", row.resource.key))
                    || item
                        .get("revision")
                        .and_then(|v| v.as_n().ok())
                        .and_then(|v| v.parse().ok())
                        != Some(row.version)
                {
                    return Err(StoreError::InvalidRecord);
                }
                rows.push(row);
            }
            cursor = page.last_evaluated_key;
            if cursor.as_ref().is_none_or(|key| key.is_empty()) {
                return Ok(rows);
            }
        }
    }

    /// The reservation and its audit entry share a transaction. A conditional
    /// failure returns None, requiring the caller to reread authoritative state.
    pub async fn write(
        &self,
        next: Reservation,
        event: &str,
    ) -> Result<Option<Reservation>, StoreError> {
        self.write_with_proxy(next, event, None).await
    }

    pub async fn write_with_proxy(
        &self,
        next: Reservation,
        event: &str,
        proxy: Option<(&str, &serde_json::Value)>,
    ) -> Result<Option<Reservation>, StoreError> {
        self.write_with_proxy_guard(next, event, proxy, None).await
    }

    pub async fn write_with_proxy_guard(
        &self,
        mut next: Reservation,
        event: &str,
        proxy: Option<(&str, &serde_json::Value)>,
        guard: Option<(&str, &serde_json::Value)>,
    ) -> Result<Option<Reservation>, StoreError> {
        let expected = next.version;
        next.version = expected.checked_add(1).ok_or(StoreError::InvalidRecord)?;
        let resource = &next.resource;
        let record = Put::builder()
            .table_name(&self.table)
            .item("tenant", string(&resource.tenant_id))
            .item("sort", string(format!("run#{}", resource.key)))
            .item("revision", AttributeValue::N(next.version.to_string()))
            .item("record", string(serde_json::to_string(&next)?));
        let record = if expected == 0 {
            record.condition_expression("attribute_not_exists(sort)")
        } else {
            record
                .condition_expression("revision = :expected")
                .expression_attribute_values(":expected", AttributeValue::N(expected.to_string()))
        };
        let mut audit = json!({
            "event": event,
            "run_id": resource.id,
            "at": Utc::now().to_rfc3339(),
        });
        for field in ["requestId", "caller"] {
            if let Some(value) = next.wire_fields.get(field) {
                audit[field] = value.clone();
            }
        }
        if event == "passport_issued" {
            audit["jti"] = next.wire_fields["jti"].clone();
        }
        if let Some(binding) = next
            .wire_fields
            .get("binding")
            .filter(|binding| binding.is_object())
        {
            audit["pod_uid"] = binding["pod_uid"].clone();
            audit["grant_id"] = binding["grant_id"].clone();
        }
        if let Some(execution) = next.wire_fields.get("hud_execution") {
            audit["hud_execution"] = execution.clone();
        }
        if let Some(session) = &resource.session {
            audit["session_uid"] = json!(session.uid);
            audit["session_key"] = json!(resource.spec.session_key);
            audit["profile_uid"] = json!(next.profile_uid);
        }
        let audit = Put::builder()
            .table_name(&self.table)
            .item("tenant", string(&resource.tenant_id))
            .item(
                "sort",
                string(format!("audit#{}#{}", resource.id, next.version)),
            )
            .item("record", string(audit.to_string()))
            .condition_expression("attribute_not_exists(sort)");
        let store_check = self.identity_condition()?;
        let tenant = &resource.tenant_id;
        let mut transaction = self
            .client
            .transact_write_items()
            .transact_items(
                TransactWriteItem::builder()
                    .condition_check(store_check)
                    .build(),
            )
            .transact_items(self.native_owner_guard(tenant).await?)
            .transact_items(
                TransactWriteItem::builder()
                    .put(record.build().map_err(backend)?)
                    .build(),
            )
            .transact_items(
                TransactWriteItem::builder()
                    .put(audit.build().map_err(backend)?)
                    .build(),
            );
        if let Some((key, value)) = guard {
            let check = ConditionCheck::builder()
                .table_name(&self.table)
                .key("tenant", string(tenant))
                .key("sort", string(key))
                .condition_expression("#r = :v")
                .expression_attribute_names("#r", "record")
                .expression_attribute_values(":v", string(value.to_string()))
                .build()
                .map_err(backend)?;
            transaction = transaction
                .transact_items(TransactWriteItem::builder().condition_check(check).build());
        }
        if let Some((key, old)) = proxy {
            let mut next = old.clone();
            next["assignment_epoch"] = json!(
                old["assignment_epoch"]
                    .as_u64()
                    .ok_or(StoreError::InvalidRecord)?
                    .checked_add(1)
                    .ok_or(StoreError::InvalidRecord)?
            );
            let update = Put::builder()
                .table_name(&self.table)
                .item("tenant", string(&resource.tenant_id))
                .item("sort", string(key))
                .item("record", string(next.to_string()))
                .condition_expression("#record = :expected")
                .expression_attribute_names("#record", "record")
                .expression_attribute_values(":expected", string(old.to_string()))
                .build()
                .map_err(backend)?;
            transaction =
                transaction.transact_items(TransactWriteItem::builder().put(update).build());
        }
        match transaction.send().await {
            Ok(_) => Ok(Some(next)),
            Err(error) => {
                if let Some(aws_sdk_dynamodb::operation::transact_write_items::TransactWriteItemsError::TransactionCanceledException(cancelled)) = error.as_service_error() {
                    let reasons = cancelled.cancellation_reasons();
                    if reasons.first().is_some_and(|reason| reason.code() == Some("ConditionalCheckFailed")) {
                        return Err(StoreError::IdentityMismatch);
                    }
                    if reasons.get(1).is_some_and(|reason| reason.code() == Some("ConditionalCheckFailed")) {
                        return Err(StoreError::InvalidRecord);
                    }
                    if reasons.iter().skip(2).any(|reason| reason.code() == Some("ConditionalCheckFailed"))
                        || (proxy.is_some() && reasons.iter().any(|reason| reason.code() == Some("TransactionConflict"))) {
                        return Ok(None);
                    }
                }
                Err(backend(error))
            }
        }
    }
}

fn owner_key(tenant: &str) -> std::collections::HashMap<String, AttributeValue> {
    [
        ("tenant".into(), string(tenant)),
        ("sort".into(), string("migration#sqlite")),
    ]
    .into()
}

fn identity_key() -> std::collections::HashMap<String, AttributeValue> {
    [
        ("tenant".into(), string("pilot-metadata")),
        ("sort".into(), string("store-identity")),
    ]
    .into()
}

fn string(value: impl Into<String>) -> AttributeValue {
    AttributeValue::S(value.into())
}

fn backend(error: impl std::error::Error + Send + Sync + 'static) -> StoreError {
    StoreError::Backend(Box::new(error))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ReserveError, RunResource, RunSpec, reserve};
    use aws_sdk_dynamodb::types::{
        AttributeDefinition, BillingMode, KeySchemaElement, KeyType, ScalarAttributeType,
    };
    use chrono::Duration;
    use uuid::Uuid;

    #[tokio::test]
    #[ignore = "requires a disposable DynamoDB Local endpoint"]
    async fn native_owner_cannot_adopt_a_previous_transfer() {
        let endpoint = std::env::var("PILOT_DYNAMODB_ENDPOINT").unwrap();
        let table = format!("fresh-owner-{}", Uuid::new_v4());
        let identity = Store::bootstrap(&endpoint, table.clone()).await.unwrap();
        let store = Store::local(&endpoint, table, identity).unwrap();
        let tenant = "fresh";
        let id = Uuid::new_v4();
        // Prepare a first-write transaction, then let the previous owner get there first.
        let guard = store.native_owner_guard(tenant).await.unwrap();
        for marker in ["pending:old", "complete:old", "activated:old", "unknown"] {
            let mut owner = owner_key(tenant);
            owner.insert("migration".into(), string(marker));
            store
                .client
                .put_item()
                .table_name(&store.table)
                .set_item(Some(owner))
                .send()
                .await
                .unwrap();
            assert!(store.verify_native_tenant(tenant).await.is_err());
            assert!(store.get(tenant, "old-run").await.is_err());
            assert!(store.audit(tenant, id).await.is_err());
            assert!(
                store
                    .catalog_commit(tenant, "new-key", None, &json!({}), None)
                    .await
                    .is_err()
            );
        }
        let raced = store
            .client
            .transact_write_items()
            .transact_items(guard)
            .send()
            .await
            .unwrap_err();
        assert!(
            raced
                .as_service_error()
                .is_some_and(|e| e.is_transaction_canceled_exception())
        );
        store.verify_native_tenant("separate-tenant").await.unwrap();
    }

    #[tokio::test]
    #[ignore = "requires a disposable DynamoDB Local endpoint"]
    async fn booking_claim_and_slot_are_atomic_across_cancellation_and_contention() {
        let endpoint = std::env::var("PILOT_DYNAMODB_ENDPOINT").unwrap();
        let table = format!("booking-claim-{}", Uuid::new_v4());
        let identity = Store::bootstrap(&endpoint, table.clone()).await.unwrap();
        let store = Store::local(&endpoint, table, identity).unwrap();
        let (tenant, key, slot) = ("fixture", "booking-job#cancelled", "booking-claim-slot#0");
        let scheduled = json!({"state":"scheduled"});
        let cancelled = json!({"state":"cancelled"});
        let warming = json!({"state":"warming"});
        let claim = json!({"execution":"first"});
        assert!(
            store
                .catalog_commit(tenant, key, None, &scheduled, None)
                .await
                .unwrap()
        );
        assert!(
            store
                .catalog_commit(tenant, key, Some(&scheduled), &cancelled, None)
                .await
                .unwrap()
        );
        assert!(
            !store
                .catalog_compare_and_swap(
                    tenant,
                    key,
                    Some(&scheduled),
                    &warming,
                    Some((slot, None, &claim)),
                    &[]
                )
                .await
                .unwrap()
        );
        assert!(store.catalog_get(tenant, slot).await.unwrap().is_none());
        let other = "booking-job#other";
        assert!(
            store
                .catalog_commit(tenant, other, None, &scheduled, None)
                .await
                .unwrap()
        );
        assert!(
            store
                .catalog_compare_and_swap(
                    tenant,
                    other,
                    Some(&scheduled),
                    &warming,
                    Some((slot, None, &claim)),
                    &[]
                )
                .await
                .unwrap()
        );
        let next = "booking-job#next";
        assert!(
            store
                .catalog_commit(tenant, next, None, &scheduled, None)
                .await
                .unwrap()
        );
        assert!(
            !store
                .catalog_compare_and_swap(
                    tenant,
                    next,
                    Some(&scheduled),
                    &warming,
                    Some((slot, None, &json!({"execution":"next"}))),
                    &[]
                )
                .await
                .unwrap()
        );
        assert_eq!(
            store.catalog_get(tenant, next).await.unwrap(),
            Some(scheduled)
        );
        assert_eq!(store.catalog_get(tenant, slot).await.unwrap(), Some(claim));
    }

    #[tokio::test]
    #[ignore = "requires a disposable DynamoDB Local endpoint"]
    async fn aws_lease_cannot_commit_after_revocation_or_reassignment() {
        let endpoint = std::env::var("PILOT_DYNAMODB_ENDPOINT").unwrap();
        let table = format!("lease-fence-{}", Uuid::new_v4());
        let identity = Store::bootstrap(&endpoint, table.clone()).await.unwrap();
        let store = Store::local(&endpoint, table, identity).unwrap();
        let tenant = "acme";
        let run = "standalone#fixture";
        let broker = "aws-broker#fixture";
        let lease = "aws-lease#fixture#attempt";
        let active = json!({"status":"active","aws_grant_version":1});
        let revoked = json!({"status":"revoked","aws_grant_version":1});
        let generation = json!({"generation":1,"idle":50});
        let activity = json!({"generation":1,"idle":60});
        let advanced = json!({"generation":2,"idle":50});
        let record = json!({"grant_id":"grant","version":1,"expires":40});
        assert!(
            store
                .catalog_commit(tenant, run, None, &active, None)
                .await
                .unwrap()
        );
        assert!(
            store
                .catalog_commit(tenant, broker, None, &generation, None)
                .await
                .unwrap()
        );

        // The lease operation has already loaded the active row and generation.
        assert!(
            store
                .catalog_commit(tenant, run, Some(&active), &revoked, None)
                .await
                .unwrap()
        );
        assert!(
            !store
                .catalog_guarded_commit(
                    tenant,
                    broker,
                    Some(&generation),
                    &activity,
                    Some((lease, &record)),
                    &[(run, &active)]
                )
                .await
                .unwrap()
        );
        assert!(store.catalog_get(tenant, lease).await.unwrap().is_none());

        let next_run = "standalone#next";
        assert!(
            store
                .catalog_commit(tenant, next_run, None, &active, None)
                .await
                .unwrap()
        );
        assert!(
            store
                .catalog_commit(tenant, broker, Some(&generation), &advanced, None)
                .await
                .unwrap()
        );
        assert!(
            !store
                .catalog_guarded_commit(
                    tenant,
                    broker,
                    Some(&generation),
                    &activity,
                    Some((lease, &record)),
                    &[(next_run, &active)]
                )
                .await
                .unwrap()
        );
        assert!(store.catalog_get(tenant, lease).await.unwrap().is_none());
        assert_eq!(
            store.catalog_get(tenant, broker).await.unwrap(),
            Some(advanced)
        );
    }

    #[tokio::test]
    #[ignore = "requires a disposable DynamoDB Local endpoint"]
    async fn reservation_replay_and_stale_write() {
        let endpoint = std::env::var("PILOT_DYNAMODB_ENDPOINT").unwrap();
        let table = format!("rust-pilot-{}", Uuid::new_v4());
        let identity = Uuid::new_v4();
        let store = Store::local(&endpoint, table.clone(), identity).unwrap();
        let mut create = store
            .client
            .create_table()
            .table_name(table)
            .billing_mode(BillingMode::PayPerRequest);
        for (name, kind) in [("tenant", KeyType::Hash), ("sort", KeyType::Range)] {
            create = create
                .key_schema(
                    KeySchemaElement::builder()
                        .attribute_name(name)
                        .key_type(kind)
                        .build()
                        .unwrap(),
                )
                .attribute_definitions(
                    AttributeDefinition::builder()
                        .attribute_name(name)
                        .attribute_type(ScalarAttributeType::S)
                        .build()
                        .unwrap(),
                );
        }
        create.clone().send().await.unwrap();
        let mut metadata = identity_key();
        metadata.insert("identity".into(), string(identity.to_string()));
        store
            .client
            .put_item()
            .table_name(&store.table)
            .set_item(Some(metadata))
            .send()
            .await
            .unwrap();
        store.verify_identity().await.unwrap();

        let candidate = Reservation {
            resource: RunResource {
                tenant_id: "acme".into(),
                key: "worker".into(),
                id: Uuid::new_v4(),
                expires_at: Utc::now() + Duration::minutes(1),
                spec: RunSpec {
                    runtime_profile: "worker-v1".into(),
                    session_key: None,
                    wire_fields: json!({ "ttl_seconds": 60 }),
                },
                proxy_id: Uuid::new_v4(),
                session: None,
                wire_fields: json!({ "kind": "agents" }),
            },
            fingerprint: "spec-a".into(),
            profile_uid: "profile-a".into(),
            version: 0,
            intent_uid: None,
            closed: false,
            cleaned: false,
            wire_fields: json!({ "resultContract": "sha256/v1" }),
        };
        let (first, created) = reserve(&store, candidate.clone()).await.unwrap();
        assert!(created);
        let restarted = Store::local(&endpoint, store.table.clone(), identity).unwrap();
        let mut retry = candidate;
        retry.resource.id = Uuid::new_v4();
        retry.resource.expires_at += Duration::minutes(1);
        let (replay, created) = reserve(&restarted, retry.clone()).await.unwrap();
        assert!(!created);
        assert_eq!(first.intent_name(), replay.intent_name());
        assert_eq!(first.resource.expires_at, replay.resource.expires_at);
        let identical_retry = retry.clone();
        retry.fingerprint = "spec-b".into();
        assert!(matches!(
            reserve(&store, retry).await,
            Err(ReserveError::Conflict)
        ));

        let mut closed = first.clone();
        closed.closed = true;
        let closed = store
            .write(closed, "delete_requested")
            .await
            .unwrap()
            .unwrap();
        assert!(!closed.active(Utc::now()));
        assert!(store.write(first, "pod_bound").await.unwrap().is_none());
        let audit = store
            .client
            .query()
            .table_name(&store.table)
            .consistent_read(true)
            .key_condition_expression("tenant = :tenant AND begins_with(sort, :prefix)")
            .expression_attribute_values(":tenant", string("acme"))
            .expression_attribute_values(
                ":prefix",
                string(format!("audit#{}#", closed.resource.id)),
            )
            .send()
            .await
            .unwrap();
        let events: Vec<_> = audit
            .items()
            .iter()
            .map(|item| {
                let event: serde_json::Value =
                    serde_json::from_str(item["record"].as_s().unwrap()).unwrap();
                event["event"].as_str().unwrap().to_owned()
            })
            .collect();
        assert_eq!(events, ["reserved", "delete_requested"]);
        store
            .client
            .delete_table()
            .table_name(&store.table)
            .send()
            .await
            .unwrap();
        create.send().await.unwrap();
        assert!(matches!(
            store.verify_identity().await,
            Err(StoreError::IdentityMismatch)
        ));
        assert!(matches!(
            store.get("acme", "worker").await,
            Err(StoreError::IdentityMismatch)
        ));
        assert!(matches!(
            store.list("acme").await,
            Err(StoreError::IdentityMismatch)
        ));
        assert!(matches!(
            reserve(&store, identical_retry).await,
            Err(ReserveError::Storage(StoreError::IdentityMismatch))
        ));
        let mut replay = closed;
        replay.version = 0;
        assert!(matches!(
            store.write(replay, "reserved").await,
            Err(StoreError::IdentityMismatch)
        ));
        store
            .client
            .delete_table()
            .table_name(&store.table)
            .send()
            .await
            .unwrap();
    }
}

mod catalog;
