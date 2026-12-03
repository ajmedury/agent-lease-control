use super::{Store, StoreError, backend, string};
use aws_sdk_dynamodb::types::{ConditionCheck, Get, Put, TransactGetItem, TransactWriteItem};
use serde_json::Value;

impl Store {
    pub async fn catalog_get(&self, tenant: &str, sort: &str) -> Result<Option<Value>, StoreError> {
        self.verify_native_tenant(tenant).await?;
        let read = Get::builder()
            .table_name(&self.table)
            .key("tenant", string(tenant))
            .key("sort", string(sort))
            .build()
            .map_err(backend)?;
        let identity = Get::builder()
            .table_name(&self.table)
            .set_key(Some(super::identity_key()))
            .build()
            .map_err(backend)?;
        let response = self
            .client
            .transact_get_items()
            .transact_items(TransactGetItem::builder().get(identity).build())
            .transact_items(TransactGetItem::builder().get(read).build())
            .send()
            .await
            .map_err(backend)?;
        self.check_identity(response.responses().first().and_then(|row| row.item()))?;
        self.verify_native_tenant(tenant).await?;
        response
            .responses()
            .get(1)
            .and_then(|row| row.item())
            .map(|row| {
                let json = row
                    .get("record")
                    .and_then(|value| value.as_s().ok())
                    .ok_or(StoreError::InvalidRecord)?;
                serde_json::from_str(json).map_err(StoreError::from)
            })
            .transpose()
    }

    pub async fn catalog_list(&self, tenant: &str, prefix: &str) -> Result<Vec<Value>, StoreError> {
        self.verify_native_tenant(tenant).await?;
        let mut records = Vec::new();
        let mut cursor = None;
        loop {
            let page = self
                .client
                .query()
                .table_name(&self.table)
                .consistent_read(true)
                .key_condition_expression("tenant = :tenant AND begins_with(sort, :prefix)")
                .expression_attribute_values(":tenant", string(tenant))
                .expression_attribute_values(":prefix", string(prefix))
                .set_exclusive_start_key(cursor)
                .send()
                .await
                .map_err(backend)?;
            self.verify_native_tenant(tenant).await?;
            for item in page.items() {
                let data = item
                    .get("record")
                    .and_then(|value| value.as_s().ok())
                    .ok_or(StoreError::InvalidRecord)?;
                records.push(serde_json::from_str(data)?);
            }
            cursor = page.last_evaluated_key;
            if cursor.as_ref().is_none_or(|key| key.is_empty()) {
                return Ok(records);
            }
        }
    }

    /// The record and its optional immutable version share the identity fence.
    pub async fn catalog_commit(
        &self,
        tenant: &str,
        key: &str,
        previous: Option<&Value>,
        record: &Value,
        artifact: Option<(&str, &Value)>,
    ) -> Result<bool, StoreError> {
        self.catalog_guarded_commit(tenant, key, previous, record, artifact, &[])
            .await
    }

    pub async fn catalog_guarded_commit(
        &self,
        tenant: &str,
        key: &str,
        previous: Option<&Value>,
        record: &Value,
        artifact: Option<(&str, &Value)>,
        guards: &[(&str, &Value)],
    ) -> Result<bool, StoreError> {
        self.catalog_compare_and_swap(
            tenant,
            key,
            previous,
            record,
            artifact.map(|(k, v)| (k, None, v)),
            guards,
        )
        .await
    }

    /// Replace both records atomically, conditional on each prior value. A missing
    /// prior value means that the corresponding record must not exist.
    pub async fn catalog_compare_and_swap(
        &self,
        tenant: &str,
        key: &str,
        previous: Option<&Value>,
        record: &Value,
        second: Option<(&str, Option<&Value>, &Value)>,
        guards: &[(&str, &Value)],
    ) -> Result<bool, StoreError> {
        self.catalog_bound_commit(tenant, key, previous, record, second, guards, None)
            .await
    }

    /// An authoritative Pod binding change or revocation invalidates a warm-session write.
    pub async fn catalog_bound_commit(
        &self,
        tenant: &str,
        key: &str,
        previous: Option<&Value>,
        record: &Value,
        second: Option<(&str, Option<&Value>, &Value)>,
        guards: &[(&str, &Value)],
        run: Option<(&str, u64)>,
    ) -> Result<bool, StoreError> {
        let write = |key: &str, previous: Option<&Value>, value: &Value| {
            let put = Put::builder()
                .table_name(&self.table)
                .item("tenant", string(tenant))
                .item("sort", string(key))
                .item("record", string(value.to_string()));
            match previous {
                Some(old) => put
                    .condition_expression("#record = :expected")
                    .expression_attribute_names("#record", "record")
                    .expression_attribute_values(":expected", string(old.to_string())),
                None => put.condition_expression("attribute_not_exists(sort)"),
            }
        };
        let update = write(key, previous, record);
        let mut transaction = self
            .client
            .transact_write_items()
            .transact_items(
                TransactWriteItem::builder()
                    .condition_check(self.identity_condition()?)
                    .build(),
            )
            .transact_items(self.native_owner_guard(tenant).await?)
            .transact_items(
                TransactWriteItem::builder()
                    .put(update.build().map_err(backend)?)
                    .build(),
            );
        if let Some((key, previous, value)) = second {
            transaction = transaction.transact_items(
                TransactWriteItem::builder()
                    .put(write(key, previous, value).build().map_err(backend)?)
                    .build(),
            );
        }
        if let Some((run, revision)) = run {
            let condition = ConditionCheck::builder()
                .table_name(&self.table)
                .key("tenant", string(tenant))
                .key("sort", string(format!("run#{run}")))
                .condition_expression("revision = :v")
                .expression_attribute_values(
                    ":v",
                    aws_sdk_dynamodb::types::AttributeValue::N(revision.to_string()),
                )
                .build()
                .map_err(backend)?;
            transaction = transaction.transact_items(
                TransactWriteItem::builder()
                    .condition_check(condition)
                    .build(),
            );
        }
        for (key, value) in guards {
            transaction = transaction.transact_items(
                TransactWriteItem::builder()
                    .condition_check(
                        ConditionCheck::builder()
                            .table_name(&self.table)
                            .key("tenant", string(tenant))
                            .key("sort", string(*key))
                            .condition_expression("#record = :expected")
                            .expression_attribute_names("#record", "record")
                            .expression_attribute_values(":expected", string(value.to_string()))
                            .build()
                            .map_err(backend)?,
                    )
                    .build(),
            );
        }
        match transaction.send().await {
            Ok(_) => Ok(true),
            Err(error) => {
                use aws_sdk_dynamodb::operation::transact_write_items::TransactWriteItemsError;
                if let Some(TransactWriteItemsError::TransactionCanceledException(cancelled)) =
                    error.as_service_error()
                {
                    let reasons = cancelled.cancellation_reasons();
                    if reasons
                        .iter()
                        .take(2)
                        .any(|reason| reason.code() == Some("ConditionalCheckFailed"))
                    {
                        return Err(StoreError::IdentityMismatch);
                    }
                    if reasons.iter().skip(2).any(|reason| {
                        matches!(
                            reason.code(),
                            Some("ConditionalCheckFailed" | "TransactionConflict")
                        )
                    }) {
                        return Ok(false);
                    }
                }
                Err(backend(error))
            }
        }
    }
}
