//! Booking Walk commits a publication and its fallback hold as one record.
use std::{collections::BTreeMap, sync::Arc};

use axum::{
    Json,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Duration, NaiveDate, NaiveTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;

use crate::{
    Service, label,
    management::{Failure, authenticated},
};

pub(super) const JOB: &str = "booking-job#";
const QUOTA: &str = "booking-quota";
type Result<T> = std::result::Result<T, Failure>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Booking {
    pub(crate) crawl: Option<crate::booking_crawl::CrawlConfig>,
    #[serde(deserialize_with = "venue_urls")]
    venues: BTreeMap<String, String>,
}

fn venue_urls<'de, D: serde::Deserializer<'de>>(
    reader: D,
) -> std::result::Result<BTreeMap<String, String>, D::Error> {
    BTreeMap::<String, String>::deserialize(reader)?
        .into_iter()
        .map(|(venue, link)| {
            let url = Url::parse(&link)
                .ok()
                .filter(|url| {
                    link.len() <= 2048
                        && link.split_once("://").is_some_and(|(scheme, authority)| {
                            scheme.eq_ignore_ascii_case("https")
                                && !authority.starts_with(['/', '\\'])
                        })
                        && url.scheme() == "https"
                        && url.host().is_some()
                        && url.username().is_empty()
                        && url.password().is_none()
                        && url.fragment().is_none()
                })
                .ok_or_else(|| serde::de::Error::custom("invalid Booking venue URL"))?;
            Ok((venue, url.into()))
        })
        .collect()
}

impl Booking {
    pub(crate) fn valid(&self) -> bool {
        self.crawl.as_ref().is_none_or(|c| c.valid())
            && (!self.venues.is_empty() || self.crawl.is_some())
            && self.venues.keys().all(|key| label(key))
    }

    fn approves(&self, job: &Schedule) -> bool {
        self.venues.get(&job.spec.venue) == Some(&job.link)
    }
}

#[derive(Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Visit {
    visit_date: String,
    visit_time: String,
    party_size: u8,
}

#[derive(Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Occurrence {
    #[serde(deserialize_with = "parse_instant")]
    at: DateTime<Utc>,
    input: Visit,
}

pub(crate) fn parse_instant<'de, D: serde::Deserializer<'de>>(
    reader: D,
) -> std::result::Result<DateTime<Utc>, D::Error> {
    let text = String::deserialize(reader)?;
    let error = || serde::de::Error::custom("expected UTC seconds with optional milliseconds");
    let instant = text.parse::<DateTime<Utc>>().map_err(|_| error())?;
    if text != iso(instant) && text != instant.to_rfc3339_opts(SecondsFormat::Secs, true) {
        return Err(error());
    }
    Ok(instant)
}

#[derive(Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Spec {
    mode: String,
    customer_id: String,
    venue: String,
    execution_window_seconds: i64,
    handoff_seconds: i64,
    occurrences: Vec<Occurrence>,
}

pub(crate) fn safe_id(value: &str) -> bool {
    value.len() <= 64
        && value
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}

impl Spec {
    fn valid(&self) -> bool {
        self.mode == "walk"
            && safe_id(&self.customer_id)
            && label(&self.venue)
            && (1..=3600).contains(&self.execution_window_seconds)
            && (self.execution_window_seconds..=86400).contains(&self.handoff_seconds)
            && (1..=32).contains(&self.occurrences.len())
            && self.occurrences.iter().all(|row| {
                let visit = &row.input;
                NaiveDate::parse_from_str(&visit.visit_date, "%Y-%m-%d")
                    .is_ok_and(|date| date.format("%Y-%m-%d").to_string() == visit.visit_date)
                    && NaiveTime::parse_from_str(&visit.visit_time, "%H:%M")
                        .is_ok_and(|time| time.format("%H:%M").to_string() == visit.visit_time)
                    && (1..=100).contains(&visit.party_size)
                    && row.at.timestamp_subsec_nanos().is_multiple_of(1_000_000)
            })
            && self.occurrences.windows(2).all(|rows| {
                rows[1].at - rows[0].at >= Duration::seconds(self.execution_window_seconds)
            })
    }
}

#[derive(Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Resolution {
    outcome: String,
    evidence_ref: String,
    evidence_kind: String,
}

impl Resolution {
    fn valid(&self) -> bool {
        safe_id(&self.evidence_ref)
            && matches!(
                (self.outcome.as_str(), self.evidence_kind.as_str()),
                ("confirmed", "provider_confirmation")
                    | ("no_reservation", "provider_terminal_no_reservation")
            )
    }
}

#[derive(Deserialize, Serialize)]
struct Execution {
    id: Uuid,
    at: DateTime<Utc>,
    deadline: DateTime<Utc>,
    expires: DateTime<Utc>,
    state: String,
    published: Option<DateTime<Utc>>,
    result: Option<DateTime<Utc>>,
    resolution: Option<Resolution>,
}

#[derive(Deserialize, Serialize)]
struct Schedule {
    id: Uuid,
    key: String,
    spec: Spec,
    link: String,
    state: String,
    current: Option<Uuid>,
    winner: Option<Uuid>,
    in_flight: bool,
    executions: Vec<Execution>,
    audit: Vec<Value>,
}

pub(crate) fn iso(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Millis, true)
}

impl Schedule {
    fn new(key: String, spec: Spec, link: String, now: DateTime<Utc>) -> Result<Self> {
        if spec.occurrences[0].at < now
            || spec.occurrences.last().unwrap().at - now
                > Duration::days(30) - Duration::seconds(spec.handoff_seconds)
        {
            return Err(Failure::INVALID);
        }
        let executions = spec
            .occurrences
            .iter()
            .map(|row| Execution {
                id: Uuid::new_v4(),
                at: row.at,
                deadline: row.at + Duration::seconds(spec.execution_window_seconds),
                expires: row.at + Duration::seconds(spec.handoff_seconds),
                state: "scheduled".into(),
                published: None,
                result: None,
                resolution: None,
            })
            .collect();
        let mut job = Self {
            id: Uuid::new_v4(),
            key,
            spec,
            link,
            state: "active".into(),
            current: None,
            winner: None,
            in_flight: false,
            executions,
            audit: Vec::new(),
        };
        job.event(now, None, "accepted");
        Ok(job)
    }

    fn event(&mut self, now: DateTime<Utc>, execution: Option<Uuid>, transition: &str) {
        self.audit
            .push(json!({"at":iso(now),"execution_id":execution,"transition":transition}));
    }

    fn transition(&mut self, index: usize, state: &str, now: DateTime<Utc>) {
        let row = &mut self.executions[index];
        row.state = state.into();
        if state != "suppressed" {
            row.result = Some(now);
        }
        let id = row.id;
        self.event(now, Some(id), state);
    }

    fn settle(&mut self, now: DateTime<Utc>) {
        for index in 0..self.executions.len() {
            let row = &self.executions[index];
            if row.state == "scheduled" && row.deadline <= now {
                self.transition(index, "missed", now);
            }
        }
        if !self.executions.iter().any(|row| row.state == "scheduled") {
            self.state = "exhausted".into();
            self.event(now, None, "exhausted");
        }
    }

    fn advance(&mut self, approved: bool, now: DateTime<Utc>) {
        if self.state != "active" {
            return;
        }
        self.settle(now);
        let Some(index) = self
            .executions
            .iter()
            .position(|row| row.state == "scheduled" && now >= row.at)
        else {
            return;
        };
        if !approved {
            self.transition(index, "pre_submission_failed", now);
            self.settle(now);
            return;
        }
        self.executions[index].published = Some(now);
        self.current = Some(self.executions[index].id);
        self.in_flight = true;
        self.state = "paused".into();
        self.transition(index, "needs_user_action", now);
    }

    fn cancel(&mut self, now: DateTime<Utc>) {
        if matches!(self.state.as_str(), "active" | "paused") {
            for index in 0..self.executions.len() {
                if matches!(
                    self.executions[index].state.as_str(),
                    "scheduled" | "needs_user_action"
                ) {
                    self.transition(index, "cancelled", now);
                }
            }
            self.state = "cancelled".into();
            self.current = None;
            self.event(now, None, "cancelled");
        }
    }

    fn resolve(
        &mut self,
        id: Uuid,
        value: Resolution,
        caller: &str,
        now: DateTime<Utc>,
    ) -> Result<()> {
        let index = self
            .executions
            .iter()
            .position(|row| row.id == id)
            .ok_or(Failure::MISSING)?;
        let row = &self.executions[index];
        if let Some(previous) = &row.resolution {
            return if *previous == value {
                Ok(())
            } else {
                Err(Failure::CONFLICT)
            };
        }
        let cancelled =
            self.state == "cancelled" && row.state == "cancelled" && row.published.is_some();
        if !cancelled && (self.state != "paused" || self.current != Some(id)) {
            return Err(Failure::CONFLICT);
        }
        self.audit.push(json!({"at":iso(now),"execution_id":id,"transition":"manager_resolution",
            "actor":format!("{:x}", Sha256::digest(caller.as_bytes())),"evidence_ref":&value.evidence_ref}));
        let confirmed = value.outcome == "confirmed";
        self.executions[index].resolution = Some(value);
        self.current = None;
        self.in_flight = false;
        if !cancelled {
            self.transition(
                index,
                if confirmed {
                    "confirmed"
                } else {
                    "no_reservation"
                },
                now,
            );
            if confirmed {
                for index in 0..self.executions.len() {
                    if self.executions[index].state == "scheduled" {
                        self.transition(index, "suppressed", now);
                    }
                }
                self.state = "confirmed".into();
                self.winner = Some(id);
            } else {
                self.state = "active".into();
                self.settle(now);
            }
        }
        Ok(())
    }

    fn view(&self, now: DateTime<Utc>) -> Value {
        let next = (self.state == "active")
            .then(|| {
                self.executions
                    .iter()
                    .find(|row| row.state == "scheduled" && row.deadline > now)
            })
            .flatten();
        json!({"id":self.id,"key":self.key,"state":self.state,
            "occurrences":self.executions.iter().map(|row| iso(row.at)).collect::<Vec<_>>(),
            "next_eligible_at":next.map(|row| iso(row.at)),"current_execution_id":self.current,
            "winning_execution_id":self.winner,"possible_in_flight":self.in_flight})
    }

    fn handoffs(&self, customer: &str, approved: bool, now: DateTime<Utc>) -> Result<Value> {
        if self.spec.customer_id != customer {
            return Err(Failure::MISSING);
        }
        for (row, occurrence) in self.executions.iter().zip(&self.spec.occurrences) {
            if approved
                && self.state == "paused"
                && self.current == Some(row.id)
                && row.expires > now
                && let Some(published) = row.published
            {
                return Ok(
                    json!({"items":[{"execution_id":row.id,"venue":self.spec.venue,
                    "visit_date":occurrence.input.visit_date,"visit_time":occurrence.input.visit_time,
                    "party_size":occurrence.input.party_size,"provider_url":self.link,
                    "published_at":iso(published),"expires_at":iso(row.expires)}]}),
                );
            }
        }
        Ok(json!({"items":[]}))
    }

    fn list(&self, limit: usize, cursor: Option<&str>) -> Result<Value> {
        let start = match cursor {
            Some(cursor) => {
                let prefix = format!("{}.", self.id);
                cursor
                    .strip_prefix(&prefix)
                    .filter(|value| {
                        (1..=2).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit())
                    })
                    .and_then(|value| value.parse::<usize>().ok())
                    .filter(|index| *index < 32)
                    .ok_or(Failure::PAGINATION)?
                    + 1
            }
            None => 0,
        };
        if !(1..=32).contains(&limit) {
            return Err(Failure::PAGINATION);
        }
        let items: Vec<_> = self.executions.iter().enumerate().skip(start).take(limit).map(|(index, row)| {
            let mut value = json!({"id":row.id,"ordinal":index,"state":row.state,"scheduled_at":iso(row.at),
                "deadline":iso(row.deadline),"ready_at":null,"dispatched_at":row.published.map(iso),
                "result_at":row.result.map(iso),"readiness_lag_ms":null,
                "dispatch_lag_ms":row.published.map(|published| (published-row.at).num_milliseconds()),
                "cleanup":"none","confirmation_id":null,
                "resolution":row.resolution.as_ref().map(|value| &value.outcome)});
            if let Some(published) = row.published {
                value["handoff_published_at"] = json!(iso(published));
                value["handoff_expires_at"] = json!(iso(row.expires));
            }
            value
        }).collect();
        Ok(
            json!({"items":items,"next_cursor":(start+limit<self.executions.len())
            .then(||format!("{}.{}",self.id,start+limit-1))}),
        )
    }
}

#[derive(Deserialize)]
pub(crate) struct Operation {
    pub(crate) key: String,
    pub(crate) caller: String,
    #[serde(flatten)]
    pub(crate) action: Action,
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
pub(crate) enum Action {
    Put {
        body: Value,
    },
    Get,
    Cancel,
    List {
        limit: usize,
        cursor: Option<String>,
    },
    Handoffs {
        customer: String,
    },
    Resolve {
        id: Uuid,
        body: Value,
    },
}

fn stored(value: &Schedule) -> Result<Value> {
    serde_json::to_value(value).map_err(|_| Failure::UNAVAILABLE)
}

pub(crate) async fn handle(
    State(service): State<Arc<Service>>,
    headers: HeaderMap,
    Json(op): Json<Value>,
) -> Response {
    if !authenticated(&headers, &service.token) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Ok(op) = serde_json::from_value::<Operation>(op) else {
        return Failure::INVALID.into_response();
    };
    match service.booking(op).await {
        Ok((status, body)) => (status, Json(body)).into_response(),
        Err(error) => error.into_response(),
    }
}

impl Service {
    async fn booking(&self, op: Operation) -> Result<(StatusCode, Value)> {
        let cfg = self.config.booking.as_ref().ok_or(Failure::MISSING)?;
        if !label(&op.key) {
            return Err(Failure::MISSING);
        }
        let tenant = &self.config.tenant;
        let key = format!("{JOB}{}", op.key);
        for _ in 0..8 {
            let previous = self
                .store
                .catalog_get(tenant, &key)
                .await
                .map_err(|_| Failure::UNAVAILABLE)?;
            let now = Utc::now();
            let Some(record) = previous else {
                let Action::Put { body } = &op.action else {
                    return Err(Failure::MISSING);
                };
                if !self.config.accept_new {
                    return Err(Failure::UNAVAILABLE);
                }
                let gate = self
                    .store
                    .catalog_get(tenant, QUOTA)
                    .await
                    .map_err(|_| Failure::UNAVAILABLE)?;
                let jobs = self
                    .store
                    .catalog_list(tenant, JOB)
                    .await
                    .map_err(|_| Failure::UNAVAILABLE)?;
                if jobs.iter().any(|row| row["key"] == op.key) {
                    continue;
                }
                if jobs
                    .iter()
                    .filter(|row| matches!(row["state"].as_str(), Some("active" | "paused")))
                    .count()
                    >= 16
                {
                    return Err(Failure::SCHEDULE_QUOTA);
                }
                let (record, view) = if body["mode"] == "walk" {
                    let spec: Spec =
                        serde_json::from_value(body.clone()).map_err(|_| Failure::INVALID)?;
                    if !spec.valid() {
                        return Err(Failure::INVALID);
                    }
                    let link = cfg.venues.get(&spec.venue).ok_or(Failure::INVALID)?;
                    let job = Schedule::new(op.key.clone(), spec, link.clone(), now)?;
                    (stored(&job)?, job.view(now))
                } else {
                    self.new_crawl(&op.key, body.clone(), now).await?
                };
                if self
                    .store
                    .catalog_commit(
                        tenant,
                        QUOTA,
                        gate.as_ref(),
                        &json!(Uuid::new_v4()),
                        Some((&key, &record)),
                    )
                    .await
                    .map_err(|_| Failure::UNAVAILABLE)?
                {
                    return Ok((StatusCode::CREATED, view));
                }
                continue;
            };
            if record["kind"] == "crawl" {
                if let Some(response) = self.crawl_action(&op, &key, &record, now).await? {
                    return Ok(response);
                }
                continue;
            }
            let mut job: Schedule =
                serde_json::from_value(record.clone()).map_err(|_| Failure::UNAVAILABLE)?;
            let approved = cfg.approves(&job);
            let status = match &op.action {
                Action::Get => return Ok((StatusCode::OK, job.view(now))),
                Action::List { limit, cursor } => {
                    return Ok((StatusCode::OK, job.list(*limit, cursor.as_deref())?));
                }
                Action::Handoffs { customer } => {
                    return Ok((StatusCode::OK, job.handoffs(customer, approved, now)?));
                }
                Action::Put { body } => {
                    return if serde_json::from_value::<Spec>(body.clone()).ok().as_ref()
                        == Some(&job.spec)
                    {
                        Ok((StatusCode::OK, job.view(now)))
                    } else {
                        Err(Failure::CONFLICT)
                    };
                }
                Action::Cancel => {
                    job.cancel(now);
                    StatusCode::ACCEPTED
                }
                Action::Resolve { id, body } => {
                    let body: Resolution =
                        serde_json::from_value(body.clone()).map_err(|_| Failure::INVALID)?;
                    if !body.valid() {
                        return Err(Failure::INVALID);
                    }
                    job.resolve(*id, body.clone(), &op.caller, now)?;
                    StatusCode::OK
                }
            };
            let next = stored(&job)?;
            if next == record
                || self
                    .store
                    .catalog_commit(tenant, &key, Some(&record), &next, None)
                    .await
                    .map_err(|_| Failure::UNAVAILABLE)?
            {
                return Ok((status, job.view(now)));
            }
        }
        Err(Failure::CONFLICT)
    }

    pub(crate) async fn advance_booking(self: &Arc<Self>) -> Result<()> {
        let Some(cfg) = &self.config.booking else {
            return Ok(());
        };
        let tenant = &self.config.tenant;
        let rows = self
            .store
            .catalog_list(tenant, JOB)
            .await
            .map_err(|_| Failure::UNAVAILABLE)?;
        for row in rows {
            if row["kind"] == "crawl" {
                if self.advance_crawl(&row).await.is_err() {
                    eprintln!("booking crawl reconciliation deferred");
                }
                continue;
            }
            if row["state"] != "active" {
                continue;
            }

            let mut job: Schedule =
                serde_json::from_value(row.clone()).map_err(|_| Failure::UNAVAILABLE)?;
            job.advance(cfg.approves(&job), Utc::now());
            let next = stored(&job)?;
            if next != row {
                self.store
                    .catalog_commit(
                        tenant,
                        &format!("{JOB}{}", job.key),
                        Some(&row),
                        &next,
                        None,
                    )
                    .await
                    .map_err(|_| Failure::UNAVAILABLE)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn venue_configuration_validates_and_canonicalizes_checkout_urls() {
        for url in [
            "https://:443",
            "https://example.test:no",
            "https://[invalid]",
            "https://example.test:65536",
            "https://user:pass@example.test",
            "https://example.test/#checkout",
            "https:example.test",
        ] {
            assert!(
                serde_json::from_value::<Booking>(json!({"venues":{"cafe":url}})).is_err(),
                "{url}"
            );
        }
        let approved: Booking = serde_json::from_value(json!({
            "venues":{"cafe":"HTTPS://Example.TEST:443/reserve/table?slot=19%3A30&source=booking"}
        }))
        .unwrap();
        assert_eq!(
            approved.venues["cafe"],
            "https://example.test/reserve/table?slot=19%3A30&source=booking"
        );
    }

    #[test]
    fn expired_handoff_retains_hold_after_serialization_until_resolution() {
        let mut spec: Spec = serde_json::from_value(json!({
            "mode":"walk","customer_id":"customer-one","venue":"cafe",
            "execution_window_seconds":2,"handoff_seconds":5,
            "occurrences":[
                {"at":"2026-12-08T17:00:00Z","input":{"visit_date":"2026-12-10","visit_time":"19:30","party_size":2}},
                {"at":"2026-12-08T17:00:03Z","input":{"visit_date":"2026-12-11","visit_time":"19:30","party_size":2}},
                {"at":"2026-12-08T17:00:15Z","input":{"visit_date":"2026-12-12","visit_time":"19:30","party_size":2}}
            ]
        })).unwrap();
        assert!(spec.valid());
        let at = spec.occurrences[0].at;
        let mut job = Schedule::new(
            "job".into(),
            spec.clone(),
            "https://example.test/cafe".into(),
            at,
        )
        .ok()
        .unwrap();
        let approved: Booking =
            serde_json::from_value(json!({"venues":{"cafe":"https://Example.test:443/cafe"}}))
                .unwrap();
        assert!(approved.approves(&job));
        for map in [
            json!({"other":"https://example.test/cafe"}),
            json!({"cafe":"https://example.test/cafe?changed=yes"}),
        ] {
            let revoked: Booking = serde_json::from_value(json!({"venues":map})).unwrap();
            let mut pending: Schedule = serde_json::from_value(stored(&job).ok().unwrap()).unwrap();
            let permitted = revoked.approves(&pending);
            assert!(!permitted);
            pending.advance(permitted, at);
            assert_eq!(pending.executions[0].state, "pre_submission_failed");
            assert!(pending.executions[0].published.is_none());
            pending.advance(approved.approves(&pending), at + Duration::seconds(3));
            assert_eq!(pending.state, "paused");
            assert_eq!(
                pending
                    .handoffs(
                        "customer-one",
                        revoked.approves(&pending),
                        at + Duration::seconds(3)
                    )
                    .ok()
                    .unwrap(),
                json!({"items":[]})
            );
        }
        job.advance(approved.approves(&job), at);
        let id = job.current.unwrap();
        let mut job: Schedule = serde_json::from_value(stored(&job).ok().unwrap()).unwrap();
        assert_eq!(
            job.handoffs("customer-one", true, at).ok().unwrap()["items"][0]["execution_id"],
            json!(id)
        );
        assert!(job.handoffs("customer-two", true, at).is_err());
        let expired = at + Duration::seconds(6);
        job.advance(true, expired);
        assert_eq!(
            job.handoffs("customer-one", true, expired).ok().unwrap(),
            json!({"items":[]})
        );
        assert_eq!(job.current, Some(id));
        assert_eq!(job.executions[1].state, "scheduled");
        let resolution = Resolution {
            outcome: "no_reservation".into(),
            evidence_ref: "provider-attestation".into(),
            evidence_kind: "provider_terminal_no_reservation".into(),
        };
        assert!(resolution.valid());
        assert!(
            job.resolve(id, resolution.clone(), "manager", expired)
                .is_ok()
        );
        let audit = job.audit.len();
        assert!(job.resolve(id, resolution, "manager", expired).is_ok());
        assert_eq!(job.audit.len(), audit);
        assert_eq!(job.executions[1].state, "missed");
        assert_eq!(job.executions[2].state, "scheduled");
        spec.occurrences[1].at = at;
        assert!(!spec.valid());
    }
}
