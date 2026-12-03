//! Fresh-start Booking Crawl. A worker invocation can be ambiguous. Its durable intent
//! has no retry path; only a manager can release fallback after uncertainty.
use axum::http::StatusCode;
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, Duration, NaiveDate, Utc};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{Request, body::Bytes, client::conn::http1};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use uuid::Uuid;

use crate::{
    Service,
    booking::{Action, JOB, Operation, iso, parse_instant, safe_id},
    label,
    management::Failure,
};

type Result<T> = std::result::Result<T, Failure>;
const MARGIN: i64 = 120;
const WORKER: &str = "booking-agent-";
const PROXY: &str = "booking-proxy-";
pub(crate) fn owned_worker_key(k: &str) -> bool {
    k.strip_prefix(WORKER)
        .is_some_and(|id| Uuid::parse_str(id).is_ok())
}
pub(crate) fn owned_proxy_key(k: &str) -> bool {
    k.strip_prefix(PROXY)
        .is_some_and(|id| Uuid::parse_str(id).is_ok())
}
fn unavailable<T>(_: T) -> Failure {
    Failure::UNAVAILABLE
}

pub(crate) struct ClaimGuard<'a> {
    pub(crate) key: &'a str,
    pub(crate) record: &'a Value,
    pub(crate) owner: Uuid,
    pub(crate) deadline: DateTime<Utc>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CrawlConfig {
    profile: String,
    profile_uid: String,
    proxy_template: String,
}
impl CrawlConfig {
    pub(crate) fn valid(&self) -> bool {
        label(&self.profile) && !self.profile_uid.is_empty() && label(&self.proxy_template)
    }
    pub(crate) fn overlaps_identity(&self, name: &str, uid: &str) -> bool {
        self.profile == name || self.profile_uid == uid
    }

    pub(crate) fn uid_for(&self, profile: &str) -> Option<&str> {
        (self.profile == profile).then_some(&self.profile_uid)
    }
}

#[derive(Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Visit {
    visit_date: String,
}
#[derive(Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Occurrence {
    #[serde(deserialize_with = "parse_instant")]
    at: DateTime<Utc>,
    input: Visit,
}
#[derive(PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Spec {
    #[serde(default = "crawl")]
    mode: String,
    runtime_profile: String,
    sandbox_policy: Value,
    guardrail_proxy_key: Option<String>,
    proxy_template: Option<String>,
    warmup_seconds: i64,
    execution_window_seconds: i64,
    occurrences: Vec<Occurrence>,
}
fn crawl() -> String {
    "crawl".into()
}
impl Spec {
    fn valid(&self) -> bool {
        self.mode == "crawl"
            && label(&self.runtime_profile)
            && self.sandbox_policy.is_object()
            && (1..=3600).contains(&self.warmup_seconds)
            && (1..=3600).contains(&self.execution_window_seconds)
            && (1..=32).contains(&self.occurrences.len())
            && matches!((&self.proxy_template,&self.guardrail_proxy_key),(Some(k),None)|(None,Some(k)) if label(k) && !owned_proxy_key(k))
            && self.occurrences.iter().all(|r| {
                r.input.visit_date.len() == 10
                    && NaiveDate::parse_from_str(&r.input.visit_date, "%Y-%m-%d")
                        .is_ok_and(|d| d.format("%Y-%m-%d").to_string() == r.input.visit_date)
            })
            && self.occurrences.windows(2).all(|a| {
                a[1].at - a[0].at
                    >= Duration::seconds(self.execution_window_seconds + self.warmup_seconds)
            })
    }
}

#[derive(PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Resolution {
    outcome: String,
    evidence_ref: String,
}
#[derive(Deserialize, Serialize)]
struct Execution {
    id: Uuid,
    at: DateTime<Utc>,
    deadline: DateTime<Utc>,
    state: String,
    generation: u64,
    slot: Option<u8>,
    worker_key: String,
    proxy_key: String,
    ready_at: Option<DateTime<Utc>>,
    dispatched_at: Option<DateTime<Utc>>,
    result_at: Option<DateTime<Utc>>,
    dispatch_ticket_hash: Option<String>,
    cleanup: String,
    confirmation_id: Option<String>,
    resolution: Option<Resolution>,
}
impl Execution {
    fn finish(&mut self, outcome: &str, now: DateTime<Utc>) {
        self.state = outcome.into();
        self.result_at = Some(now);
        self.dispatch_ticket_hash = None;
        if self.generation > 0 {
            self.cleanup = "pending".into();
        }
    }
}
#[derive(Deserialize, Serialize)]
struct Job {
    kind: String,
    id: Uuid,
    key: String,
    state: String,
    spec: Spec,
    pins: Value,
    current: Option<Uuid>,
    winner: Option<Uuid>,
    executions: Vec<Execution>,
    audit: Vec<Value>,
}
impl Job {
    fn storage_key(&self) -> String {
        format!("{JOB}{}", self.key)
    }
    fn view(&self) -> Value {
        let next = self
            .executions
            .iter()
            .find(|r| r.state == "scheduled" || r.state == "warming");
        json!({"id":self.id,"key":self.key,"state":self.state,"occurrences":self.spec.occurrences.iter().map(|r|iso(r.at)).collect::<Vec<_>>(),
          "current_execution_id":self.current,"winning_execution_id":self.winner,
          "next_eligible_at":next.filter(|_|self.state=="active").map(|r|iso(r.at)),
          "possible_in_flight":self.executions.iter().any(|r|matches!(r.state.as_str(),"dispatching"|"uncertain"|"needs_user_action") || (r.state=="cancelled" && r.dispatched_at.is_some() && r.resolution.is_none()))})
    }
    fn list(&self, limit: usize, cursor: Option<&str>) -> Result<Value> {
        if !(1..=32).contains(&limit) {
            return Err(Failure::PAGINATION);
        }
        let start = match cursor {
            None => 0,
            Some(raw) => {
                raw.strip_prefix(&format!("{}.", self.id))
                    .and_then(|i| i.parse::<usize>().ok())
                    .filter(|i| *i < self.executions.len())
                    .ok_or(Failure::PAGINATION)?
                    + 1
            }
        };
        let items:Vec<_>=self.executions.iter().enumerate().skip(start).take(limit).map(|(i,r)|json!({
            "id":r.id,"ordinal":i,"state":r.state,"scheduled_at":iso(r.at),"deadline":iso(r.deadline),
            "ready_at":r.ready_at.map(iso),"dispatched_at":r.dispatched_at.map(iso),"result_at":r.result_at.map(iso),
            "readiness_lag_ms":r.ready_at.map(|at|(at-r.at).num_milliseconds().max(0)),"dispatch_lag_ms":r.dispatched_at.map(|at|(at-r.at).num_milliseconds()),
            "confirmation_id":r.confirmation_id,"cleanup":r.cleanup,"generation":r.generation,"worker_key":r.worker_key,"proxy_key":r.proxy_key,
            "resolution":r.resolution.as_ref().map(|v|&v.outcome)
        })).collect();
        Ok(
            json!({"items":items,"next_cursor":(start+limit<self.executions.len()).then(||format!("{}.{}",self.id,start+limit-1))}),
        )
    }
    fn settle(&mut self, now: DateTime<Utc>) {
        if self.state != "active" {
            return;
        }
        for row in &mut self.executions {
            if matches!(row.state.as_str(), "scheduled" | "warming") && row.deadline <= now {
                if self.current == Some(row.id) {
                    self.current = None;
                }
                row.finish("missed", now);
            }
        }
        if !self
            .executions
            .iter()
            .any(|r| matches!(r.state.as_str(), "scheduled" | "warming" | "dispatching"))
        {
            self.state = "exhausted".into();
        }
    }
    fn conclude(&mut self, i: usize, outcome: &str, now: DateTime<Utc>) {
        self.executions[i].finish(outcome, now);
        let id = self.executions[i].id;
        self.audit
            .push(json!({"at":iso(now),"transition":outcome,"execution_id":id}));
        if matches!(outcome, "uncertain" | "needs_user_action") {
            self.state = "paused".into();
            self.current = Some(id);
            return;
        }
        self.state = "active".into();
        self.current = None;
        if outcome == "confirmed" {
            self.winner = Some(id);
            self.state = "confirmed".into();
            for r in &mut self.executions {
                if r.state == "scheduled" {
                    r.finish("suppressed", now);
                }
            }
        } else {
            self.settle(now);
        }
    }
    fn record_result(
        &mut self,
        id: Uuid,
        generation: u64,
        reply: Option<Value>,
        now: DateTime<Utc>,
    ) -> bool {
        let Some(i) = self.executions.iter().position(|r| r.id == id) else {
            return false;
        };
        let row = &self.executions[i];
        if self.current != Some(id)
            || self.state != "active"
            || row.state != "dispatching"
            || row.generation != generation
        {
            return false;
        }
        let reply = reply.filter(|_| now < row.deadline).unwrap_or(Value::Null);
        let confirmation = reply["confirmation_id"]
            .as_str()
            .or(reply["confirmation"].as_str());
        let outcome = match reply["status"].as_str() {
            Some("confirmed")
                if confirmation.is_some_and(safe_id)
                    && (reply.get("confirmation").is_none()
                        || reply.get("confirmation_id").is_none()
                        || reply["confirmation"] == reply["confirmation_id"]) =>
            {
                self.executions[i].confirmation_id = confirmation.map(str::to_owned);
                "confirmed"
            }
            Some(v @ ("unavailable" | "pre_submission_failed" | "needs_user_action")) => v,
            _ => "uncertain",
        };
        self.conclude(i, outcome, now);
        true
    }
}

impl Service {
    async fn crawl_pins(&self, spec: &Spec, required: DateTime<Utc>) -> Result<Value> {
        let cfg = self
            .config
            .booking
            .as_ref()
            .and_then(|b| b.crawl.as_ref())
            .ok_or(Failure::INVALID)?;
        if !spec.valid()
            || cfg.profile != spec.runtime_profile
            || spec.sandbox_policy != self.config.sandbox_selector
            || self.config.sessions.is_some()
        {
            return Err(Failure::INVALID);
        }
        let profile = self
            .profile(&cfg.profile, &cfg.profile_uid)
            .await?
            .ok_or(Failure::INVALID)?;
        let broker_key = self.config.broker_selector["key"]
            .as_str()
            .ok_or(Failure::INVALID)?;
        let broker_version = self.config.broker_selector["version"]
            .as_u64()
            .ok_or(Failure::INVALID)?;
        let proxy = if let Some(name) = &spec.proxy_template {
            if name != &cfg.proxy_template {
                return Err(Failure::INVALID);
            }
            let template = self.config.dynamic_proxy.as_ref().ok_or(Failure::INVALID)?;
            let artifact = self
                .store
                .catalog_get(
                    &self.config.tenant,
                    &format!("policy-version#{broker_key}#{broker_version:016}"),
                )
                .await
                .map_err(unavailable)?
                .ok_or(Failure::INVALID)?;
            if artifact["engine"] != "dogwood" {
                return Err(Failure::INVALID);
            }
            json!({"template":template,"broker":artifact["sha256"]})
        } else if spec.guardrail_proxy_key.as_deref() == Some(self.config.proxy_key.as_str()) {
            if self.config.proxy_deadline < required {
                return Err(Failure::INVALID);
            }
            json!({"id":self.config.proxy_id,"broker":self.config.broker_policy})
        } else {
            let key = spec
                .guardrail_proxy_key
                .as_deref()
                .ok_or(Failure::INVALID)?;
            let p = self
                .store
                .catalog_get(&self.config.tenant, &format!("proxy#{key}"))
                .await
                .map_err(unavailable)?
                .filter(crate::catalog::proxy_active)
                .ok_or(Failure::INVALID)?;
            let expiry: DateTime<Utc> =
                serde_json::from_value(p["expires_at"].clone()).map_err(unavailable)?;
            if expiry < required || p["spec"]["policy"] != self.config.broker_selector {
                return Err(Failure::INVALID);
            }
            json!({"id":p["id"],"broker":p["broker_policy"]})
        };
        let key = spec.sandbox_policy["key"]
            .as_str()
            .ok_or(Failure::INVALID)?;
        let version = spec.sandbox_policy["version"]
            .as_u64()
            .ok_or(Failure::INVALID)?;
        let sandbox = self
            .store
            .catalog_get(
                &self.config.tenant,
                &format!("policy-version#{key}#{version:016}"),
            )
            .await
            .map_err(unavailable)?
            .map(|p| p["sha256"].clone())
            .unwrap_or_else(|| self.config.sandbox_policy["sha256"].clone());
        Ok(
            json!({"profile_uid":cfg.profile_uid,"profile":format!("{:x}",Sha256::digest(profile.to_string())),"proxy":proxy,"sandbox_digest":sandbox}),
        )
    }

    pub(crate) async fn new_crawl(
        &self,
        key: &str,
        body: Value,
        now: DateTime<Utc>,
    ) -> Result<(Value, Value)> {
        let spec: Spec = serde_json::from_value(body).map_err(|_| Failure::INVALID)?;
        if !spec.valid() || spec.occurrences[0].at < now {
            return Err(Failure::INVALID);
        }
        let required = spec.occurrences.last().unwrap().at
            + Duration::seconds(spec.execution_window_seconds + MARGIN);
        if required > now + Duration::days(30) {
            return Err(Failure::INVALID);
        }
        let pins = self.crawl_pins(&spec, required).await?;
        let rows = spec
            .occurrences
            .iter()
            .map(|occ| {
                let id = Uuid::new_v4();
                Execution {
                    id,
                    at: occ.at,
                    deadline: occ.at + Duration::seconds(spec.execution_window_seconds),
                    state: "scheduled".into(),
                    worker_key: format!("{WORKER}{id}"),
                    proxy_key: spec
                        .guardrail_proxy_key
                        .clone()
                        .unwrap_or_else(|| format!("{PROXY}{id}")),
                    generation: 0,
                    slot: None,
                    ready_at: None,
                    dispatched_at: None,
                    result_at: None,
                    dispatch_ticket_hash: None,
                    cleanup: "none".into(),
                    confirmation_id: None,
                    resolution: None,
                }
            })
            .collect();
        let job = Job {
            kind: crawl(),
            id: Uuid::new_v4(),
            key: key.into(),
            state: "active".into(),
            spec,
            pins,
            current: None,
            winner: None,
            executions: rows,
            audit: vec![json!({"at":iso(now),"transition":"accepted"})],
        };
        Ok((json!(job), job.view()))
    }

    pub(crate) async fn crawl_action(
        &self,
        op: &Operation,
        key: &str,
        record: &Value,
        now: DateTime<Utc>,
    ) -> Result<Option<(StatusCode, Value)>> {
        let mut job: Job = serde_json::from_value(record.clone()).map_err(unavailable)?;
        let status = match &op.action {
            Action::Put { body } => {
                return if serde_json::from_value::<Spec>(body.clone()).is_ok_and(|s| s == job.spec)
                {
                    Ok(Some((StatusCode::OK, job.view())))
                } else {
                    Err(Failure::CONFLICT)
                };
            }
            Action::Get => return Ok(Some((StatusCode::OK, job.view()))),
            Action::List { limit, cursor } => {
                return Ok(Some((StatusCode::OK, job.list(*limit, cursor.as_deref())?)));
            }
            Action::Handoffs { .. } => return Err(Failure::MISSING),
            Action::Cancel => {
                if matches!(job.state.as_str(), "active" | "paused") {
                    for r in &mut job.executions {
                        if matches!(
                            r.state.as_str(),
                            "scheduled"
                                | "warming"
                                | "dispatching"
                                | "uncertain"
                                | "needs_user_action"
                        ) {
                            r.finish("cancelled", now);
                        }
                    }
                    job.current = None;
                    job.state = "cancelled".into();
                    job.audit
                        .push(json!({"at":iso(now),"transition":"cancelled"}));
                }
                StatusCode::ACCEPTED
            }
            Action::Resolve { id, body } => {
                let resolution: Resolution =
                    serde_json::from_value(body.clone()).map_err(|_| Failure::INVALID)?;
                if !safe_id(&resolution.evidence_ref)
                    || !matches!(resolution.outcome.as_str(), "confirmed" | "no_reservation")
                {
                    return Err(Failure::INVALID);
                }
                let i = job
                    .executions
                    .iter()
                    .position(|r| r.id == *id)
                    .ok_or(Failure::MISSING)?;
                if let Some(prev) = &job.executions[i].resolution {
                    return if prev == &resolution {
                        Ok(Some((StatusCode::OK, job.view())))
                    } else {
                        Err(Failure::CONFLICT)
                    };
                }
                if job.state != "paused" || job.current != Some(*id) {
                    return Err(Failure::CONFLICT);
                }
                job.conclude(i, &resolution.outcome, now);
                job.audit.push(json!({"at":iso(now),"execution_id":id,"transition":"manager_resolution","actor":format!("{:x}",Sha256::digest(op.caller.as_bytes())),"evidence_ref":resolution.evidence_ref}));
                job.executions[i].resolution = Some(resolution);
                StatusCode::OK
            }
        };
        let next = json!(job);
        let committed = next == *record
            || self
                .store
                .catalog_commit(&self.config.tenant, key, Some(record), &next, None)
                .await
                .map_err(unavailable)?;
        Ok(committed.then(|| (status, job.view())))
    }

    async fn claim_slot(&self, job: &mut Job, index: usize, record: &Value) -> Result<bool> {
        let storage = job.storage_key();
        for slot in 0..2 {
            let key = format!("booking-claim-slot#{slot}");
            let previous = self
                .store
                .catalog_get(&self.config.tenant, &key)
                .await
                .map_err(unavailable)?;
            let now = Utc::now();
            if previous
                .as_ref()
                .and_then(|v| v["until"].as_i64())
                .is_some_and(|t| t > now.timestamp_millis())
            {
                continue;
            }
            let row = &mut job.executions[index];
            if now >= row.deadline {
                return Ok(false);
            }
            row.generation += 1;
            row.slot = Some(slot);
            row.state = "warming".into();
            job.current = Some(row.id);
            job.audit.push(json!({"at":iso(now),"execution_id":row.id,"generation":row.generation,"transition":"claimed"}));
            let owner = json!({"id":row.id,"until":row.deadline.timestamp_millis()});
            // A cancellation, peer claimant or store replacement fences both writes.
            self.store
                .catalog_compare_and_swap(
                    &self.config.tenant,
                    &storage,
                    Some(record),
                    &json!(job),
                    Some((&key, previous.as_ref(), &owner)),
                    &[],
                )
                .await
                .map_err(unavailable)?;
            // Even when a competitor wins, this stale job must not be committed below.
            return Ok(true);
        }
        Ok(false)
    }

    async fn release_slot(&self, row: &Execution) -> Result<()> {
        if let Some(slot) = row.slot {
            let key = format!("booking-claim-slot#{slot}");
            if let Some(old) = self
                .store
                .catalog_get(&self.config.tenant, &key)
                .await
                .map_err(unavailable)?
                && old["id"] == json!(row.id)
            {
                self.store
                    .catalog_commit(
                        &self.config.tenant,
                        &key,
                        Some(&old),
                        &json!({"until":0}),
                        None,
                    )
                    .await
                    .map_err(unavailable)?;
            }
        }
        Ok(())
    }

    async fn ensure_crawl_worker(
        &self,
        job: &Job,
        index: usize,
        guard: &ClaimGuard<'_>,
    ) -> Result<acp_pilot_lifecycle::Reservation> {
        let row = &job.executions[index];
        let ttl = job.spec.execution_window_seconds + job.spec.warmup_seconds + MARGIN;
        if job.spec.proxy_template.is_some() {
            let op=serde_json::from_value(json!({"tenant":self.config.tenant,"roles":["manager"],"method":"PUT","collection":"guardrail-proxies","key":row.proxy_key,"versions":false,
                "body":{"policy":self.config.broker_selector,"ttl_seconds":ttl+60}})).map_err(unavailable)?;
            let (_, proxy) = self.proxy(&op, Some(guard)).await?;
            if proxy["status"] != "ready" {
                return Err(Failure::UNAVAILABLE);
            }
        }
        let spec = json!({"ttl_seconds":ttl,"runtime_profile":job.spec.runtime_profile,"sandbox_policy":job.spec.sandbox_policy,"guardrail_proxy_key":row.proxy_key});
        let op=serde_json::from_value(json!({"tenant":self.config.tenant,"caller":"booking-scheduler","roles":["manager"],"key":row.worker_key,"request_id":row.id,"method":"PUT","body_base64":STANDARD.encode(spec.to_string())})).map_err(unavailable)?;
        Ok(self.create(&op, Some(guard)).await?.0)
    }

    async fn cleanup_crawl(&self, job: &Job, index: usize, record: &Value) -> Result<bool> {
        let row = &job.executions[index];
        if let Some(worker) = self
            .store
            .get(&self.config.tenant, &row.worker_key)
            .await
            .map_err(unavailable)?
        {
            if worker.wire_fields["booking_owner"] != json!(row.id) {
                return Err(Failure::CONFLICT);
            }
            if !worker.cleaned {
                let op=serde_json::from_value(json!({"tenant":self.config.tenant,"caller":"booking-scheduler","roles":["manager"],"key":row.worker_key,"request_id":row.id,"method":"DELETE"})).map_err(unavailable)?;
                self.revoke(&op, Some(row.id)).await?;
                return Ok(false);
            }
        }
        if job.spec.proxy_template.is_some()
            && let Some(proxy) = self
                .store
                .catalog_get(&self.config.tenant, &format!("proxy#{}", row.proxy_key))
                .await
                .map_err(unavailable)?
        {
            if proxy["booking_owner"] != json!(row.id) {
                return Err(Failure::CONFLICT);
            }
            if !matches!(proxy["status"].as_str(), Some("expired" | "terminated")) {
                let op=serde_json::from_value(json!({"tenant":self.config.tenant,"roles":["manager"],"method":"DELETE","collection":"guardrail-proxies","key":row.proxy_key,"versions":false})).map_err(unavailable)?;
                let key = job.storage_key();
                let owner = ClaimGuard {
                    key: &key,
                    record,
                    owner: row.id,
                    deadline: row.deadline,
                };
                self.proxy(&op, Some(&owner)).await?;
                return Ok(false);
            }
        }
        self.release_slot(row).await?;
        Ok(true)
    }

    pub(crate) async fn advance_crawl(self: &Arc<Self>, record: &Value) -> Result<()> {
        let mut job: Job = serde_json::from_value(record.clone()).map_err(unavailable)?;
        let storage = job.storage_key();
        for i in 0..job.executions.len() {
            if job.executions[i].cleanup == "pending" {
                match self.cleanup_crawl(&job, i, record).await {
                    Ok(true) => job.executions[i].cleanup = "done".into(),
                    Ok(false) => (),
                    Err(_) => eprintln!(
                        "booking cleanup deferred execution={}",
                        job.executions[i].id
                    ),
                }
            }
        }
        let now = Utc::now();
        let mut send = None;
        job.settle(now);
        if job.state == "active"
            && let Some(i) = job
                .executions
                .iter()
                .position(|r| matches!(r.state.as_str(), "scheduled" | "warming" | "dispatching"))
        {
            let r = &job.executions[i];
            match r.state.as_str() {
                "scheduled" if now >= r.at - Duration::seconds(job.spec.warmup_seconds) => {
                    if self.claim_slot(&mut job, i, record).await? {
                        return Ok(());
                    }
                }
                "warming" => {
                    let guard = ClaimGuard {
                        key: &storage,
                        record,
                        owner: r.id,
                        deadline: r.deadline + Duration::seconds(MARGIN),
                    };
                    match self.crawl_pins(&job.spec, guard.deadline).await {
                        Ok(pins) if pins == job.pins => {
                            let worker = self.ensure_crawl_worker(&job, i, &guard).await;
                            if let Ok(worker) = worker
                                && self.route_ready(&worker).await?
                            {
                                let row = &mut job.executions[i];
                                row.ready_at.get_or_insert(now);
                                if Utc::now() >= row.at && Utc::now() < row.deadline {
                                    let ticket = Uuid::new_v4().to_string();
                                    row.state = "dispatching".into();
                                    row.dispatched_at = Some(Utc::now());
                                    row.dispatch_ticket_hash =
                                        Some(format!("{:x}", Sha256::digest(ticket.as_bytes())));
                                    job.audit.push(json!({"at":row.dispatched_at,"transition":"dispatch_intent","execution_id":row.id,"generation":row.generation}));
                                    send = Some((row.id, row.generation, row.deadline, ticket));
                                }
                            }
                        }
                        Err(Failure::UNAVAILABLE) => return Err(Failure::UNAVAILABLE),
                        _ => job.conclude(i, "pre_submission_failed", now),
                    }
                }
                "dispatching" if r.deadline <= now => job.conclude(i, "uncertain", now),
                _ => (),
            }
        }
        let value = json!(job);
        if value == *record {
            return Ok(());
        }
        if self
            .store
            .catalog_commit(&self.config.tenant, &storage, Some(record), &value, None)
            .await
            .map_err(unavailable)?
            && let Some((id, generation, deadline, ticket)) = send
        {
            let service = self.clone();
            tokio::spawn(async move {
                let result = service
                    .dispatch_crawl(&job.key, id, generation, &ticket, deadline)
                    .await
                    .ok();
                if service
                    .complete_crawl(&storage, id, generation, result)
                    .await
                    .is_err()
                {
                    eprintln!("booking result deferred execution={id}");
                }
            });
        }
        Ok(())
    }

    async fn complete_crawl(
        &self,
        storage: &str,
        id: Uuid,
        generation: u64,
        reply: Option<Value>,
    ) -> Result<()> {
        for _ in 0..8 {
            let record = self
                .store
                .catalog_get(&self.config.tenant, storage)
                .await
                .map_err(unavailable)?
                .ok_or(Failure::MISSING)?;
            let mut job: Job = serde_json::from_value(record.clone()).map_err(unavailable)?;
            if !job.record_result(id, generation, reply.clone(), Utc::now()) {
                return Ok(());
            }
            if self
                .store
                .catalog_commit(
                    &self.config.tenant,
                    storage,
                    Some(&record),
                    &json!(job),
                    None,
                )
                .await
                .map_err(unavailable)?
            {
                return Ok(());
            }
        }
        Err(Failure::CONFLICT)
    }

    async fn dispatch_crawl(
        &self,
        key: &str,
        id: Uuid,
        generation: u64,
        ticket: &str,
        deadline: DateTime<Utc>,
    ) -> Result<Value> {
        let budget = (deadline - Utc::now()).to_std().map_err(unavailable)?;
        tokio::time::timeout(budget, async {
            let uds = tokio::net::UnixStream::connect(
                self.config.socket.with_file_name("booking-ingress.sock"),
            )
            .await
            .map_err(unavailable)?;
            let (mut sender, connection) = http1::handshake(TokioIo::new(uds))
                .await
                .map_err(unavailable)?;
            tokio::spawn(async move {
                let _ = connection.await;
            });
            let request = Request::post("/simulate")
                .header("host", "booking.internal")
                .header("authorization", format!("Bearer {ticket}"))
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(
                    json!({"key":key,"id":id,"generation":generation}).to_string(),
                )))
                .map_err(unavailable)?;
            let reply = sender.send_request(request).await.map_err(unavailable)?;
            if reply.status() != StatusCode::OK {
                return Err(Failure::UNAVAILABLE);
            }
            let body = Limited::new(reply.into_body(), 16384)
                .collect()
                .await
                .map_err(unavailable)?
                .to_bytes();
            serde_json::from_slice(&body).map_err(unavailable)
        })
        .await
        .map_err(unavailable)?
    }

    pub(crate) async fn authorize_crawl(
        &self,
        key: &str,
        id: Uuid,
        generation: u64,
        ticket: &str,
    ) -> Result<Value> {
        if !label(key) {
            return Err(Failure::DENIED);
        }
        let storage = format!("{JOB}{key}");
        let record = self
            .store
            .catalog_get(&self.config.tenant, &storage)
            .await
            .map_err(unavailable)?
            .ok_or(Failure::DENIED)?;
        let mut job: Job = serde_json::from_value(record.clone()).map_err(|_| Failure::DENIED)?;
        let digest = format!("{:x}", Sha256::digest(ticket.as_bytes()));
        let Some(i) = job.executions.iter().position(|r| {
            r.id == id
                && r.generation == generation
                && r.state == "dispatching"
                && r.dispatch_ticket_hash.as_ref() == Some(&digest)
        }) else {
            return Err(Failure::DENIED);
        };
        let row = &job.executions[i];
        if job.current != Some(id) || job.state != "active" || row.deadline <= Utc::now() {
            return Err(Failure::DENIED);
        }
        let worker = self.load(&row.worker_key).await?;
        if worker.wire_fields["booking_owner"] != json!(id) || !self.route_ready(&worker).await? {
            return Err(Failure::DENIED);
        }
        let profile = self
            .profile(&worker.resource.spec.runtime_profile, &worker.profile_uid)
            .await?
            .ok_or(Failure::DENIED)?;
        let port = profile["port"]
            .as_u64()
            .and_then(|v| u16::try_from(v).ok())
            .ok_or(Failure::DENIED)?;
        let address = self
            .worker_service_address(&worker, port)
            .await?
            .ok_or(Failure::DENIED)?;
        if !self.binding_current(&worker).await? || Utc::now() >= row.deadline {
            return Err(Failure::DENIED);
        }
        let route = json!({"address":address.ip().to_string(),"port":port,"deadline":iso(row.deadline),"visit_date":job.spec.occurrences[i].input.visit_date});
        job.executions[i].dispatch_ticket_hash = None;
        if !self
            .store
            .catalog_commit(
                &self.config.tenant,
                &storage,
                Some(&record),
                &json!(job),
                None,
            )
            .await
            .map_err(unavailable)?
        {
            return Err(Failure::DENIED);
        }
        Ok(route)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dispatching(now: DateTime<Utc>) -> Job {
        let id = Uuid::new_v4();
        serde_json::from_value(json!({
            "kind":"crawl","id":Uuid::new_v4(),"key":"confirmation","state":"active",
            "spec":{"runtime_profile":"booking-simulator-v1","sandbox_policy":{"key":"sandbox","version":1},
                    "guardrail_proxy_key":"external","warmup_seconds":5,"execution_window_seconds":5,
                    "occurrences":[{"at":iso(now),"input":{"visit_date":"2027-01-11"}}]},
            "pins":{},"current":id,"winner":null,"audit":[],
            "executions":[{"id":id,"at":iso(now),"deadline":iso(now+Duration::seconds(5)),
                "state":"dispatching","generation":2,"worker_key":format!("{WORKER}{id}"),
                "proxy_key":"external","dispatched_at":iso(now),"cleanup":"none"}]})).unwrap()
    }

    #[tokio::test]
    #[ignore = "requires a disposable DynamoDB Local endpoint"]
    async fn pending_cleanup_allows_fallback_only_with_a_free_slot() {
        use acp_pilot_lifecycle::store::Store;
        let endpoint = std::env::var("PILOT_DYNAMODB_ENDPOINT").unwrap();
        let table = format!("booking-cleanup-{}", Uuid::new_v4());
        let identity = Store::bootstrap(&endpoint, table.clone()).await.unwrap();
        let store = Store::local(&endpoint, table.clone(), identity).unwrap();
        let tenant = "fixture";
        let now = DateTime::from_timestamp_millis(Utc::now().timestamp_millis()).unwrap();
        let later = now + Duration::minutes(5);
        let service = Arc::new(Service {
            store,
            config: serde_json::from_value(json!({
                "tenant":tenant,"namespace":"workers","profile":"worker","profile_uid":"profile",
                "service_account":"worker","exchange_audience":"exchange","kubernetes_issuer":"issuer",
                "cluster_id":"fixture","audience":"broker","agent_domain":"fixture.invalid",
                "proxy_key":"shared","proxy_id":Uuid::new_v4(),"proxy_deadline":iso(later),
                "broker_selector":{},"sandbox_selector":{},"broker_policy":{},"sandbox_policy":{},
                "proxy_url":"https://fixture.invalid","proxy_namespace":"proxies","proxy_port":443,
                "passport_url":"https://fixture.invalid","gateway_namespace":"gateway",
                "dynamo_endpoint":endpoint,"dynamo_table":table,"dynamo_store_identity":identity,
                "socket":"/unused","internal_token_file":"/unused"
            })).unwrap(),
            kube: kube::Client::try_from(kube::Config::new("http://127.0.0.1:1".parse().unwrap())).unwrap(),
            token: String::new(),
            renewal_key: None,
            validator_slots: tokio::sync::Semaphore::new(1),
        });
        let previous = now - Duration::minutes(10);
        let mut job = dispatching(previous);
        job.spec.guardrail_proxy_key = None;
        job.spec.proxy_template = Some("disposable".into());
        job.spec.execution_window_seconds = 300;
        job.spec.occurrences.push(Occurrence {
            at: now,
            input: Visit {
                visit_date: "2027-01-12".into(),
            },
        });
        job.current = None;
        let old = &mut job.executions[0];
        old.deadline = previous + Duration::minutes(5);
        old.finish("unavailable", previous + Duration::seconds(1));
        old.slot = Some(0);
        let old_id = old.id;
        old.proxy_key = format!("{PROXY}{old_id}");
        let old_proxy = format!("proxy#{}", old.proxy_key);
        let mut next = dispatching(now).executions.remove(0);
        next.state = "scheduled".into();
        next.generation = 0;
        next.dispatched_at = None;
        next.deadline = later;
        let next_id = next.id;
        job.executions.push(next);
        let key = job.storage_key();
        let record = json!(job);
        // A conflicting owner must never be cleaned. Occupy both slots to exercise
        // the normal claim limit on the same reconciliation path as cleanup failure.
        let held = json!({"id":Uuid::new_v4(),"until":later.timestamp_millis()});
        let other = json!({"id":Uuid::new_v4(),"until":later.timestamp_millis()});
        let foreign = json!({"booking_owner":Uuid::new_v4(),"status":"ready"});
        let slot0 = "booking-claim-slot#0";
        let slot1 = "booking-claim-slot#1";
        for (k, v) in [
            (key.as_str(), &record),
            (old_proxy.as_str(), &foreign),
            (slot0, &held),
            (slot1, &other),
        ] {
            assert!(
                service
                    .store
                    .catalog_commit(tenant, k, None, v, None)
                    .await
                    .unwrap()
            );
        }
        service.advance_crawl(&record).await.unwrap();
        assert_eq!(
            service.store.catalog_get(tenant, &key).await.unwrap(),
            Some(record.clone())
        );
        assert!(
            service
                .store
                .catalog_commit(tenant, slot1, Some(&other), &json!({"until":0}), None)
                .await
                .unwrap()
        );
        service.advance_crawl(&record).await.unwrap();
        let saved = service
            .store
            .catalog_get(tenant, &key)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(saved["executions"][0]["cleanup"], "pending");
        assert_eq!(saved["executions"][1]["state"], "warming");
        assert_eq!(saved["executions"][1]["slot"], 1);
        assert_eq!(saved["current"], json!(next_id));
        assert_eq!(
            service.store.catalog_get(tenant, slot0).await.unwrap(),
            Some(held)
        );
        assert_eq!(
            service.store.catalog_get(tenant, &old_proxy).await.unwrap(),
            Some(foreign)
        );
    }

    #[test]
    fn crawl_results_require_current_execution_generation_and_original_deadline() {
        let now = Utc::now();
        let mut job = dispatching(now);
        let id = job.current.unwrap();
        let reply = || Some(json!({"status":"confirmed","confirmation":"SIMULATED-001"}));
        assert!(!job.record_result(Uuid::new_v4(), 2, reply(), now));
        assert!(!job.record_result(id, 1, reply(), now));
        assert_eq!(job.executions[0].state, "dispatching");
        let durable = json!(job);
        job.state = "cancelled".into();
        job.current = None;
        job.executions[0].finish("cancelled", now);
        assert!(!job.record_result(id, 2, reply(), now));
        assert!(job.winner.is_none());
        let mut restarted: Job = serde_json::from_value(durable.clone()).unwrap();
        let deadline = restarted.executions[0].deadline;
        assert!(restarted.record_result(id, 2, reply(), deadline));
        assert_eq!(restarted.state, "paused");
        assert_eq!(restarted.executions[0].state, "uncertain");
        assert!(restarted.winner.is_none());
        let mut conflicting: Job = serde_json::from_value(durable.clone()).unwrap();
        assert!(conflicting.record_result(
            id,
            2,
            Some(json!({"status":"confirmed","confirmation":"first","confirmation_id":"second"})),
            now
        ));
        assert_eq!(conflicting.state, "paused");
        assert!(conflicting.winner.is_none());
        let mut current: Job = serde_json::from_value(durable).unwrap();
        assert!(current.record_result(id, 2, reply(), now));
        assert_eq!(current.winner, Some(id));
        assert_eq!(
            current.executions[0].confirmation_id.as_deref(),
            Some("SIMULATED-001")
        );
        assert!(!current.record_result(id, 2, reply(), now));
    }
}
