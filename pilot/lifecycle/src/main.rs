mod access;
mod aws_broker;
mod booking;
mod booking_crawl;
mod catalog;
mod hud_placement;
mod hud_product;
mod management;
mod proxy;
mod reconcile;
mod renewal;
mod session;
mod session_write;
mod standalone;
mod warm;

use std::{
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use acp_pilot_lifecycle::store::Store;
use axum::{Router, routing::post};
use chrono::{DateTime, Utc};
use kube::Client;
use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

const fn default_max_ttl_seconds() -> i64 {
    86_400
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    hud_product: Option<hud_product::Config>,
    renewal: Option<renewal::Config>,
    booking: Option<booking::Booking>,
    tenant: String,
    namespace: String,
    profile: String,
    profile_uid: String,
    #[serde(default)]
    runtime_profiles: std::collections::BTreeMap<String, String>,
    default_worker: Option<String>,
    service_account: String,
    exchange_audience: String,
    kubernetes_issuer: String,
    cluster_id: String,
    audience: String,
    agent_domain: String,
    proxy_key: String,
    proxy_id: Uuid,
    proxy_deadline: DateTime<Utc>,
    broker_selector: Value,
    sandbox_selector: Value,
    broker_policy: Value,
    sandbox_policy: Value,
    proxy_url: String,
    proxy_namespace: String,
    proxy_port: u16,
    passport_url: String,
    gateway_namespace: String,
    dynamo_endpoint: String,
    dynamo_table: String,
    dynamo_store_identity: uuid::Uuid,
    socket: PathBuf,
    internal_token_file: PathBuf,
    #[serde(default)]
    accept_new: bool,
    #[serde(default = "default_max_ttl_seconds")]
    max_ttl_seconds: i64,
    policy_validators: Option<catalog::Validators>,
    standalone: Option<standalone::StandaloneConfig>,
    sessions: Option<session::Sessions>,
    dynamic_proxy: Option<proxy::Template>,
}

impl Config {
    fn valid_worker_profiles(&self) -> bool {
        let booking = self
            .booking
            .as_ref()
            .and_then(|booking| booking.crawl.as_ref());
        if self.profile_uid.is_empty()
            || booking.is_some_and(|b| b.overlaps_identity(&self.profile, &self.profile_uid))
        {
            return false;
        }
        let mut uids = std::collections::BTreeSet::from([self.profile_uid.as_str()]);
        if self.runtime_profiles.iter().any(|(name, uid)| {
            !label(name)
                || uid.is_empty()
                || name == &self.profile
                || !uids.insert(uid.as_str())
                || booking.is_some_and(|b| b.overlaps_identity(name, uid))
        }) {
            return false;
        }
        self.default_worker.as_ref().is_none_or(|name| {
            (name == &self.profile && self.renewal.is_none())
                || self.runtime_profiles.contains_key(name)
        })
    }

    fn managed_worker_profile(&self, name: &str, uid: &str, scoped: bool) -> bool {
        self.renewal.is_some()
            && if scoped {
                self.sessions
                    .as_ref()
                    .and_then(|s| s.profiles.get(name))
                    .is_some_and(|pinned| pinned == uid)
            } else {
                name == self.profile && uid == self.profile_uid
            }
    }
}

struct Service {
    config: Config,
    kube: Client,
    store: Store,
    token: String,
    renewal_key: Option<ring::signature::RsaKeyPair>,
    validator_slots: tokio::sync::Semaphore,
}

fn label(value: &str) -> bool {
    let bytes = value.as_bytes();
    let alnum = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    bytes.len() <= 63
        && bytes.first().is_some_and(alnum)
        && bytes.last().is_some_and(alnum)
        && bytes.iter().all(|b| alnum(b) || *b == b'-')
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let command = args.next().ok_or("configuration path required")?;
    match command.as_str() {
        "bootstrap-local" => {
            let endpoint = args.next().ok_or("endpoint required")?;
            let table = args.next().ok_or("table required")?;
            if args.next().is_some() {
                return Err("unexpected arguments".into());
            }
            println!("{}", Store::bootstrap(&endpoint, table).await?);
            return Ok(());
        }
        "bootstrap-hud-tenant" => {
            let endpoint = args.next().ok_or("endpoint required")?;
            let table = args.next().ok_or("table required")?;
            let tenant = args
                .next()
                .filter(|name| label(name))
                .ok_or("tenant required")?;
            if args.next().is_some() {
                return Err("unexpected arguments".into());
            }
            let identity = Store::bootstrap(&endpoint, table.clone()).await?;
            let store = Store::local(&endpoint, table, identity)?;
            let marker = serde_json::json!({"tenant":tenant, "version":1});
            let key = "hud-tenant#v1";
            if !store
                .catalog_commit(&tenant, key, None, &marker, None)
                .await?
                && store.catalog_get(&tenant, key).await?.as_ref() != Some(&marker)
            {
                return Err("conflicting HUD tenant enrollment".into());
            }
            println!("{identity}");
            return Ok(());
        }
        "inspect-local" => {
            let endpoint = args.next().ok_or("endpoint required")?;
            let table = args.next().ok_or("table required")?;
            let identity = args.next().ok_or("store UUID required")?.parse()?;
            let tenant = args.next().ok_or("tenant required")?;
            let key = args.next().ok_or("key required")?;
            if args.next().is_some() {
                return Err("unexpected arguments".into());
            }
            let store = Store::local(&endpoint, table, identity)?;
            let row = store
                .get(&tenant, &key)
                .await?
                .ok_or("reservation missing")?;
            let audit = store.audit(&tenant, row.resource.id).await?;
            println!("{}", serde_json::json!({"row":row,"audit":audit}));
            return Ok(());
        }
        _ => {}
    }
    let config: Config = serde_json::from_slice(&std::fs::read(command)?)?;
    let token = std::fs::read_to_string(&config.internal_token_file)?
        .trim()
        .to_owned();
    if token.len() < 32
        || token.chars().any(char::is_whitespace)
        || ![
            &config.tenant,
            &config.namespace,
            &config.profile,
            &config.service_account,
            &config.proxy_key,
            &config.gateway_namespace,
            &config.proxy_namespace,
        ]
        .iter()
        .all(|name| label(name))
        || config
            .booking
            .as_ref()
            .is_some_and(|booking| !booking.valid())
        || !config.agent_domain.split('.').all(label)
        || !(1..=default_max_ttl_seconds()).contains(&config.max_ttl_seconds)
        || !config.valid_worker_profiles()
        || config
            .hud_product
            .as_ref()
            .is_some_and(|hud| !hud.valid(&config))
        || config.policy_validators.as_ref().is_some_and(|validators| {
            !validators.valid_network_scopes(
                &config.namespace,
                &config.proxy_namespace,
                &config.gateway_namespace,
            )
        })
        || config.exchange_audience.is_empty()
        || config.sessions.as_ref().is_some_and(|sessions| {
            !sessions.valid(&config.namespace, &config.tenant, &config.proxy_namespace)
        })
        || config
            .standalone
            .as_ref()
            .and_then(|cfg| cfg.aws.as_ref())
            .is_some_and(|aws| !aws.valid(&config.audience))
    {
        return Err("invalid pilot configuration".into());
    }
    let renewal_key = match &config.renewal {
        Some(cfg) if cfg.valid() => Some(
            ring::signature::RsaKeyPair::from_pkcs8(&std::fs::read(&cfg.key_file)?)
                .map_err(|_| "invalid managed passport signing key")?,
        ),
        Some(_) => return Err("invalid managed passport configuration".into()),
        None => None,
    };
    let store = Store::local(
        &config.dynamo_endpoint,
        config.dynamo_table.clone(),
        config.dynamo_store_identity,
    )?;
    store.verify_native_tenant(&config.tenant).await?;
    let kube = Client::try_default().await?;
    // The socket directory is private to this Pod. EmptyDir survives container
    // restart, so remove a stale socket only when no process is listening.
    if let Ok(metadata) = std::fs::symlink_metadata(&config.socket) {
        if !metadata.file_type().is_socket() {
            return Err("pilot socket path is not a socket".into());
        }
        match tokio::net::UnixStream::connect(&config.socket).await {
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                std::fs::remove_file(&config.socket)?
            }
            _ => return Err("pilot socket already in use".into()),
        }
    }
    let listener = tokio::net::UnixListener::bind(&config.socket)?;
    std::fs::set_permissions(&config.socket, std::fs::Permissions::from_mode(0o660))?;
    let service = Arc::new(Service {
        config,
        store,
        kube,
        token,
        renewal_key,
        validator_slots: tokio::sync::Semaphore::new(4),
    });
    service
        .refresh_aws_generations()
        .await
        .map_err(|_| "AWS broker generation verification failed")?;
    let controller = Arc::clone(&service);
    tokio::spawn(async move {
        loop {
            controller.reconcile_hud_products().await;
            controller.reconcile_all().await;
            if controller.advance_booking().await.is_err() {
                eprintln!("booking reconciliation deferred");
            }
            controller.reconcile_proxies().await;
            controller.reconcile_network_assignments().await;
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
    let app = Router::new()
        .route("/internal/v1/hud-product", post(hud_product::handle))
        .route("/internal/v1/workers", post(management::handle))
        .route("/internal/v1/booking", post(booking::handle))
        .route("/internal/v1/access", post(access::handle))
        .route("/internal/v1/warm", post(warm::handle))
        .route(
            "/internal/v1/session-admission",
            post(session_write::handle),
        )
        .route("/internal/v1/catalog", post(catalog::handle))
        .route("/internal/v1/standalone", post(standalone::handle))
        .route("/internal/v1/aws-broker", post(aws_broker::handle))
        .with_state(service);
    axum::serve(listener, app).await?;
    Ok(())
}

#[cfg(test)]
mod profile_tests {
    use super::*;

    fn profile_settings() -> Value {
        serde_json::json!({
            "tenant":"acme", "namespace":"workers", "profile":"managed", "profile_uid":"managed-uid",
            "runtime_profiles":{"ordinary":"ordinary-uid", "extra":"extra-uid"}, "default_worker":"ordinary",
            "service_account":"worker", "exchange_audience":"exchange", "kubernetes_issuer":"issuer",
            "cluster_id":"test", "audience":"broker", "agent_domain":"agents.test", "proxy_key":"proxy",
            "proxy_id":Uuid::new_v4(), "proxy_deadline":Utc::now(), "broker_selector":{}, "broker_policy":{},
            "sandbox_selector":{}, "sandbox_policy":{}, "proxy_url":"http://proxy", "proxy_namespace":"brokers",
            "proxy_port":8080, "passport_url":"https://api", "gateway_namespace":"workers",
            "dynamo_endpoint":"http://dynamo", "dynamo_table":"test", "dynamo_store_identity":Uuid::new_v4(),
            "socket":"/tmp/pilot/socket", "internal_token_file":"/tmp/pilot/token",
            "booking":{"venues":{}, "crawl":{"profile":"booking","profile_uid":"booking-uid","proxy_template":"proxy"}},
            "renewal":{"key_file":"/tmp/pilot/key","issuer":"https://api","kid":"managed","ttl_seconds":300,
                       "renew_before_seconds":150}
        })
    }

    #[test]
    fn scoped_renewal_requires_the_admitted_profile_uid() {
        let mut settings = profile_settings();
        settings["sessions"] = serde_json::json!({"profiles":{"coach":"coach-uid","research":"research-uid"},"namespaces":["acme-scope"]});
        let mut cfg: Config = serde_json::from_value(settings).unwrap();
        assert!(cfg.managed_worker_profile("coach", "coach-uid", true));
        assert!(cfg.managed_worker_profile("research", "research-uid", true));
        assert!(!cfg.managed_worker_profile("coach", "research-uid", true));
        assert!(!cfg.managed_worker_profile("coach", "coach-uid", false));
        assert!(!cfg.managed_worker_profile("managed", "managed-uid", true));
        cfg.renewal = None;
        assert!(!cfg.managed_worker_profile("coach", "coach-uid", true));
    }

    #[test]
    fn managed_primary_ordinary_profiles_and_booking_use_separate_identities() {
        let base = profile_settings();
        let cfg: Config = serde_json::from_value(base.clone()).unwrap();
        assert!(cfg.valid_worker_profiles());
        assert!(cfg.managed_worker_profile("managed", "managed-uid", false));
        for (name, uid) in [
            ("ordinary", "ordinary-uid"),
            ("extra", "extra-uid"),
            ("booking", "booking-uid"),
            ("alias", "managed-uid"),
            ("managed", "stale-uid"),
        ] {
            assert!(!cfg.managed_worker_profile(name, uid, false));
        }
        for (key, value) in [
            ("default_worker", serde_json::json!("managed")),
            ("default_worker", serde_json::json!("booking")),
            (
                "runtime_profiles",
                serde_json::json!({"ordinary":"managed-uid"}),
            ),
            (
                "runtime_profiles",
                serde_json::json!({"ordinary":"booking-uid"}),
            ),
            (
                "runtime_profiles",
                serde_json::json!({"ordinary":"ordinary-uid","booking":"alias-uid"}),
            ),
            ("profile", serde_json::json!("booking")),
            ("profile_uid", serde_json::json!("booking-uid")),
        ] {
            let mut conflicting = base.clone();
            conflicting[key] = value;
            let cfg: Config = serde_json::from_value(conflicting).unwrap();
            assert!(!cfg.valid_worker_profiles(), "accepted conflicting {key}");
        }
    }
}
