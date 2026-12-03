use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_agent-dogwood-local");
const MEAN: &str = include_str!("../mean.dw");
const CHAT: &str = include_str!("../chat.dw");
const SEARCH: &str = include_str!("../web-search.dw");

fn validate(source: &str) -> i32 {
    let mut child = Command::new(BIN)
        .arg("validate")
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(source.as_bytes())
        .unwrap();
    child.wait().unwrap().code().unwrap()
}

#[test]
fn publication_cli_accepts_supported_policies_and_rejects_invalid_ones() {
    let denied = format!("{SEARCH}{}", SEARCH.replace("permit(", "forbid("));
    for source in [MEAN, CHAT, SEARCH, &denied] {
        assert_eq!(validate(source), 0);
    }
    for source in [
        "permit(".to_owned(),
        CHAT.replace("::\"chat\"", "::\"converse\""),
        MEAN.replace("::\"mean\", resource", "::\"unknown\", resource"),
        MEAN.replace("context.argumentCount", "context.unknown"),
        SEARCH.replace("context.maxResults", "context.argumentCount"),
        format!(
            "{} when temporal {{ formerly within 10s Broker::Action::\"mean\"::request{{}} }};",
            MEAN.trim_end().trim_end_matches(';')
        ),
    ] {
        assert_eq!(validate(&source), 2);
    }
}

struct Server(Child, std::path::PathBuf);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = std::fs::remove_file(&self.1);
    }
}

#[test]
fn broker_socket_validates_catalog_ids_limits_and_denials() {
    let path = std::env::temp_dir().join(format!("acp-dogwood-{}.sock", std::process::id()));
    let mut server = Server(
        Command::new(BIN).arg("serve").arg(&path).spawn().unwrap(),
        path,
    );
    let start = Instant::now();
    while !server.1.exists() {
        assert!(start.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(10));
    }
    let base = json!({"source": SEARCH, "principal": "acme/allowed", "operation": "web_search",
                     "query_id": "agentcore-web-search-overview", "argument_count": 3});
    let decide = |changes: Value, omit: Option<&str>| {
        let mut request = base.clone();
        request
            .as_object_mut()
            .unwrap()
            .extend(changes.as_object().unwrap().clone());
        if let Some(field) = omit {
            request.as_object_mut().unwrap().remove(field);
        }
        let mut socket = UnixStream::connect(&server.1).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        serde_json::to_writer(&socket, &request).unwrap();
        socket.shutdown(Shutdown::Write).unwrap();
        let mut reply = String::new();
        socket.read_to_string(&mut reply).unwrap();
        reply
    };
    assert_eq!(decide(json!({}), None), "allow\n");
    let forbid = format!("{SEARCH}{}", SEARCH.replace("permit(", "forbid("));
    for changes in [
        json!({"source": forbid}),
        json!({"query_id":"another-catalog-entry"}),
        json!({"principal":"acme/denied"}),
        json!({"argument_count":5}),
    ] {
        assert_eq!(decide(changes, None), "deny\n");
    }
    let generic = r#"permit(principal, action == Broker::Action::"web_search", resource);"#;
    for id in ["a", "a-", &"a".repeat(63)] {
        assert_eq!(
            decide(
                json!({"source":generic,"argument_count":1,"query_id":id}),
                None
            ),
            "allow\n"
        );
    }
    assert_eq!(
        decide(json!({"source":generic,"argument_count":5}), None),
        "allow\n"
    );
    for id in [
        "",
        "-query",
        "9query",
        "A",
        "é",
        "a/b",
        "a.example",
        &"a".repeat(64),
    ] {
        assert_eq!(
            decide(json!({"source":generic,"query_id":id}), None),
            "error\n"
        );
    }
    for value in [json!(0), json!(6), json!(1.5), json!("3"), Value::Null] {
        assert_eq!(
            decide(json!({"source":generic,"argument_count":value}), None),
            "error\n"
        );
    }
    for field in ["query_id", "argument_count"] {
        assert_eq!(decide(json!({}), Some(field)), "error\n");
    }
    for changes in [
        json!({"model_alias":"synthetic-model"}),
        json!({"source":"permit("}),
    ] {
        assert_eq!(decide(changes, None), "error\n");
    }
    server.0.kill().unwrap();
    server.0.wait().unwrap();
    assert!(UnixStream::connect(&server.1).is_err());
}
