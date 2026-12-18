use std::sync::atomic::Ordering;

use xudao_config::{Config, GroupKind, Outbound, ProxyGroup, parse_mihomo};
use xudao_core::tracker::ConnectionInfo;

use super::*;

async fn call(engine: &Engine, text: &str) -> Result<Value, Error> {
    execute(
        engine,
        text,
        Arc::new(Semaphore::new(0)),
        Instant::now() + DEADLINE,
    )
    .await
}

#[tokio::test]
async fn groups_keep_declaration_order_and_live_choices() {
    let config = parse_mihomo(
        "\
mixed-port: 7890
proxy-groups:
  - {name: Zulu, type: select, proxies: [DIRECT, Auto]}
  - {name: Auto, type: url-test, proxies: [DIRECT, REJECT]}
  - {name: Backup, type: fallback, proxies: [DIRECT, REJECT]}
  - {name: Pool, type: load-balance, proxies: [DIRECT, REJECT]}
rules: ['MATCH,Zulu']
",
    )
    .unwrap()
    .config;
    let engine = Engine::new(config).unwrap();
    engine.health().record("DIRECT", Some(37));
    let listed = call(&engine, r#"{"op":"groups"}"#).await.unwrap();
    let groups = listed["groups"].as_array().unwrap();
    assert_eq!(listed["truncated"], false);
    assert_eq!(groups.len(), 5);
    assert_eq!(
        groups[0],
        json!({
            "name": "Zulu", "kind": "select", "now": "DIRECT", "fixed": null,
            "members": [{"name": "DIRECT", "delay": 37}, {"name": "Auto", "delay": 37}]
        })
    );
    assert_eq!(groups[1]["kind"], "url-test");
    assert_eq!(groups[2]["kind"], "fallback");
    assert_eq!(groups[3]["kind"], "load-balance");
    assert_eq!(groups[4]["name"], "GLOBAL");
    let members: Vec<_> = groups[4]["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        members,
        ["Zulu", "Auto", "Backup", "Pool", "DIRECT", "REJECT"]
    );
    assert_eq!(groups[4]["members"][5]["delay"], Value::Null);
    for request in [
        r#"{"op":"select","group":"Zulu","name":"Auto"}"#,
        r#"{"op":"select","group":"Auto","name":"DIRECT"}"#,
        r#"{"op":"select","group":"GLOBAL","name":"Zulu"}"#,
    ] {
        assert_eq!(call(&engine, request).await.unwrap(), json!({"code":0}));
    }
    let listed = call(&engine, r#"{"op":"groups"}"#).await.unwrap();
    let listed = &listed["groups"];
    assert_eq!(listed[0]["now"], "Auto");
    assert_eq!(listed[1]["fixed"], "DIRECT");
    assert_eq!(listed[4]["now"], "Zulu");
    call(&engine, r#"{"op":"reset","group":"Auto"}"#)
        .await
        .unwrap();
    let listed = call(&engine, r#"{"op":"groups"}"#).await.unwrap();
    assert_eq!(listed["groups"][1]["fixed"], Value::Null);
    for request in [
        r#"{"op":"select","group":"Pool","name":"DIRECT"}"#,
        r#"{"op":"select","group":"Zulu","name":"REJECT"}"#,
        r#"{"op":"reset","group":"Zulu"}"#,
    ] {
        assert_eq!(call(&engine, request).await, Err(Error::InvalidArgument));
    }
}

fn connection() -> ConnectionInfo {
    ConnectionInfo {
        source: "192.0.2.1:1234".parse().unwrap(),
        inbound: "private".into(),
        inbound_port: 0,
        destination: "[2001:db8::1]:443".into(),
        host: Some("sensitive.example".into()),
        destination_ip: None,
        destination_port: 443,
        outbound: "DIRECT".into(),
        rule: Some("ProcessPath,/private/path".into()),
        uid: Some(42),
        process_name: Some("private".into()),
        process_path: Some("/private/path".into()),
    }
}

#[tokio::test]
async fn live_tracker_closes_and_totals_survive_finished_flows() {
    let engine = Engine::new(Config::default()).unwrap();
    let first = engine.track_connection(connection()).unwrap();
    first
        .upload_counter()
        .store(5_000_000_000, Ordering::Relaxed);
    first.download_counter().store(17, Ordering::Relaxed);
    assert_eq!(
        call(&engine, r#"{"op":"connections"}"#).await.unwrap(),
        json!({
            "code":0, "truncated":false, "connections":[{
                "id":1, "network":"tcp", "target":"[2001:db8::1]:443", "rule":"ProcessPath",
                "chain":["DIRECT"], "upload":5_000_000_000_u64, "download":17
            }]
        })
    );
    let second = engine.track_connection(connection()).unwrap();
    call(&engine, r#"{"op":"close","id":1}"#).await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), first.closed())
        .await
        .unwrap();
    drop(first);
    assert_eq!(
        call(&engine, r#"{"op":"close","id":1}"#).await,
        Err(Error::InvalidArgument)
    );
    call(&engine, r#"{"op":"mode","mode":"direct"}"#)
        .await
        .unwrap();
    assert_eq!(
        call(&engine, r#"{"op":"dashboard"}"#).await.unwrap(),
        json!({
            "code":0, "mode":"direct", "count":1, "upload":5_000_000_000_u64, "download":17
        })
    );
    call(&engine, r#"{"op":"closeAll"}"#).await.unwrap();
    tokio::time::timeout(Duration::from_secs(1), second.closed())
        .await
        .unwrap();
}

#[tokio::test]
async fn checked_requests_cannot_smuggle_mutations() {
    let engine = Engine::new(Config::default()).unwrap();
    for request in [
        "null",
        "[]",
        "{}",
        r#"{"op":"unknown"}"#,
        r#"{"op":"mode","mode":"invalid"}"#,
        r#"{"op":"dashboard","op":"mode","mode":"direct"}"#,
        r#"{"op":"mode","mode":"direct","unexpected":true}"#,
        r#"{"op":"close","id":-1}"#,
        r#"{"op":"close","id":1.0}"#,
        r#"{"op":"close","id":9223372036854775808}"#,
        r#"{"op":"select","group":"GLOBAL","name":"\u0000"}"#,
        r#"{"op":"probe","name":"unknown"}"#,
        r#"{"op":"probe","name":"DIRECT","url":"https://private.invalid"}"#,
    ] {
        assert_eq!(call(&engine, request).await, Err(Error::InvalidArgument));
    }
    assert_eq!(engine.mode(), Mode::Rule);
    assert_eq!(
        call(&engine, r#"{"op":"probe","name":"DIRECT"}"#).await,
        Err(Error::Io)
    );
}

#[tokio::test]
async fn bounded_admission_and_retirement_cancel_unpolled_mutations() {
    let engine = Arc::new(Engine::new(Config::default()).unwrap());
    let controls = Controls::new(&engine);
    let pending: Vec<_> = (0..MAX_CALLS)
        .map(|_| {
            controls
                .submit(r#"{"op":"mode","mode":"global"}"#.into())
                .unwrap()
        })
        .collect();
    assert_eq!(controls.submit(String::new()).err(), Some(Error::Io));
    drop(controls);
    for task in pending {
        assert_eq!(
            tokio::task::spawn_blocking(move || task.wait())
                .await
                .unwrap(),
            Err(Error::NotRunning)
        );
    }
    assert_eq!(engine.mode(), Mode::Rule);
}

#[tokio::test]
async fn reports_truncation_for_escaped_bytes_and_connection_count() {
    let mut config = Config::default();
    let members = (0..MAX_MEMBERS)
        .map(|i| {
            let name = format!("{i}{}", "\\".repeat(512));
            config.outbounds.insert(name.clone(), Outbound::Direct);
            name
        })
        .collect();
    config.groups.insert(
        "Wide".into(),
        ProxyGroup::new("Wide", GroupKind::Select, members),
    );
    let engine = Engine::new(config).unwrap();
    let listed = groups(&engine).await.unwrap();
    assert_eq!(listed["truncated"], true);
    assert!(listed.to_string().len() <= MAX_RESPONSE_BYTES);
    let rows = listed["groups"][0]["members"].as_array().unwrap();
    assert!(!rows.is_empty() && rows.len() < MAX_MEMBERS);
    let flows: Vec<_> = (0..=MAX_CONNECTIONS)
        .map(|_| engine.track_connection(connection()).unwrap())
        .collect();
    let listed = connections(&engine);
    assert_eq!(listed["truncated"], true);
    assert_eq!(
        listed["connections"].as_array().unwrap().len(),
        MAX_CONNECTIONS
    );
    assert_eq!(
        call(&engine, r#"{"op":"dashboard"}"#).await.unwrap()["count"],
        flows.len()
    );
}
