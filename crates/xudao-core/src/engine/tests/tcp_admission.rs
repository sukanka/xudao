use tokio::net::TcpStream;

use super::*;

#[test]
fn requested_capacity_is_validated_before_descriptor_clamping() {
    for (requested, descriptors, expected) in [
        (None, 65_536, 8192),
        (None, 1, 1),
        (Some(1), 8192, 1),
        (Some(65_536), 100_000, 65_536),
        (Some(65_536), 128, 128),
    ] {
        assert_eq!(
            tcp_admission_limit(requested, descriptors).unwrap(),
            expected
        );
    }
    for invalid in [0, 65_537, usize::MAX] {
        let mut config = Config::default();
        add_test_inbound(&mut config);
        config.max_tcp_connections = Some(invalid);
        assert!(matches!(
            Engine::new(config),
            Err(CoreError::InvalidConfig(message)) if message.contains("[max-tcp-connections]")
        ));
    }
}

#[tokio::test]
async fn mixed_listeners_keep_the_same_permits_and_counters_across_reload() {
    let mut config = Config::default();
    add_test_inbound(&mut config);
    config.inbounds.push(Inbound {
        name: "second".into(),
        ..config.inbounds[0].clone()
    });
    config.max_tcp_connections = Some(1);
    let engine = Arc::new(Engine::new(config.clone()).expect("engine"));
    let mut server = Arc::clone(&engine).start().await.expect("server");
    let handler: Arc<dyn TrafficHandler> = server.engine();
    let admission = handler.tcp_admission().expect("listener admission");
    let first = server.addresses()[0].1;
    let second = server.addresses()[1].1;
    // Complete only the greeting so the first listener holds its permit during reload.
    let mut client = TcpStream::connect(first).await.expect("first listener");
    client.write_all(&[5, 1, 0]).await.expect("SOCKS greeting");
    let mut response = [0; 2];
    timeout(Duration::from_secs(2), client.read_exact(&mut response))
        .await
        .expect("greeting deadline")
        .expect("SOCKS response");
    assert_eq!(response, [5, 0]);
    config.rules = vec![Rule::parse_mihomo("MATCH,REJECT").expect("rule")];
    server.reload(config.clone()).expect("rules reload");
    let current = engine.tcp_admission().expect("live admission");
    assert!(Arc::ptr_eq(&admission, &current));
    let mut excess = TcpStream::connect(second).await.expect("second listener");
    let closed = timeout(Duration::from_secs(2), excess.read_u8())
        .await
        .expect("reject before the first byte")
        .expect_err("excess connection must close");
    assert!(matches!(
        closed.kind(),
        io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset
    ));
    let snapshot = engine.tcp_admission_snapshot();
    assert_eq!((snapshot.limit, snapshot.active), (1, 1));
    assert_eq!((snapshot.accepted, snapshot.rejected), (1, 1));

    for changed in [Some(2), None] {
        config.max_tcp_connections = changed;
        assert!(matches!(
            server.reload(config.clone()),
            Err(CoreError::RestartRequired("max_tcp_connections"))
        ));
        assert_eq!(engine.config().max_tcp_connections, Some(1));
        assert_eq!(engine.tcp_admission_snapshot(), snapshot);
    }
    drop(client);
    timeout(Duration::from_secs(2), async {
        while engine.tcp_admission_snapshot().active != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("handshake released its slot");
}

#[tokio::test]
async fn explicitly_setting_the_default_requires_restart() {
    let mut config = Config::default();
    add_test_inbound(&mut config);
    let engine = Arc::new(Engine::new(config.clone()).expect("engine"));
    let mut server = server_without_listeners(&engine);
    assert_eq!(
        engine.tcp_admission_snapshot().limit,
        8192.min(xudao_datapath::tproxy::tcp_descriptor_limit())
    );
    config.max_tcp_connections = Some(8192);
    assert!(matches!(
        server.reload(config),
        Err(CoreError::RestartRequired("max_tcp_connections"))
    ));
    assert_eq!(engine.config().max_tcp_connections, None);
}

#[tokio::test]
async fn embedded_dispatchers_do_not_use_daemon_admission() {
    let engine = Arc::new(Engine::new(Config::default()).expect("engine"));
    let mut server = Arc::clone(&engine)
        .start_embedded()
        .await
        .expect("embedded");
    assert!(engine.tcp_admission().is_none());
    server
        .reload(Config {
            max_tcp_connections: Some(1),
            ..Config::default()
        })
        .expect("embedded reload");
    assert!(server.engine().tcp_admission().is_none());
    assert_eq!(engine.tcp_admission_snapshot().limit, 0);
}
