use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use xudao_proxy::{Dialer, Outbound, Result, Target, VlessUdpMode};

#[tokio::test]
async fn dedicated_relays_drain_upload_and_release_silent_peer_on_drop() -> Result<()> {
    tokio::time::timeout(Duration::from_secs(3), async {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let server = "127.0.0.1".to_owned();
        let port = listener.local_addr()?.port();
        let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811".to_owned();
        let target = Target::parse_authority("192.0.2.1:443")?;
        let metrics = tokio::runtime::Handle::current().metrics();
        let vless = Outbound::Vless {
            server: server.clone(),
            port,
            uuid: uuid.clone(),
            tls: false,
            sni: None,
            skip_cert_verify: false,
            tls_profile: Default::default(),
            udp: VlessUdpMode::Disabled,
            transport: Default::default(),
            smux: None,
        };
        let vmess = Outbound::Vmess {
            server,
            port,
            uuid,
            cipher: "aes-128-gcm".into(),
            tls: false,
            sni: None,
            skip_cert_verify: false,
            transport: Default::default(),
            smux: None,
        };
        for (outbound, shutdown) in [
            (&vless, true),
            (&vless, false),
            (&vmess, true),
            (&vmess, false),
        ] {
            let mut stream = outbound.connect(&target, &Dialer::default()).await?;
            let (mut peer, _) = listener.accept().await?;
            if matches!(outbound, Outbound::Vless { .. }) {
                peer.write_all(b"\0\0pong").await?;
                let mut reply = [0; 4];
                stream.read_exact(&mut reply).await?;
                assert_eq!(&reply, b"pong");
            }
            // This write fits the duplex buffer, so drop can precede the codec's
            // next poll. The upstream must still see the payload followed by FIN.
            let data = [0x5a; 16384];
            stream.write_all(&data).await?;
            if shutdown {
                stream.shutdown().await?;
            }
            drop(stream);
            let mut request = Vec::new();
            peer.read_to_end(&mut request).await?;
            assert!(request.len() > data.len());
            if matches!(outbound, Outbound::Vless { .. }) {
                assert!(request.ends_with(&data));
            }
            // Keep the peer open. A detached downlink would wait here forever.
            while metrics.num_alive_tasks() != 0 {
                tokio::task::yield_now().await;
            }
        }
        Ok(())
    })
    .await
    .expect("relays must drain and exit without peer EOF")
}
