#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::BytesMut;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio_util::sync::CancellationToken;
use zurvan_common::{
    Address, BoxFuture, BoxedPacketConn, BoxedStream, Inbound, Network, Outbound, Result,
    SessionMeta,
};
use zurvan_crypto::{SecretKey, X25519Keypair};
use zurvan_proto::wireguard::{
    build_ipv6_tcp_packet, build_ipv6_udp_packet, parse_ipv6_udp_packet,
};
use zurvan_proto::{
    AnyTlsCommand, AnyTlsFrame, AnyTlsInbound, AnyTlsPaddingScheme, AnyTlsStream, AuthStore,
    SessionHandler, Socks5Inbound, Socks5Outbound, Socks5OutboundConfig, WireGuardInbound,
    WireGuardOutbound, WireGuardOutboundConfig, WireGuardPeerConfig, anytls_client_auth,
    write_anytls_frame,
};
use zurvan_transport::{decode_grpc_gun_frame, encode_grpc_gun_frame_gzip};

struct EchoSessionHandler;

impl SessionHandler for EchoSessionHandler {
    fn handle_tcp(
        &self,
        _meta: SessionMeta,
        mut stream: BoxedStream,
        _cancel: CancellationToken,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let mut buf = [0_u8; 4096];
            loop {
                let n = match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                if stream.write_all(&buf[..n]).await.is_err() {
                    break;
                }
                let _ = stream.flush().await;
            }
            Ok(())
        })
    }

    fn handle_udp(
        &self,
        _meta: SessionMeta,
        conn: BoxedPacketConn,
        cancel: CancellationToken,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let mut buf = [0_u8; 4096];
            loop {
                tokio::select! {
                    () = cancel.cancelled() => break,
                    r = conn.recv_from(&mut buf) => {
                        let Ok((n, addr)) = r else { break };
                        let _ = conn.send_to(&buf[..n], &addr).await;
                    }
                }
            }
            Ok(())
        })
    }
}

async fn pick_free_tcp_addr() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap()
}

async fn pick_free_udp_addr() -> SocketAddr {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.local_addr().unwrap()
}

#[tokio::test]
async fn anytls_inbound_framed_stream_roundtrip() {
    let bind_addr = pick_free_tcp_addr().await;
    let cancel = CancellationToken::new();
    let handler: Arc<dyn SessionHandler> = Arc::new(EchoSessionHandler);
    let inbound = AnyTlsInbound::new(
        "anytls-in".to_owned(),
        bind_addr,
        &["any-secret".to_owned()],
        None,
        handler,
    );
    let srv_cancel = cancel.child_token();
    let srv = tokio::spawn(async move {
        let _ = inbound.start(srv_cancel).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut tcp = TcpStream::connect(bind_addr).await.unwrap();
    anytls_client_auth(&mut tcp, "any-secret", AnyTlsPaddingScheme::default())
        .await
        .unwrap();
    write_anytls_frame(
        &mut tcp,
        &AnyTlsFrame {
            command: AnyTlsCommand::Syn,
            stream_id: 1,
            data: b"127.0.0.1:80".to_vec(),
        },
        1,
        AnyTlsPaddingScheme::default(),
    )
    .await
    .unwrap();
    let mut framed = AnyTlsStream::new(tcp, 1, AnyTlsPaddingScheme::default());
    framed.write_all(b"hello-anytls-inbound!").await.unwrap();
    framed.flush().await.unwrap();
    let mut reply = [0_u8; 21];
    framed.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"hello-anytls-inbound!");

    cancel.cancel();
    let _ = srv.await;
}

#[tokio::test]
async fn socks5_outbound_udp_associate_live_roundtrip() {
    let bind_addr = pick_free_tcp_addr().await;
    let cancel = CancellationToken::new();
    let handler: Arc<dyn SessionHandler> = Arc::new(EchoSessionHandler);
    let inbound = Socks5Inbound::new("socks5-in", bind_addr, AuthStore::default(), handler);
    let srv_cancel = cancel.child_token();
    let srv = tokio::spawn(async move {
        let _ = inbound.start(srv_cancel).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let outbound = Socks5Outbound::new(Socks5OutboundConfig {
        tag: "socks5-out".to_owned(),
        server: bind_addr.ip().to_string(),
        server_port: bind_addr.port(),
        username: None,
        password: None,
        connect_timeout: Duration::from_secs(5),
    });

    let target = Address::from_socket_addr(SocketAddr::from(([127, 0, 0, 1], 9999)));
    let meta = SessionMeta::new(
        Network::Udp,
        SocketAddr::from(([127, 0, 0, 1], 44444)),
        target.clone(),
        "test",
    );
    let udp_conn = outbound.dial_udp(&meta).await.unwrap();
    udp_conn.send_to(b"socks5-udp-ok", &target).await.unwrap();
    let mut buf = [0_u8; 64];
    let (n, from_addr) = udp_conn.recv_from(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"socks5-udp-ok");
    assert_eq!(from_addr, target);

    let _ = udp_conn.close().await;
    cancel.cancel();
    let _ = srv.await;
}

#[tokio::test]
async fn wireguard_inbound_noise_ikpsk2_handshake_and_udp_dispatch() {
    let bind_addr = pick_free_udp_addr().await;
    let cancel = CancellationToken::new();
    let server_kp = X25519Keypair::generate();
    let client_kp = X25519Keypair::generate();
    let psk = [0x33_u8; 32];

    let handler: Arc<dyn SessionHandler> = Arc::new(EchoSessionHandler);
    let inbound = WireGuardInbound::new(
        "wg-in".to_owned(),
        bind_addr,
        vec![*client_kp.public_bytes()],
        None,
        handler,
    )
    .with_private_key(*server_kp.secret_key().as_bytes(), Some(psk));

    let srv_cancel = cancel.child_token();
    let srv = tokio::spawn(async move {
        let _ = inbound.start(srv_cancel).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let outbound = WireGuardOutbound::new(WireGuardOutboundConfig {
        tag: "wg-out".to_owned(),
        server: bind_addr.ip().to_string(),
        server_port: bind_addr.port(),
        peer: WireGuardPeerConfig {
            private_key: SecretKey::new(*client_kp.secret_key().as_bytes()),
            peer_public_key: *server_kp.public_bytes(),
            preshared_key: Some(SecretKey::new(psk)),
            reserved: [0, 0, 0],
            mtu: 1420,
            keepalive_secs: 25,
            amnezia: None,
        },
        local_addresses: vec!["10.0.0.2/32".to_owned(), "fd00::2/128".to_owned()],
        connect_timeout: Duration::from_secs(5),
    })
    .unwrap();

    let dest = Address::from_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 5353);
    let meta = SessionMeta::new(
        Network::Udp,
        SocketAddr::from(([127, 0, 0, 1], 55555)),
        dest.clone(),
        "test",
    );
    let conn = outbound.dial_udp(&meta).await.unwrap();
    conn.send_to(b"wg-inbound-live-echo", &dest).await.unwrap();
    let mut rbuf = [0_u8; 64];
    let (n, from_addr) = conn.recv_from(&mut rbuf).await.unwrap();
    assert_eq!(&rbuf[..n], b"wg-inbound-live-echo");
    assert_eq!(from_addr, dest);

    cancel.cancel();
    let _ = srv.await;
}

#[test]
fn wireguard_ipv6_packets_grpc_gzip_and_ktls_validation() {
    let src6 = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
    let dst6 = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
    let udp6 = build_ipv6_udp_packet(src6, 12345, dst6, 53, b"ipv6-dns");
    let (s, sp, d, dp, payload) = parse_ipv6_udp_packet(&udp6).unwrap();
    assert_eq!(s, src6);
    assert_eq!(sp, 12345);
    assert_eq!(d, dst6);
    assert_eq!(dp, 53);
    assert_eq!(payload, b"ipv6-dns");

    let tcp6 = build_ipv6_tcp_packet(src6, 12345, dst6, 443, 1, 0, 0x02, b"syn");
    assert_eq!(tcp6[0] >> 4, 6);
    assert_eq!(tcp6[6], 6);

    let gz_frame = encode_grpc_gun_frame_gzip(b"compressed-grpc-payload-0123456789").unwrap();
    assert_eq!(gz_frame[0], 0x01);
    let mut buf = BytesMut::from(gz_frame.as_ref());
    let decoded = decode_grpc_gun_frame(&mut buf).unwrap().unwrap();
    assert_eq!(decoded.as_ref(), b"compressed-grpc-payload-0123456789");

    let _caps = zurvan_net::probe_ktls_support();
    #[cfg(target_os = "linux")]
    {
        let bad = zurvan_net::offload::ktls::install_ktls_keys(
            -1,
            zurvan_net::KtlsDirection::Tx,
            zurvan_net::KtlsCipher::Aes128Gcm,
            &[0; 8],
            &[0; 8],
            &[0; 4],
            0,
        );
        assert!(bad.is_err());
    }
}

#[tokio::test]
async fn iodine_dns_tunnel_inbound_and_outbound_live_e2e() {
    use zurvan_proto::{
        DnsTunnelInbound, DnsTunnelInboundConfig, DnsTunnelKind, DnsTunnelOutbound,
        DnsTunnelOutboundConfig,
    };
    use zurvan_transport::dns_tunnel::{DnsRecordType, MasterDnsEncryption, ResolverSchedule};

    let bind_addr = pick_free_udp_addr().await;
    let cancel = CancellationToken::new();
    let handler: Arc<dyn SessionHandler> = Arc::new(EchoSessionHandler);
    let inbound = DnsTunnelInbound::new(
        DnsTunnelInboundConfig {
            tag: "iodine-in".to_owned(),
            bind_addr,
            kind: DnsTunnelKind::Iodine,
            domain: "i.example.com".to_owned(),
            privkey_hex: None,
            record_type: DnsRecordType::Txt,
            clientid_size: 2,
            max_qname_len: 253,
            dnstt_compat: false,
            mkey: Some("iodine-pass".to_owned()),
            encryption: MasterDnsEncryption::ChaCha20Poly1305,
            cert_pem: None,
            key_pem: None,
            alpn: None,
            target_addr: None,
            users: Vec::new(),
        },
        handler,
    );
    let srv_cancel = cancel.child_token();
    let srv = tokio::spawn(async move {
        let _ = inbound.start(srv_cancel).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let outbound = DnsTunnelOutbound::new(DnsTunnelOutboundConfig {
        tag: "iodine-out".to_owned(),
        kind: DnsTunnelKind::Iodine,
        domain: "i.example.com".to_owned(),
        resolvers: vec![format!("udp://{bind_addr}")],
        pubkey_hex: None,
        record_type: DnsRecordType::Txt,
        clientid_size: 2,
        max_qname_len: 253,
        dnstt_compat: false,
        cert_pem: None,
        alpn: None,
        sni: None,
        mkey: Some("iodine-pass".to_owned()),
        encryption: MasterDnsEncryption::ChaCha20Poly1305,
        schedule: ResolverSchedule::LowestRtt,
        timeout: Duration::from_secs(3),
        auth_token: None,
    })
    .unwrap();

    let meta = SessionMeta::new(
        Network::Tcp,
        SocketAddr::from(([127, 0, 0, 1], 45678)),
        Address::from_socket_addr(SocketAddr::from(([127, 0, 0, 1], 80))),
        "test",
    );
    let mut stream = outbound.dial_tcp(&meta).await.unwrap();
    stream.write_all(b"iodine-live-echo-payload").await.unwrap();
    stream.flush().await.unwrap();

    let mut reply = [0_u8; 24];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&reply, b"iodine-live-echo-payload");

    cancel.cancel();
    let _ = srv.await;
}
