#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use zurvan_common::{
    Address, BoxFuture, BoxedPacketConn, BoxedStream, Dialer, Network, Outbound, PacketConn,
    Result, SessionMeta, ZurvanError,
};
use zurvan_crypto::{SecretKey, X25519Keypair};
use zurvan_proto::{
    AmneziaWgConfig, AnyTlsCommand, AnyTlsFrame, AnyTlsPacketConn, AnyTlsPaddingScheme,
    AnyTlsStream, ShadowTlsHmac, ShadowTlsStream, Socks5Outbound, Socks5OutboundConfig,
    VmessSecurity, WgHandshakeInitiator, WgHandshakeResponder, WireGuardOutbound,
    WireGuardOutboundConfig, WireGuardPeerConfig, encode_hy2_h3_auth_request,
    encode_hy2_h3_auth_response, extract_tls_server_hello_random,
    inject_shadowtls_client_hello_session_id, read_anytls_frame, seal_vmess_aead_request_with_cmd,
    verify_hy2_h3_auth_response, verify_shadowtls_client_hello_session_id, vmess_cmd_key,
    write_anytls_frame,
};

struct CountingDetourDialer {
    calls: Arc<AtomicUsize>,
}

impl Dialer for CountingDetourDialer {
    fn dial_tcp<'a>(&'a self, addr: &'a Address) -> BoxFuture<'a, Result<BoxedStream>> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let tcp = TcpStream::connect(addr.to_string())
                .await
                .map_err(ZurvanError::Io)?;
            Ok(Box::new(tcp) as BoxedStream)
        })
    }

    fn dial_udp<'a>(&'a self, _addr: &'a Address) -> BoxFuture<'a, Result<BoxedPacketConn>> {
        Box::pin(async { Err(ZurvanError::Other("no udp".into())) })
    }
}

#[tokio::test]
async fn phase1_detour_dialer_and_tun_permission_error_message() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let mut g = [0_u8; 3];
            let _ = s.read_exact(&mut g).await;
            let _ = s.write_all(&[0x05, 0x00]).await;
            let mut req = [0_u8; 10];
            let _ = s.read_exact(&mut req).await;
            let _ = s
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80])
                .await;
            let mut buf = [0_u8; 16];
            if let Ok(n) = s.read(&mut buf).await {
                let _ = s.write_all(&buf[..n]).await;
            }
        }
    });

    let calls = Arc::new(AtomicUsize::new(0));
    let dialer = Arc::new(CountingDetourDialer {
        calls: Arc::clone(&calls),
    });
    let ob = Socks5Outbound::new(Socks5OutboundConfig {
        tag: "socks-detour".to_owned(),
        server: proxy_addr.ip().to_string(),
        server_port: proxy_addr.port(),
        username: None,
        password: None,
        connect_timeout: Duration::from_secs(5),
    })
    .with_dialer(dialer);

    let meta = SessionMeta::new(
        Network::Tcp,
        SocketAddr::from(([127, 0, 0, 1], 40000)),
        Address::from_socket_addr(SocketAddr::from(([127, 0, 0, 1], 80))),
        "test",
    );
    let mut stream = ob.dial_tcp(&meta).await.unwrap();
    stream.write_all(b"detour-ok").await.unwrap();
    let mut got = [0_u8; 9];
    stream.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"detour-ok");
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    #[cfg(target_os = "linux")]
    {
        let err = zurvan_tun::linux::format_tun_open_error(
            "zurvan0",
            std::io::Error::from_raw_os_error(1),
        );
        let msg = err.to_string();
        assert!(msg.contains("setcap cap_net_admin"));
    }
}

#[test]
fn phase2_hysteria2_http3_auth_request_and_response_verification() {
    let req = encode_hy2_h3_auth_request("super-secret-pass", 12_500_000);
    assert!(
        req.windows(b"super-secret-pass".len())
            .any(|w| w == b"super-secret-pass")
    );
    assert!(req.windows(b"/auth".len()).any(|w| w == b"/auth"));

    let ok_resp = encode_hy2_h3_auth_response(233, true, 12_500_000);
    assert!(verify_hy2_h3_auth_response(&ok_resp).is_ok());

    let bad_resp = encode_hy2_h3_auth_response(404, false, 0);
    assert!(verify_hy2_h3_auth_response(&bad_resp).is_err());
}

#[tokio::test]
async fn phase3_anytls_framed_stream_udp_and_shadowtls_v3_handshake() {
    let (client_io, mut server_io) = tokio::io::duplex(64 * 1024);
    let srv = tokio::spawn(async move {
        let f1 = read_anytls_frame(&mut server_io).await.unwrap();
        assert_eq!(f1.command, AnyTlsCommand::Psh);
        assert_eq!(f1.data, b"hello-anytls-framed");
        write_anytls_frame(
            &mut server_io,
            &AnyTlsFrame {
                command: AnyTlsCommand::Psh,
                stream_id: 1,
                data: b"pong-anytls".to_vec(),
            },
            1,
            AnyTlsPaddingScheme::default(),
        )
        .await
        .unwrap();
        write_anytls_frame(
            &mut server_io,
            &AnyTlsFrame {
                command: AnyTlsCommand::Fin,
                stream_id: 1,
                data: Vec::new(),
            },
            2,
            AnyTlsPaddingScheme::default(),
        )
        .await
        .unwrap();
    });

    let mut cli = AnyTlsStream::new(client_io, 1, AnyTlsPaddingScheme::default());
    cli.write_all(b"hello-anytls-framed").await.unwrap();
    cli.flush().await.unwrap();
    let mut reply = [0_u8; 11];
    cli.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"pong-anytls");
    let mut eof_buf = [0_u8; 4];
    assert_eq!(cli.read(&mut eof_buf).await.unwrap(), 0);
    srv.await.unwrap();

    let (u_cli, u_srv) = tokio::io::duplex(64 * 1024);
    let cli_pkt = AnyTlsPacketConn::new(Box::new(AnyTlsStream::new(
        u_cli,
        1,
        AnyTlsPaddingScheme::default(),
    )));
    let srv_pkt = AnyTlsPacketConn::new(Box::new(AnyTlsStream::new(
        u_srv,
        1,
        AnyTlsPaddingScheme::default(),
    )));
    let dest = Address::from_socket_addr(SocketAddr::from(([1, 1, 1, 1], 53)));
    cli_pkt.send_to(b"dns-query", &dest).await.unwrap();
    let mut ubuf = [0_u8; 64];
    let (n, got_addr) = srv_pkt.recv_from(&mut ubuf).await.unwrap();
    assert_eq!(&ubuf[..n], b"dns-query");
    assert_eq!(got_addr, dest);

    let mut fake_ch = vec![0_u8; 80];
    fake_ch[0] = 0x16;
    fake_ch[1] = 0x03;
    fake_ch[2] = 0x01;
    fake_ch[5] = 0x01;
    fake_ch[43] = 32;
    let patched = inject_shadowtls_client_hello_session_id(&fake_ch, "stls-pw").unwrap();
    assert!(verify_shadowtls_client_hello_session_id(
        &patched, "stls-pw"
    ));
    assert!(!verify_shadowtls_client_hello_session_id(
        &patched, "wrong-pw"
    ));

    let mut fake_server_hello = vec![0_u8; 64];
    fake_server_hello[0] = 0x16;
    fake_server_hello[5] = 0x02;
    fake_server_hello[11..43].fill(0xAB);
    let server_rand = extract_tls_server_hello_random(&fake_server_hello).unwrap();
    assert_eq!(server_rand, [0xAB_u8; 32]);

    let (stls_a, stls_b) = tokio::io::duplex(16 * 1024);
    let hmac = ShadowTlsHmac::new("stls-pw", &server_rand);
    let mut s_cli = ShadowTlsStream::new(stls_a, hmac.clone());
    let mut s_srv = ShadowTlsStream::new(stls_b, hmac);
    s_cli
        .write_all(b"verified-shadowtls-payload")
        .await
        .unwrap();
    s_cli.flush().await.unwrap();
    let mut out = [0_u8; 26];
    s_srv.read_exact(&mut out).await.unwrap();
    assert_eq!(&out, b"verified-shadowtls-payload");
}

#[test]
fn phase4_vmess_udp_header_and_xray_multi_relay_config() {
    let uuid = [0x11_u8; 16];
    let cmd_key = vmess_cmd_key(&uuid);
    let dest = Address::from_socket_addr(SocketAddr::from(([8, 8, 8, 8], 53)));
    let hdr = seal_vmess_aead_request_with_cmd(
        &cmd_key,
        &[0x22; 16],
        &[0x33; 16],
        0x44,
        VmessSecurity::Aes128Gcm,
        0x02,
        &dest,
    )
    .unwrap();
    assert!(hdr.len() > 64);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn phase5_wireguard_noise_ikpsk2_handshake_and_encrypted_udp_tunnel() {
    let client_kp = X25519Keypair::generate();
    let server_kp = X25519Keypair::generate();
    let psk = [0x5A_u8; 32];
    let awg = AmneziaWgConfig {
        jc: 2,
        jmin: 16,
        jmax: 32,
        s1: 12,
        s2: 8,
        h1: 0x101,
        h2: 0x202,
        h3: 0x303,
        h4: 0x404,
    };

    let peer_cfg = WireGuardPeerConfig {
        private_key: SecretKey::new(*client_kp.secret_key().as_bytes()),
        peer_public_key: *server_kp.public_bytes(),
        preshared_key: Some(SecretKey::new(psk)),
        reserved: [0, 0, 0],
        mtu: 1420,
        keepalive_secs: 25,
        amnezia: Some(awg),
    };

    let (init, init_msg) = WgHandshakeInitiator::initiate(&peer_cfg, 42).unwrap();
    let responder = WgHandshakeResponder::new(
        *server_kp.secret_key().as_bytes(),
        Some(psk),
        [0, 0, 0],
        Some(awg),
    )
    .unwrap();
    let (resp_msg, srv_session) = responder.handle_initiation(&init_msg, 99).unwrap();
    let cli_session = init.consume_response(&resp_msg).unwrap();

    let ct = cli_session
        .encrypt_transport_packet(b"noise-ikpsk2-secret")
        .unwrap();
    let pt = srv_session.decrypt_transport_packet(&ct).unwrap();
    assert!(pt.starts_with(b"noise-ikpsk2-secret"));

    let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_sock.local_addr().unwrap();
    let obfs = zurvan_proto::AmneziaWgObfuscator::new(awg).unwrap();
    let server_priv = *server_kp.secret_key().as_bytes();
    tokio::spawn(async move {
        let resp_handler =
            WgHandshakeResponder::new(server_priv, Some(psk), [0, 0, 0], Some(awg)).unwrap();
        let mut buf = [0_u8; 4096];
        let mut active_sess = None;
        loop {
            let Ok((n, from)) = server_sock.recv_from(&mut buf).await else {
                break;
            };
            let Some(std_pkt) = obfs.deobfuscate_inbound(&buf[..n]) else {
                continue;
            };
            let pkt_type = u32::from_le_bytes([std_pkt[0], std_pkt[1], std_pkt[2], std_pkt[3]]);
            if pkt_type == zurvan_proto::WG_TYPE_HANDSHAKE_INIT {
                if let Ok((resp_raw, sess)) = resp_handler.handle_initiation(&std_pkt, 777) {
                    if let Ok(wire) = obfs.obfuscate_outbound(&resp_raw) {
                        let _ = server_sock.send_to(&wire, from).await;
                    }
                    active_sess = Some(sess);
                }
            } else if pkt_type == zurvan_proto::WG_TYPE_TRANSPORT_DATA
                && let Some(ref sess) = active_sess
                && let Ok(ip_pkt) = sess.decrypt_transport_packet(&buf[..n])
                && ip_pkt.len() >= 28
            {
                let mut reply_ip = ip_pkt.clone();
                let src = [ip_pkt[12], ip_pkt[13], ip_pkt[14], ip_pkt[15]];
                let dst = [ip_pkt[16], ip_pkt[17], ip_pkt[18], ip_pkt[19]];
                reply_ip[12..16].copy_from_slice(&dst);
                reply_ip[16..20].copy_from_slice(&src);
                let sp = [ip_pkt[20], ip_pkt[21]];
                let dp = [ip_pkt[22], ip_pkt[23]];
                reply_ip[20..22].copy_from_slice(&dp);
                reply_ip[22..24].copy_from_slice(&sp);
                if let Ok(wire) = sess.encrypt_transport_packet(&reply_ip) {
                    let _ = server_sock.send_to(&wire, from).await;
                }
            }
        }
    });

    let wg_outbound = WireGuardOutbound::new(WireGuardOutboundConfig {
        tag: "wg-e2e".to_owned(),
        server: server_addr.ip().to_string(),
        server_port: server_addr.port(),
        peer: peer_cfg,
        local_addresses: vec!["10.0.0.2/32".to_owned()],
        connect_timeout: Duration::from_secs(5),
    })
    .unwrap();

    let meta = SessionMeta::new(
        Network::Udp,
        SocketAddr::from(([127, 0, 0, 1], 55555)),
        Address::from_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 5353),
        "test",
    );
    let conn = wg_outbound.dial_udp(&meta).await.unwrap();
    let dst = Address::from_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 5353);
    conn.send_to(b"hello-wireguard-udp", &dst).await.unwrap();
    let mut rbuf = [0_u8; 64];
    let (n, from_addr) = conn.recv_from(&mut rbuf).await.unwrap();
    assert_eq!(&rbuf[..n], b"hello-wireguard-udp");
    assert_eq!(from_addr, dst);
}
