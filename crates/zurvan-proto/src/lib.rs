#![forbid(unsafe_code)]

pub mod anytls;
pub mod dns_tunnel_outbound;
pub mod hysteria1;
pub mod hysteria2;
pub mod inbound;
pub mod masque;
pub mod mieru;
pub mod naive;
pub mod outbound;
pub mod proxy_outbound;
pub mod redirect;
pub mod reverse;
pub mod server_inbounds;
pub mod server_transport;
pub mod shadowtls;
pub mod ss2022;
pub mod ss_outbound;
pub mod ssh;
pub mod tailscale;
pub mod tor;
pub mod trojan;
pub mod tuic;
pub mod vless;
pub mod vmess;
pub mod vpn_endpoints;
pub mod wireguard;

pub use anytls::{
    AnyTlsCommand, AnyTlsFrame, AnyTlsOutbound, AnyTlsOutboundConfig, AnyTlsPacketConn,
    AnyTlsPaddingScheme, AnyTlsStream, anytls_client_auth, anytls_password_hash,
    anytls_server_auth, read_anytls_frame, write_anytls_frame,
};
pub use dns_tunnel_outbound::{
    DnsTunnelInbound, DnsTunnelInboundConfig, DnsTunnelKind, DnsTunnelOutbound,
    DnsTunnelOutboundConfig,
};
pub use hysteria1::{
    Hysteria1Inbound, Hysteria1InboundConfig, Hysteria1Outbound, Hysteria1OutboundConfig,
    Hysteria1XPlusObfuscator, encode_hy1_client_hello,
};
pub use hysteria2::{
    HY2_AUTH_STATUS_OK, HY2_TCP_REQUEST_TYPE, Hy2UdpFragment, Hy2UdpPacketConn, Hy2UdpReassembler,
    Hysteria2Masquerade, Hysteria2Outbound, Hysteria2OutboundConfig, PortHopper,
    SalamanderObfuscator, decode_hy2_udp_fragment, encode_hy2_h3_auth_request,
    encode_hy2_h3_auth_response, fragment_hy2_udp, read_hy2_tcp_request, read_hy2_tcp_response,
    verify_hy2_auth, verify_hy2_h3_auth_response, write_hy2_tcp_request, write_hy2_tcp_response,
};
pub use inbound::{
    AuthStore, HttpInbound, MixedInbound, OutboundDispatcher, PrefixedStream, SessionHandler,
    Socks5Inbound,
};
pub use masque::{
    CAPSULE_ADDRESS_ASSIGN, CAPSULE_ADDRESS_REQUEST, CAPSULE_DATAGRAM, CAPSULE_ROUTE_ADVERTISEMENT,
    MasqueCapsule, MasqueInbound, MasqueInboundConfig, MasqueOutbound, MasqueOutboundConfig,
    decode_http3_ip_datagram, decode_masque_capsule, decode_quic_varint, encode_http3_ip_datagram,
    encode_masque_capsule, encode_quic_varint,
};
pub use mieru::{
    MieruInbound, MieruInboundConfig, MieruOutbound, MieruOutboundConfig, MieruStream,
    derive_mieru_key,
};
pub use naive::{
    NAIVE_PADDING_HEADER, NAIVE_PADDING_TYPE_HEADER, NAIVE_PADDING_TYPE_RESPONSE, NaiveH2Stream,
    NaiveInbound, NaiveInboundConfig, NaiveOutbound, NaiveOutboundConfig,
    decode_naive_padded_frame, encode_naive_padded_frame, generate_naive_padding_header_value,
};
pub use outbound::{
    BlockMode, BlockOutbound, DirectOutbound, DirectOutboundConfig, FullConeUdpTable,
    build_nxdomain_response, reject_tcp_with_rst,
};
pub use proxy_outbound::{
    HttpOutbound, HttpOutboundConfig, Socks5Outbound, Socks5OutboundConfig, TunnelInbound,
};
pub use redirect::{RedirectInbound, RedirectInboundConfig};
pub use reverse::{
    REVERSE_MAGIC, ReverseBridgeConfig, ReversePortal, ReversePortalConfig, read_reverse_handshake,
    run_reverse_bridge_loop, write_reverse_handshake,
};
pub use server_inbounds::{
    AnyTlsInbound, Hysteria2Inbound, ShadowsocksInbound, TuicInbound, VmessInbound,
    WireGuardInbound,
};
pub use server_transport::{ServerTransport, accept_server_transport};
pub use shadowtls::{
    ShadowTlsHmac, ShadowTlsInbound, ShadowTlsInboundConfig, ShadowTlsOutbound,
    ShadowTlsOutboundConfig, ShadowTlsStream, extract_tls_server_hello_random,
    inject_shadowtls_client_hello_session_id, verify_shadowtls_client_hello_session_id,
};
pub use ss_outbound::{
    ShadowsocksMethod, ShadowsocksOutbound, ShadowsocksOutboundConfig, ShadowsocksTcpStream,
    decode_ss_address, derive_classic_subkey, encode_ss_address, evp_bytes_to_key,
};
pub use ss2022::{
    Ss2022Cipher, Ss2022Codec, Ss2022IdentityTable, decode_psk, derive_session_subkey,
};
pub use ssh::{
    SSH_MSG_CHANNEL_OPEN, SshChannelStream, SshOutbound, SshOutboundConfig,
    decode_ssh_direct_tcpip_open, encode_ssh_direct_tcpip_open, verify_host_key,
};
pub use tailscale::{
    DEFAULT_CONTROL_URL, DerpClient, DerpFrame, DerpMap, DerpNode, DerpRegion, DerpServer,
    DerpServerConfig, DiscoEndpointTable, DiscoMessage, MagicDnsConfig, MapRequest, NetMap,
    RegisterOutcome, RegisterRequest, TailscaleControlConfig, TailscaleInbound,
    TailscaleInboundConfig, TailscaleNodeState, TailscaleOutbound, TailscaleOutboundConfig,
    TailscalePeer, build_stun_binding_response, nacl_box_open, nacl_box_seal,
};
pub use tor::{TorOutbound, TorOutboundConfig};
pub use trojan::{
    TrojanAcceptOutcome, TrojanCommand, TrojanInbound, TrojanOutbound, TrojanOutboundConfig,
    TrojanRequest, TrojanServer, trojan_password_hash, write_trojan_request,
};
pub use tuic::{
    TUIC_V5_VERSION, TuicCommand, TuicOutbound, TuicOutboundConfig, TuicPacket, TuicUdpAssocTable,
    TuicUdpRelayMode, decode_tuic_connect, decode_tuic_packet, derive_tuic_exporter_token,
    encode_tuic_auth, encode_tuic_connect, encode_tuic_dissociate, encode_tuic_heartbeat,
    encode_tuic_packet, verify_tuic_auth,
};
pub use vless::{
    FLOW_XTLS_RPRX_VISION, VisionStream, VlessAddons, VlessClientStream, VlessCommand,
    VlessEncryptedStream, VlessEncryptionClientConfig, VlessEncryptionServer, VlessInbound,
    VlessOutbound, VlessOutboundConfig, VlessRequest, VlessResponse, VlessSecurity,
    VlessServerSecurity, VlessTransport, VlessUserTable, WireAppearance, read_vless_request,
    read_vless_response, validate_vision_transport, write_vless_request, write_vless_response,
};
pub use vmess::{
    VmessClientStream, VmessOutbound, VmessOutboundConfig, VmessPacketConn, VmessSecurity,
    seal_vmess_aead_request, seal_vmess_aead_request_with_cmd, vmess_cmd_key, vmess_kdf,
};
pub use vpn_endpoints::{
    CSTP_MAGIC, CSTP_TYPE_DATA, CSTP_TYPE_DPD_REQ, CSTP_TYPE_DPD_RESP, CSTP_TYPE_KEEPALIVE,
    OPENVPN_P_DATA_V2, OpenConnectOutbound, OpenConnectOutboundConfig, OpenVpnOutbound,
    OpenVpnOutboundConfig, decode_cstp_frame, decode_openvpn_data_v2, encode_cstp_frame,
    encode_openvpn_data_v2,
};
pub use wireguard::{
    AmneziaWgConfig, AmneziaWgObfuscator, WG_TYPE_COOKIE_REPLY, WG_TYPE_HANDSHAKE_INIT,
    WG_TYPE_HANDSHAKE_RESP, WG_TYPE_TRANSPORT_DATA, WgHandshakeInitiator, WgHandshakeResponder,
    WgTcpStream, WgTransportSession, WgUdpPacketConn, WireGuardOutbound, WireGuardOutboundConfig,
    WireGuardPeerConfig, apply_warp_reserved, strip_warp_reserved,
};

pub async fn dial_tcp_or_detour(
    dialer: Option<&std::sync::Arc<dyn zurvan_common::Dialer>>,
    host: &str,
    port: u16,
    timeout: std::time::Duration,
) -> zurvan_common::Result<zurvan_common::BoxedStream> {
    if let Some(d) = dialer {
        let addr = if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            zurvan_common::Address::from_socket_addr(std::net::SocketAddr::new(ip, port))
        } else {
            zurvan_common::Address::from_domain(host.to_owned(), port)
        };
        tokio::time::timeout(timeout, d.dial_tcp(&addr))
            .await
            .map_err(|_| zurvan_common::ZurvanError::Timeout {
                operation: "detour_dial_tcp",
                duration: timeout,
            })?
    } else {
        let tcp = zurvan_net::connect_tcp_host(host, port, timeout).await?;
        let mut stream: zurvan_common::BoxedStream = if let Some(dm) =
            zurvan_net::default_dial_mode()
            && !dm.is_empty()
        {
            Box::new(zurvan_net::DialModeStream::new(tcp, &dm))
        } else {
            Box::new(tcp)
        };
        let fm = zurvan_transport::default_tcp_finalmask();
        if !fm.is_empty() {
            stream = zurvan_transport::wrap_tcp_finalmask(stream, &fm);
        }
        Ok(stream)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};
    use tokio_util::sync::CancellationToken;
    use zurvan_common::{Address, Inbound, Network, Outbound, SessionMeta};

    use crate::inbound::socks5::{decode_socks5_udp_packet, encode_socks5_udp_packet};

    use super::*;

    #[tokio::test]
    async fn block_outbound_rejects_and_builds_nxdomain() {
        let block = BlockOutbound::new("block", BlockMode::Nxdomain);
        let meta = SessionMeta::new(
            Network::Tcp,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345),
            Address::from_domain("ads.example", 443),
            "mixed",
        );
        assert!(block.dial_tcp(&meta).await.is_err());

        let query = [0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        let resp = build_nxdomain_response(&query).unwrap();
        assert_eq!(resp[0..2], [0x12, 0x34]);
        assert_eq!(resp[2] & 0x80, 0x80);
        assert_eq!(resp[3] & 0x0F, 3);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn mixed_inbound_handles_socks5_connect_udp_associate_and_http_connect_plain() {
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = echo_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let udp_echo = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let udp_echo_addr = udp_echo.local_addr().unwrap();
        let udp_echo_task = Arc::clone(&udp_echo);
        tokio::spawn(async move {
            let mut buf = [0_u8; 2048];
            loop {
                let Ok((n, peer)) = udp_echo_task.recv_from(&mut buf).await else {
                    break;
                };
                let _ = udp_echo_task.send_to(&buf[..n], peer).await;
            }
        });

        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mixed_addr = probe.local_addr().unwrap();
        drop(probe);

        let mut auth = AuthStore::new();
        auth.insert("alice", "s3cr3t");

        let direct = Arc::new(DirectOutbound::new(DirectOutboundConfig::default()));
        let dispatcher: Arc<dyn SessionHandler> = Arc::new(OutboundDispatcher::new(direct));
        let mixed = Arc::new(MixedInbound::new("mixed-in", mixed_addr, auth, dispatcher));

        let cancel = CancellationToken::new();
        let mixed_run = Arc::clone(&mixed);
        let cancel_run = cancel.clone();
        let server_task = tokio::spawn(async move { mixed_run.start(cancel_run).await });
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;

        {
            let mut cli = TcpStream::connect(mixed_addr).await.unwrap();
            cli.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
            let mut sel = [0_u8; 2];
            cli.read_exact(&mut sel).await.unwrap();
            assert_eq!(sel, [0x05, 0x02]);

            cli.write_all(&[
                0x01, 5, b'a', b'l', b'i', b'c', b'e', 6, b's', b'3', b'c', b'r', b'3', b't',
            ])
            .await
            .unwrap();
            let mut auth_rep = [0_u8; 2];
            cli.read_exact(&mut auth_rep).await.unwrap();
            assert_eq!(auth_rep, [0x01, 0x00]);

            let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
            req.extend_from_slice(&echo_addr.port().to_be_bytes());
            cli.write_all(&req).await.unwrap();
            let mut rep = [0_u8; 10];
            cli.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep[1], 0x00);

            cli.write_all(b"hello-socks5").await.unwrap();
            let mut got = [0_u8; 12];
            cli.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"hello-socks5");
        }

        {
            let mut ctrl = TcpStream::connect(mixed_addr).await.unwrap();
            ctrl.write_all(&[0x05, 0x01, 0x02]).await.unwrap();
            let mut sel = [0_u8; 2];
            ctrl.read_exact(&mut sel).await.unwrap();
            ctrl.write_all(&[
                0x01, 5, b'a', b'l', b'i', b'c', b'e', 6, b's', b'3', b'c', b'r', b'3', b't',
            ])
            .await
            .unwrap();
            let mut auth_rep = [0_u8; 2];
            ctrl.read_exact(&mut auth_rep).await.unwrap();
            assert_eq!(auth_rep, [0x01, 0x00]);

            ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            let mut rep = [0_u8; 10];
            ctrl.read_exact(&mut rep).await.unwrap();
            assert_eq!(rep[1], 0x00);
            let relay_ip = Ipv4Addr::new(rep[4], rep[5], rep[6], rep[7]);
            let relay_port = u16::from_be_bytes([rep[8], rep[9]]);
            let relay_addr = SocketAddr::new(IpAddr::V4(relay_ip), relay_port);

            let client_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let pkt =
                encode_socks5_udp_packet(&Address::from_socket_addr(udp_echo_addr), b"udp-ok")
                    .unwrap();
            client_udp.send_to(&pkt, relay_addr).await.unwrap();

            let mut resp_buf = [0_u8; 256];
            let (n, _) = client_udp.recv_from(&mut resp_buf).await.unwrap();
            let (from_addr, payload) = decode_socks5_udp_packet(&resp_buf[..n]).unwrap();
            assert_eq!(from_addr, Address::from_socket_addr(udp_echo_addr));
            assert_eq!(payload, b"udp-ok");
        }

        {
            let mut cli = TcpStream::connect(mixed_addr).await.unwrap();
            let token = BASE64.encode("alice:s3cr3t");
            let req = format!(
                "CONNECT {echo_addr} HTTP/1.1\r\nHost: {echo_addr}\r\nProxy-Authorization: Basic {token}\r\n\r\n"
            );
            cli.write_all(req.as_bytes()).await.unwrap();

            let mut resp = [0_u8; 39];
            cli.read_exact(&mut resp).await.unwrap();
            assert!(
                std::str::from_utf8(&resp)
                    .unwrap()
                    .starts_with("HTTP/1.1 200")
            );

            cli.write_all(b"hello-http-connect").await.unwrap();
            let mut got = [0_u8; 18];
            cli.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"hello-http-connect");
        }

        {
            let mut cli = TcpStream::connect(mixed_addr).await.unwrap();
            let token = BASE64.encode("alice:s3cr3t");
            let req = format!(
                "GET http://{echo_addr}/hello?x=1 HTTP/1.1\r\n\
                 Host: {echo_addr}\r\n\
                 Proxy-Authorization: Basic {token}\r\n\
                 Proxy-Connection: keep-alive\r\n\
                 X-Custom: zurvan\r\n\r\n"
            );
            cli.write_all(req.as_bytes()).await.unwrap();
            cli.shutdown().await.unwrap();

            let mut echoed = String::new();
            cli.read_to_string(&mut echoed).await.unwrap();
            assert!(
                echoed.starts_with("GET /hello?x=1 HTTP/1.1\r\n"),
                "{echoed}"
            );
            assert!(echoed.contains("X-Custom: zurvan"), "{echoed}");
            assert!(!echoed.contains("Proxy-Authorization"), "{echoed}");
            assert!(!echoed.contains("Proxy-Connection"), "{echoed}");
        }

        cancel.cancel();
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn vless_v0_and_mlkem768x25519plus_and_vision_direct_mode() {
        let users = VlessUserTable::new();
        let uuid = users
            .insert_uuid_str(
                "alice",
                "550e8400-e29b-41d4-a716-446655440000",
                Some(FLOW_XTLS_RPRX_VISION.to_owned()),
            )
            .unwrap();
        assert!(users.get(&uuid).is_some());
        assert!(validate_vision_transport(FLOW_XTLS_RPRX_VISION, "tcp", true).is_ok());
        assert!(validate_vision_transport(FLOW_XTLS_RPRX_VISION, "xhttp", true).is_err());

        let (mut c_io, mut s_io) = tokio::io::duplex(32 * 1024);
        let req = VlessRequest {
            uuid,
            addons: VlessAddons {
                flow: FLOW_XTLS_RPRX_VISION.to_owned(),
                seed: vec![1, 2, 3],
            },
            command: VlessCommand::Tcp,
            destination: Some(Address::from_domain("example.com", 443)),
        };
        write_vless_request(&mut c_io, &req).await.unwrap();
        let decoded = read_vless_request(&mut s_io).await.unwrap();
        assert_eq!(decoded, req);
        write_vless_response(&mut s_io, &VlessResponse::default())
            .await
            .unwrap();
        let _ = read_vless_response(&mut c_io).await.unwrap();

        let enc_server = Arc::new(VlessEncryptionServer::generate(WireAppearance::XorPub));
        let enc_client_cfg = enc_server.public_bundle();
        let (c_pq, s_pq) = tokio::io::duplex(64 * 1024);
        let srv_handle = tokio::spawn(async move { enc_server.accept(s_pq).await.unwrap() });
        let mut cli_enc = enc_client_cfg.connect(c_pq).await.unwrap();
        let mut srv_enc = srv_handle.await.unwrap();

        cli_enc.write_all(b"pq-vless-payload").await.unwrap();
        cli_enc.flush().await.unwrap();
        let mut got = [0_u8; 16];
        srv_enc.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"pq-vless-payload");

        let (c_vis, s_vis) = tokio::io::duplex(64 * 1024);
        let mut vc = VisionStream::new(c_vis, uuid);
        let mut vs = VisionStream::new(s_vis, uuid);

        let fake_client_hello = [0x16, 0x03, 0x01, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00];
        let fake_app_data = [0x17, 0x03, 0x03, 0x00, 0x05, b'h', b'e', b'l', b'l', b'o'];

        vc.write_all(&fake_client_hello).await.unwrap();
        vc.flush().await.unwrap();
        let mut r1 = [0_u8; 9];
        vs.read_exact(&mut r1).await.unwrap();
        assert_eq!(r1, fake_client_hello);

        vc.write_all(&fake_app_data).await.unwrap();
        vc.flush().await.unwrap();
        let mut r2 = [0_u8; 10];
        vs.read_exact(&mut r2).await.unwrap();
        assert_eq!(r2, fake_app_data);

        vc.write_all(b"direct-raw").await.unwrap();
        let mut r3 = [0_u8; 10];
        vs.read_exact(&mut r3).await.unwrap();
        assert_eq!(&r3, b"direct-raw");
    }

    #[tokio::test]
    async fn anytls_trojan_fallback_and_ss2022_replay_rejection() {
        let (mut c_any, mut s_any) = tokio::io::duplex(32 * 1024);
        let scheme = AnyTlsPaddingScheme {
            stop_after_packets: 4,
            min_pad: 16,
            max_pad: 32,
            split_chunk_size: 8,
        };
        anytls_client_auth(&mut c_any, "anytls-pass", scheme)
            .await
            .unwrap();
        anytls_server_auth(&mut s_any, "anytls-pass").await.unwrap();

        let frame = AnyTlsFrame {
            command: AnyTlsCommand::Psh,
            stream_id: 7,
            data: b"0123456789abcdef".to_vec(),
        };
        write_anytls_frame(&mut c_any, &frame, 0, scheme)
            .await
            .unwrap();
        let f1 = read_anytls_frame(&mut s_any).await.unwrap();
        let f2 = read_anytls_frame(&mut s_any).await.unwrap();
        assert_eq!(f1.data, b"01234567");
        assert_eq!(f2.data, b"89abcdef");

        let fb_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fb_addr = fb_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = fb_listener.accept().await {
                let mut b = [0_u8; 256];
                let _ = s.read(&mut b).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nX-Fallback: 1\r\n\r\n")
                    .await;
                let _ = s.shutdown().await;
            }
        });

        let mut trojan_srv = TrojanServer::new(Some(fb_addr));
        trojan_srv.add_user("bob", "trojan-pw");

        let (mut tc, ts) = tokio::io::duplex(16 * 1024);
        write_trojan_request(
            &mut tc,
            "trojan-pw",
            TrojanCommand::Connect,
            &Address::from_domain("target.org", 443),
        )
        .await
        .unwrap();
        let outcome = trojan_srv
            .handle_connection(Box::new(ts), CancellationToken::new())
            .await
            .unwrap();
        assert!(matches!(outcome, TrojanAcceptOutcome::Authorized(r, _) if r.user == "bob"));

        let (mut probe_c, probe_s) = tokio::io::duplex(16 * 1024);
        let fb_task = tokio::spawn(async move {
            trojan_srv
                .handle_connection(Box::new(probe_s), CancellationToken::new())
                .await
                .unwrap()
        });
        probe_c
            .write_all(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
            .await
            .unwrap();
        probe_c.shutdown().await.unwrap();
        let mut resp = String::new();
        probe_c.read_to_string(&mut resp).await.unwrap();
        assert!(resp.contains("X-Fallback: 1"));
        assert!(matches!(
            fb_task.await.unwrap(),
            TrojanAcceptOutcome::FallbackCompleted { .. }
        ));

        let psk = vec![0x77_u8; 32];
        let codec = Ss2022Codec::new(Ss2022Cipher::Aes256Gcm, psk.clone()).unwrap();

        let (mut sc, mut ss) = tokio::io::duplex(16 * 1024);
        codec
            .write_tcp_client_request(&mut sc, &Address::from_domain("ss.example", 80), b"init")
            .await
            .unwrap();
        let (dest, init) = codec.read_tcp_client_request(&mut ss).await.unwrap();
        assert_eq!(dest, Address::from_domain("ss.example", 80));
        assert_eq!(init, b"init");

        let udp_pkt = codec
            .encode_udp_packet(42, 1, &Address::from_domain("dns.google", 53), b"query")
            .unwrap();
        let (sid, pid, udest, upayload) = codec.decode_udp_packet(&udp_pkt).unwrap();
        assert_eq!((sid, pid), (42, 1));
        assert_eq!(udest, Address::from_domain("dns.google", 53));
        assert_eq!(upayload, b"query");

        assert!(codec.decode_udp_packet(&udp_pkt).is_err());

        let mut eih_table = Ss2022IdentityTable::new();
        let user_psk = vec![0x99_u8; 32];
        eih_table.insert("carol", user_psk.clone());
        let salt = [0x12_u8; 32];
        let eih = Ss2022IdentityTable::encode_eih(Ss2022Cipher::Aes256Gcm, &psk, &user_psk, &salt)
            .unwrap();
        let (uname, resolved_psk) = eih_table
            .resolve_eih(Ss2022Cipher::Aes256Gcm, &psk, &eih, &salt)
            .unwrap()
            .unwrap();
        assert_eq!(uname, "carol");
        assert_eq!(resolved_psk, user_psk.as_slice());
    }

    #[tokio::test]
    async fn hysteria2_tuic_v5_and_wireguard_amnezia_roundtrip() {
        use std::time::Duration;

        let (mut c_hy, mut s_hy) = tokio::io::duplex(8192);
        write_hy2_tcp_request(&mut c_hy, "example.com:443", 32)
            .await
            .unwrap();
        let target = read_hy2_tcp_request(&mut s_hy).await.unwrap();
        assert_eq!(target, "example.com:443");
        write_hy2_tcp_response(&mut s_hy, true, "").await.unwrap();
        read_hy2_tcp_response(&mut c_hy).await.unwrap();

        let big_udp = vec![0xAB_u8; 2500];
        let frags = fragment_hy2_udp(9, 42, "1.1.1.1:53", &big_udp, 900).unwrap();
        assert!(frags.len() >= 3);
        let reassembler = Hy2UdpReassembler::new(32);
        let mut combined = None;
        for f in frags.into_iter().rev() {
            let decoded = decode_hy2_udp_fragment(&f).unwrap();
            if let Some(done) = reassembler.push(decoded) {
                combined = Some(done);
            }
        }
        let (addr_out, payload_out) = combined.unwrap();
        assert_eq!(addr_out, "1.1.1.1:53");
        assert_eq!(payload_out.as_ref(), big_udp.as_slice());

        let sal = SalamanderObfuscator::new(b"salamander-key");
        let obf = sal.obfuscate(b"quic-packet-bytes");
        assert_eq!(sal.deobfuscate(&obf).unwrap(), b"quic-packet-bytes");

        let hopper = PortHopper::new(20_000, 30_000, Duration::from_secs(30));
        assert!((20_000..=30_000).contains(&hopper.current_or_hop()));
        assert!((20_000..=30_000).contains(&hopper.force_hop()));

        let conn_wire = encode_tuic_connect(&Address::from_domain("tuic.example", 443)).unwrap();
        let (conn_dest, _) = decode_tuic_connect(&conn_wire).unwrap();
        assert_eq!(conn_dest, Address::from_domain("tuic.example", 443));

        let pkt = TuicPacket {
            assoc_id: 5,
            pkt_id: 11,
            frag_total: 1,
            frag_id: 0,
            address: Address::from_domain("dns.quad9.net", 53),
            payload: bytes::Bytes::from_static(b"tuic-udp"),
        };
        let encoded_pkt = encode_tuic_packet(&pkt).unwrap();
        assert_eq!(decode_tuic_packet(&encoded_pkt).unwrap(), pkt);
        assert_eq!(encode_tuic_heartbeat(), [TUIC_V5_VERSION, 0x04]);

        let nat = TuicUdpAssocTable::new(32, Duration::from_millis(10));
        nat.touch(5).unwrap();
        assert_eq!(nat.len(), 1);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(nat.reap_idle(), 1);
        assert!(nat.is_empty());

        let awg = AmneziaWgObfuscator::new(AmneziaWgConfig {
            jc: 4,
            jmin: 32,
            jmax: 64,
            s1: 24,
            s2: 16,
            h1: 0x1111_2222,
            h2: 0x3333_4444,
            h3: 0x5555_6666,
            h4: 0x7777_8888,
        })
        .unwrap();
        assert_eq!(awg.generate_junk_packets().len(), 4);

        let mut init_pkt = Vec::new();
        init_pkt.extend_from_slice(&WG_TYPE_HANDSHAKE_INIT.to_le_bytes());
        init_pkt.extend_from_slice(b"wireguard-init-body");
        let obf_init = awg.obfuscate_outbound(&init_pkt).unwrap();
        assert_eq!(obf_init.len(), 24 + init_pkt.len());
        assert_eq!(awg.deobfuscate_inbound(&obf_init).unwrap(), init_pkt);

        let mut warp_pkt = vec![4, 0, 0, 0, 1, 2, 3];
        apply_warp_reserved(&mut warp_pkt, [0xAA, 0xBB, 0xCC]);
        assert_eq!(&warp_pkt[1..4], &[0xAA, 0xBB, 0xCC]);
        strip_warp_reserved(&mut warp_pkt);
        assert_eq!(&warp_pkt[1..4], &[0, 0, 0]);
    }
}
