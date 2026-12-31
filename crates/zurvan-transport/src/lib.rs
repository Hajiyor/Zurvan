#![forbid(unsafe_code)]

pub mod dns_tunnel;
pub mod finalmask;
pub mod grpc;
pub mod http_header;
pub mod httpupgrade;
pub mod mask;
pub mod meek;
pub mod mkcp;
pub mod mux;
pub mod quic;
pub mod ws;
pub mod xhttp;

pub use finalmask::{
    BorrowStream, FinalmaskFragmentStream, FragmentPackets, HeaderCustomMask, MergeStream,
    QuicFinalmaskParams, SudokuMask, TcpBorrowConfig, TcpFinalmaskFragmentConfig, TcpFinalmaskStep,
    TcpMergeConfig, default_tcp_finalmask, parse_ff_preset, parse_hex_bytes, parse_range_u64,
    parse_range_usize, set_default_tcp_finalmask, wrap_tcp_finalmask,
};
pub use grpc::{
    GrpcH2Stream, decode_grpc_gun_frame, encode_grpc_gun_frame, encode_grpc_gun_frame_gzip,
};
pub use http_header::{TcpHttpHeaderConfig, TcpHttpHeaderStream};
pub use httpupgrade::{
    HttpUpgradeConfig, HttpUpgradeStream, httpupgrade_accept, httpupgrade_connect,
};
pub use mask::{
    FragmentedStream, TcpFragmentConfig, UdpWireMask, default_tcp_fragment, send_udp_noise,
    set_default_tcp_fragment, write_fragmented_tcp,
};
pub use meek::{
    MeekConfig, MeekStream, build_meek_post_request, parse_meek_http_response, wrap_meek_client,
    wrap_meek_server,
};
pub use mkcp::{
    MKCP_CMD_ACK, MKCP_CMD_PUSH, MKCP_CMD_WASK, MKCP_CMD_WINS, MKCP_HEADER_LEN, MkcpConfig,
    MkcpListener, MkcpSegment, MkcpStream, connect_mkcp, decode_mkcp_segment, encode_mkcp_segment,
};
pub use mux::{
    MuxConfig, MuxSession, MuxStream, SING_MUX_DESTINATION_HOST, SING_MUX_DESTINATION_PORT,
    SING_MUX_VERSION, SingMuxProtocol, SingMuxRequest, SingMuxStreamRequest,
    decode_sing_mux_request, decode_sing_mux_stream_request, encode_sing_mux_request,
    encode_sing_mux_stream_request,
};
pub use quic::{
    BrutalConfig, BrutalController, QuicBiStream, QuicCongestionControl, QuicOptions,
    bind_quic_client, bind_quic_server, build_transport_config, migrate_quic_endpoint,
    parse_port_hopping_spec,
};
pub use ws::{WsConfig, WsStream};
pub use xhttp::{
    AdaptivePaddingProfile, DownloadSettings, XhttpConfig, XhttpH2Stream, XhttpMode,
    XhttpPacketUpStream, XhttpReorderBuffer, XhttpServerSessionStream, XhttpSession,
    XhttpSessionRegistry, XmuxConfig, XmuxPool, accept_xhttp_h2, h2_client_handshake,
};

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_util::sync::CancellationToken;

    use super::*;

    #[tokio::test]
    async fn xhttp_reorder_buffer_bounds_and_churn_reaping_prevent_leaks() {
        let mut reorder = XhttpReorderBuffer::new(2, 1024);
        assert_eq!(
            reorder.push(1, Bytes::from_static(b"world")).unwrap().len(),
            0
        );
        assert_eq!(reorder.push(2, Bytes::from_static(b"!")).unwrap().len(), 0);

        assert!(reorder.push(3, Bytes::from_static(b"overflow")).is_err());

        let ready = reorder.push(0, Bytes::from_static(b"hello ")).unwrap();
        assert_eq!(
            ready,
            vec![
                Bytes::from_static(b"hello "),
                Bytes::from_static(b"world"),
                Bytes::from_static(b"!")
            ]
        );
        assert_eq!(reorder.buffered_bytes(), 0);

        let registry = XhttpSessionRegistry::new(XhttpConfig::default());
        let root = CancellationToken::new();
        for i in 0..500_u32 {
            let (sess, _up, _down) = registry.create_session(format!("s-{i}"), &root).unwrap();
            sess.close();
        }
        assert_eq!(registry.reap_idle(), 500);
        assert!(registry.is_empty());

        let pad = AdaptivePaddingProfile::default().generate_header_value();
        assert!((32..=2048).contains(&pad.len()));
    }

    #[tokio::test]
    async fn httpupgrade_and_ws_0rtt_and_grpc_and_mux_roundtrip() {
        {
            let (c_io, s_io) = tokio::io::duplex(16 * 1024);
            let cfg = HttpUpgradeConfig {
                path: "/up".to_owned(),
                host: "cdn.example".to_owned(),
                ..HttpUpgradeConfig::default()
            };
            let srv = tokio::spawn(async move { httpupgrade_accept(s_io, "/up").await.unwrap() });
            let mut cli = httpupgrade_connect(c_io, &cfg).await.unwrap();
            let mut srv_s = srv.await.unwrap();
            cli.write_all(b"httpupgrade-ok").await.unwrap();
            let mut buf = [0_u8; 14];
            srv_s.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"httpupgrade-ok");
        }

        {
            let (c_io, s_io) = tokio::io::duplex(32 * 1024);
            let cfg = WsConfig {
                path: "/ws".to_owned(),
                host: "cdn.example".to_owned(),
                ..WsConfig::default()
            };
            let cfg_srv = cfg.clone();
            let srv = tokio::spawn(async move { WsStream::accept(s_io, &cfg_srv).await.unwrap() });
            let mut cli = WsStream::connect(c_io, &cfg, b"0rtt-head:").await.unwrap();
            let mut srv_s = srv.await.unwrap();

            cli.write_all(b"body").await.unwrap();
            cli.flush().await.unwrap();

            let mut buf = [0_u8; 14];
            srv_s.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"0rtt-head:body");
        }

        {
            let (c_io, s_io) = tokio::io::duplex(64 * 1024);
            let srv = tokio::spawn(async move { GrpcH2Stream::accept_one(s_io).await.unwrap() });
            let mut cli = GrpcH2Stream::connect(c_io, "grpc.example", "ZurvanSvc")
                .await
                .unwrap();
            let (path, mut srv_s) = srv.await.unwrap();
            assert_eq!(path, "/ZurvanSvc/Tun");

            cli.write_all(b"hello-grpc-h2").await.unwrap();
            let mut buf = [0_u8; 13];
            srv_s.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello-grpc-h2");
        }

        {
            let (c_io, s_io) = tokio::io::duplex(64 * 1024);
            let cancel = CancellationToken::new();
            let mux_cfg = MuxConfig {
                stream_channel_depth: 16,
                max_padding: 32,
            };
            let client_mux = MuxSession::new(c_io, true, mux_cfg, &cancel);
            let server_mux = MuxSession::new(s_io, false, mux_cfg, &cancel);

            let mut c1 = client_mux.open_stream().await.unwrap();
            let mut c2 = client_mux.open_stream().await.unwrap();
            let mut s1 = server_mux.accept_stream().await.unwrap();
            let mut s2 = server_mux.accept_stream().await.unwrap();

            c1.write_all(b"stream-one").await.unwrap();
            c2.write_all(b"stream-two").await.unwrap();

            let mut b1 = [0_u8; 10];
            let mut b2 = [0_u8; 10];
            s1.read_exact(&mut b1).await.unwrap();
            s2.read_exact(&mut b2).await.unwrap();
            assert_eq!(&b1, b"stream-one");
            assert_eq!(&b2, b"stream-two");

            cancel.cancel();
        }
    }

    #[tokio::test]
    async fn quic_brutal_stream_datagram_migration_and_finalmask() {
        use std::collections::HashMap;
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        use zurvan_tls::{SniCertResolver, generate_self_signed_pem, load_certified_key_from_pem};

        let (cert_pem, key_pem) =
            generate_self_signed_pem(vec!["quic.zurvan.test".to_owned()]).unwrap();
        let ck = load_certified_key_from_pem(&cert_pem, &key_pem).unwrap();
        let resolver = SniCertResolver::new(Some(ck), HashMap::new());

        let opts = QuicOptions {
            congestion: QuicCongestionControl::Brutal {
                target_bps: 100 * 1024 * 1024,
            },
            udp_recv_buffer: 1024 * 1024,
            udp_send_buffer: 1024 * 1024,
            ..QuicOptions::default()
        };

        let srv_ep = bind_quic_server(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            resolver,
            &opts,
        )
        .unwrap();
        let srv_addr = srv_ep.local_addr().unwrap();

        let cli_ep = bind_quic_client(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            Some(&cert_pem),
            &opts,
        )
        .unwrap();

        let srv_task = tokio::spawn(async move {
            let incoming = srv_ep.accept().await.unwrap();
            let conn = incoming.await.unwrap();
            let (send, recv) = conn.accept_bi().await.unwrap();
            let mut stream = QuicBiStream::new(send, recv);
            let mut buf = [0_u8; 16];
            stream.read_exact(&mut buf).await.unwrap();
            stream.write_all(&buf).await.unwrap();
            let dg = conn.read_datagram().await.unwrap();
            conn.send_datagram(dg).unwrap();

            let mut buf2 = [0_u8; 8];
            stream.read_exact(&mut buf2).await.unwrap();
            stream.write_all(&buf2).await.unwrap();
            stream.shutdown().await.unwrap();

            let mut eof = [0_u8; 1];
            let _ = stream.read(&mut eof).await;
        });

        let conn = cli_ep
            .connect(srv_addr, "quic.zurvan.test")
            .unwrap()
            .await
            .unwrap();
        let (send, recv) = conn.open_bi().await.unwrap();
        let mut bi = QuicBiStream::new(send, recv);
        bi.write_all(b"quic-brutal-data").await.unwrap();
        let mut got = [0_u8; 16];
        bi.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"quic-brutal-data");

        conn.send_datagram(Bytes::from_static(b"dgram-ok")).unwrap();
        let dg_resp = conn.read_datagram().await.unwrap();
        assert_eq!(dg_resp, Bytes::from_static(b"dgram-ok"));

        migrate_quic_endpoint(&cli_ep, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .unwrap();
        bi.write_all(b"migrated").await.unwrap();
        let mut got2 = [0_u8; 8];
        bi.read_exact(&mut got2).await.unwrap();
        assert_eq!(&got2, b"migrated");
        bi.shutdown().await.unwrap();
        srv_task.await.unwrap();

        let (c_frag, mut s_frag) = tokio::io::duplex(4096);
        let mut frag_writer = FragmentedStream::new(c_frag, TcpFragmentConfig::default());
        frag_writer
            .write_all(b"hello-fragmented-client-hello")
            .await
            .unwrap();
        frag_writer.shutdown().await.unwrap();
        let mut reassembled = Vec::new();
        s_frag.read_to_end(&mut reassembled).await.unwrap();
        assert_eq!(reassembled, b"hello-fragmented-client-hello");

        let udp_mask = UdpWireMask::new(b"finalmask-secret", 3, 16, 48);
        assert_eq!(udp_mask.generate_noise_packets().len(), 3);
        let masked = udp_mask.mask_packet(b"quic-initial");
        assert_ne!(&masked[8..], b"quic-initial");
        assert_eq!(udp_mask.unmask_packet(&masked).unwrap(), b"quic-initial");
    }

    #[tokio::test]
    async fn xhttp_packet_up_stream_up_and_xmux_roundtrip() {
        let pad = AdaptivePaddingProfile::default();
        for mode in [
            XhttpMode::PacketUp,
            XhttpMode::StreamUp,
            XhttpMode::StreamOne,
        ] {
            let (c_io, s_io) = tokio::io::duplex(64 * 1024);
            let srv = tokio::spawn(async move {
                let mut stream = accept_xhttp_h2(s_io, "/xhttp").await.unwrap();
                let mut buf = [0_u8; 20];
                stream.read_exact(&mut buf).await.unwrap();
                stream.write_all(&buf).await.unwrap();
                stream.shutdown().await.unwrap();
            });
            let mut cli =
                XhttpH2Stream::connect_mode(c_io, "cdn.example", "/xhttp", mode, &pad, Some(4096))
                    .await
                    .unwrap();
            cli.write_all(b"hello-xhttp-split-01").await.unwrap();
            let mut echo = [0_u8; 20];
            cli.read_exact(&mut echo).await.unwrap();
            assert_eq!(&echo, b"hello-xhttp-split-01");
            cli.shutdown().await.unwrap();
            srv.await.unwrap();
        }

        let pool = XmuxPool::new(XmuxConfig {
            max_concurrency: 2,
            max_connections: 2,
            c_max_reuse_times: 4,
            h_max_request_times: 4,
            h_max_reusable_secs: 60,
        });
        let (c_io, s_io) = tokio::io::duplex(16 * 1024);
        tokio::spawn(async move {
            let mut srv = h2::server::handshake(s_io).await.unwrap();
            while let Some(Ok(_)) = srv.accept().await {}
        });
        let _s1 = pool
            .acquire_or_insert(|| async move { h2_client_handshake(c_io).await })
            .await
            .unwrap();
        let _s2 = pool
            .acquire_or_insert(|| async { unreachable!("should reuse pooled h2") })
            .await
            .unwrap();
        assert_eq!(pool.active_connections().await, 1);
    }
}
