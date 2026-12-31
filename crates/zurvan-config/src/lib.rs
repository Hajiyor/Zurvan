#![forbid(unsafe_code)]

pub mod compat;
pub mod error;
pub mod loader;
pub mod schema;
pub mod secret;
pub mod share_uri;
pub mod validate;

pub use compat::{CompatSource, ConversionResult, convert_clash_yaml, convert_compat_json};
pub use error::{ConfigError, ValidationIssue};
pub use loader::{ConfigFormat, load_from_file, load_from_str, parse_from_str};
pub use schema::*;
pub use secret::SecretString;
pub use share_uri::{parse_dnst_uri_chain, parse_share_uri, parse_subscription, to_share_uri};
pub use validate::validate_config;

pub fn serialize_config(config: &Config, format: ConfigFormat) -> Result<String, ConfigError> {
    match format {
        ConfigFormat::Toml => toml::to_string_pretty(config).map_err(|e| ConfigError::Parse {
            format,
            line: None,
            column: None,
            message: e.to_string(),
        }),
        ConfigFormat::Json => {
            serde_json::to_string_pretty(config).map_err(|e| ConfigError::Parse {
                format,
                line: None,
                column: None,
                message: e.to_string(),
            })
        }
        ConfigFormat::Yaml => serde_yaml::to_string(config).map_err(|e| ConfigError::Parse {
            format,
            line: None,
            column: None,
            message: e.to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    const VALID_TOML: &str = r#"
[log]
level = "debug"
format = "pretty"

[dns]
final = "cloudflare"
strategy = "prefer_ipv4"

[[dns.servers]]
tag = "cloudflare"
address = "https://1.1.1.1/dns-query"
detour = "proxy"

[[dns.servers]]
tag = "local"
address = "223.5.5.5"
detour = "direct"

[[dns.rules]]
domain_suffix = [".local"]
server = "local"

[dns.fakeip]
enabled = true
inet4_range = "198.18.0.0/15"

[[inbounds]]
tag = "mixed-in"
type = "mixed"
listen = "127.0.0.1"
listen_port = 1080
sniff = true

[[outbounds]]
tag = "proxy"
type = "vless"
server = "example.com"
server_port = 443
uuid = "550e8400-e29b-41d4-a716-446655440000"
flow = "xtls-rprx-vision"

[[outbounds]]
tag = "direct"
type = "direct"

[[outbounds]]
tag = "block"
type = "block"
mode = "silent"

[route]
final = "proxy"

[[route.rules]]
inbound = ["mixed-in"]
ip_cidr = ["10.0.0.0/8", "192.168.0.0/16"]
port_range = ["80:443"]
outbound = "direct"

[api]
grpc_listen = "127.0.0.1:10085"
secret = "super-secret-api-token"
"#;

    const VALID_JSON: &str = r#"{
  "log": { "level": "info", "format": "json" },
  "inbounds": [
    { "tag": "socks-in", "type": "socks", "listen": "127.0.0.1", "listen_port": 1081 }
  ],
  "outbounds": [
    { "tag": "direct", "type": "direct" },
    { "tag": "block", "type": "block", "mode": "rst" }
  ],
  "route": {
    "final": "direct",
    "rules": [
      { "inbound": ["socks-in"], "domain_suffix": [".ads.example"], "outbound": "block" }
    ]
  }
}"#;

    const VALID_YAML: &str = r"
log:
  level: warn
inbounds:
  - tag: http-in
    type: http
    listen: 127.0.0.1
    listen_port: 8080
outbounds:
  - tag: direct
    type: direct
  - tag: hy2
    type: hysteria2
    server: hy2.example.com
    server_port: 443
    password: very-secret-password
route:
  final: hy2
";

    #[test]
    fn loads_valid_toml_json_and_yaml() {
        let toml_cfg = load_from_str(VALID_TOML, Some(ConfigFormat::Toml)).unwrap();
        assert_eq!(toml_cfg.inbounds.len(), 1);
        assert_eq!(toml_cfg.outbounds.len(), 3);

        let json_cfg = load_from_str(VALID_JSON, Some(ConfigFormat::Json)).unwrap();
        assert_eq!(json_cfg.inbounds[0].tag, "socks-in");

        let yaml_cfg = load_from_str(VALID_YAML, Some(ConfigFormat::Yaml)).unwrap();
        assert_eq!(yaml_cfg.inbounds[0].listen_port, 8080);

        let sniffed_json = load_from_str(VALID_JSON, None).unwrap();
        assert_eq!(sniffed_json.inbounds[0].tag, "socks-in");
    }

    #[test]
    fn loads_from_file_with_extension_detection() {
        let file = tempfile::Builder::new().suffix(".toml").tempfile().unwrap();
        std::fs::write(file.path(), VALID_TOML).unwrap();
        let cfg = load_from_file(file.path(), None).unwrap();
        assert_eq!(cfg.route.final_outbound.as_deref(), Some("proxy"));

        let bad_ext = NamedTempFile::with_suffix(".ini").unwrap();
        std::fs::write(bad_ext.path(), VALID_TOML).unwrap();
        let err = load_from_file(bad_ext.path(), None).unwrap_err();
        assert!(matches!(err, ConfigError::UnsupportedFormat { .. }));
    }

    #[test]
    fn redacts_secrets_in_debug_and_display() {
        let cfg = load_from_str(VALID_TOML, Some(ConfigFormat::Toml)).unwrap();
        let debug_repr = format!("{cfg:?}");
        assert!(!debug_repr.contains("550e8400-e29b-41d4-a716-446655440000"));
        assert!(!debug_repr.contains("super-secret-api-token"));
        assert!(debug_repr.contains("[REDACTED]"));

        let yaml_cfg = load_from_str(VALID_YAML, Some(ConfigFormat::Yaml)).unwrap();
        let yaml_debug = format!("{yaml_cfg:?}");
        assert!(!yaml_debug.contains("very-secret-password"));
        assert!(yaml_debug.contains("[REDACTED]"));
    }

    #[test]
    fn reports_line_and_column_on_parse_errors() {
        let broken_toml = "[log]\nlevel = \"info\"\n\n[[inbounds]]\ntag = \n";
        let err = load_from_str(broken_toml, Some(ConfigFormat::Toml)).unwrap_err();
        match err {
            ConfigError::Parse {
                format,
                line,
                column,
                ..
            } => {
                assert_eq!(format, ConfigFormat::Toml);
                assert_eq!(line, Some(5));
                assert!(column.is_some());
            }
            other => panic!("expected Parse error, got {other:?}"),
        }

        let broken_json = "{\n  \"log\": {\n    \"level\": 123\n  }\n}";
        let err = load_from_str(broken_json, Some(ConfigFormat::Json)).unwrap_err();
        match err {
            ConfigError::Parse { format, line, .. } => {
                assert_eq!(format, ConfigFormat::Json);
                assert_eq!(line, Some(3));
            }
            other => panic!("expected Parse error, got {other:?}"),
        }
    }

    #[test]
    fn rejects_dangling_tags_duplicate_ports_bad_uuids_and_detour_cycles() {
        let invalid_toml = r#"
[[inbounds]]
tag = "in-a"
type = "mixed"
listen = "0.0.0.0"
listen_port = 1080

[[inbounds]]
tag = "in-b"
type = "socks"
listen = "127.0.0.1"
listen_port = 1080

[[outbounds]]
tag = "hop-a"
type = "vless"
server = "a.example.com"
server_port = 443
uuid = "not-a-valid-uuid"
detour = "hop-b"

[[outbounds]]
tag = "hop-b"
type = "direct"
detour = "hop-a"

[route]
final = "nonexistent-outbound"

[[route.rules]]
inbound = ["ghost-in"]
outbound = "missing-out"
port_range = ["443:80"]
"#;

        let err = load_from_str(invalid_toml, Some(ConfigFormat::Toml)).unwrap_err();
        match err {
            ConfigError::Validation(issues) => {
                let joined = issues
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("\n");
                assert!(joined.contains("conflicts with inbound 'in-a'"), "{joined}");
                assert!(joined.contains("invalid UUID format"), "{joined}");
                assert!(joined.contains("detour cycle detected"), "{joined}");
                assert!(joined.contains("nonexistent-outbound"), "{joined}");
                assert!(joined.contains("ghost-in"), "{joined}");
                assert!(joined.contains("missing-out"), "{joined}");
                assert!(joined.contains("invalid port_range"), "{joined}");
            }
            other => panic!("expected Validation error, got {other:?}"),
        }
    }

    #[test]
    fn converts_xray_and_singbox_configs_with_migration_warnings() {
        let xray_json = r#"{
  "inbounds": [
    { "tag": "socks-in", "port": 10808, "listen": "127.0.0.1", "protocol": "socks", "sniffing": { "enabled": true } }
  ],
  "outbounds": [
    {
      "tag": "proxy",
      "protocol": "vless",
      "settings": {
        "vnext": [{
          "address": "edge.example.com",
          "port": 443,
          "users": [{ "id": "550e8400-e29b-41d4-a716-446655440000", "flow": "xtls-rprx-vision", "encryption": "none" }]
        }]
      },
      "streamSettings": {
        "network": "xhttp",
        "security": "reality",
        "realitySettings": { "serverName": "www.example.com", "fingerprint": "chrome", "publicKey": "PUBKEY123", "shortId": "a1b2" },
        "xhttpSettings": { "path": "/x", "mode": "auto" }
      }
    },
    { "tag": "direct", "protocol": "freedom" },
    { "tag": "block", "protocol": "blackhole" }
  ],
  "routing": {
    "rules": [
      { "inboundTag": ["socks-in"], "domain": ["domain:local.lan"], "outboundTag": "direct" }
    ]
  }
}"#;
        let xray_res = convert_compat_json(xray_json, CompatSource::Auto).unwrap();
        assert_eq!(xray_res.detected_source, CompatSource::XrayCore);
        assert_eq!(xray_res.config.inbounds.len(), 1);
        assert_eq!(xray_res.config.outbounds.len(), 3);
        validate_config(&xray_res.config).unwrap();

        let sb_json = r#"{
  "inbounds": [
    { "type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 7890, "sniff": true }
  ],
  "outbounds": [
    { "type": "hysteria2", "tag": "hy2-out", "server": "hy2.example.com", "server_port": 443, "password": "secret", "tls": { "enabled": true, "server_name": "hy2.example.com" } },
    { "type": "direct", "tag": "direct" },
    { "type": "legacy-unknown", "tag": "old" }
  ],
  "route": {
    "final": "hy2-out",
    "rules": [
      { "domain_suffix": [".cn"], "outbound": "direct" }
    ]
  }
}"#;
        let sb_res = convert_compat_json(sb_json, CompatSource::Auto).unwrap();
        assert_eq!(sb_res.detected_source, CompatSource::SingBox);
        assert_eq!(sb_res.config.outbounds.len(), 2);
        assert_eq!(sb_res.warnings.len(), 1);
        validate_config(&sb_res.config).unwrap();
    }

    #[test]
    fn parses_and_roundtrips_all_share_uri_schemes_and_base64_subscriptions() {
        use base64::Engine;

        let uris = [
            "vless://550e8400-e29b-41d4-a716-446655440000@edge.example.com:443?security=reality&sni=www.example.com&fp=chrome&pbk=PUBKEY&sid=abcd&flow=xtls-rprx-vision#vless-node",
            "hy2://hy2pass@hy2.example.com:443?sni=hy2.example.com&obfs=salamander&obfs-password=salpass#hy2-node",
            "tuic://550e8400-e29b-41d4-a716-446655440000:tuicpass@tuic.example.com:443?sni=tuic.example.com&congestion_control=bbr#tuic-node",
            "ss://2022-blake3-aes-128-gcm:c2VjcmV0@ss.example.com:8388#ss-node",
            "trojan://trojanpass@trojan.example.com:443?sni=trojan.example.com#trojan-node",
            "anytls://anypass@any.example.com:443?sni=any.example.com#anytls-node",
            "ssh://alice:sshpass@ssh.example.com:2222?host_key=SHA256:abc123&keepalive=15&keepalive_max=4#ssh-node",
        ];

        for uri in uris {
            let parsed = parse_share_uri(uri).unwrap();
            let serialized = to_share_uri(&parsed).unwrap();
            let reparsed = parse_share_uri(&serialized).unwrap();
            assert_eq!(parsed.tag, reparsed.tag);
        }

        let joined = uris.join("\n");
        let b64_sub = base64::engine::general_purpose::STANDARD.encode(joined.as_bytes());
        let from_sub = parse_subscription(&b64_sub).unwrap();
        assert_eq!(from_sub.len(), uris.len());
    }

    #[test]
    fn subscription_handles_multibyte_utf8_and_strips_local_paths() {
        // Multi-byte UTF-8 where byte index 7 splits a codepoint (no panic)
        let bad_sub = "aaaééé\nvless://550e8400-e29b-41d4-a716-446655440000@example.com:443#ok";
        assert!(parse_subscription(bad_sub).is_err());

        let ssh_uri = "ssh://alice:pw@example.com:22?pk_path=/etc/passwd&host_key=SHA256:abc#s";
        let ssh_ob = parse_share_uri(ssh_uri).unwrap();
        if let OutboundSettings::Ssh {
            private_key_path, ..
        } = ssh_ob.settings
        {
            assert!(private_key_path.is_none());
        } else {
            panic!("expected SSH outbound");
        }

        let ts_uri = "tailscale://key@control.example.com?state_dir=/tmp/evil#ts";
        let ts_ob = parse_share_uri(ts_uri).unwrap();
        if let OutboundSettings::Tailscale { state_dir, .. } = ts_ob.settings {
            assert!(state_dir.is_none());
        } else {
            panic!("expected Tailscale outbound");
        }
    }
}
