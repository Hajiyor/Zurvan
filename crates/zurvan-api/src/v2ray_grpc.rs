use std::net::SocketAddr;
use std::sync::Arc;

use bytes::{BufMut, Bytes, BytesMut};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use zurvan_common::{Result, ZurvanError};

use crate::clash::percent_decode_simple;
use crate::management::{ControlPlane, DynamicUser};
use crate::metrics::probe_process_resources;

const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum V2RayServiceKind {
    StatsService,
    HandlerService,
    LoggerService,
    RoutingService,
}

impl V2RayServiceKind {
    pub fn parse(name: &str) -> Option<Self> {
        match name.trim() {
            "StatsService" => Some(Self::StatsService),
            "HandlerService" => Some(Self::HandlerService),
            "LoggerService" => Some(Self::LoggerService),
            "RoutingService" => Some(Self::RoutingService),
            _ => None,
        }
    }
}

pub fn encode_grpc_frame(payload: &[u8]) -> Result<Vec<u8>> {
    let len = u32::try_from(payload.len())
        .map_err(|_| ZurvanError::Protocol("gRPC frame payload overflow".into()))?;
    let mut out = Vec::with_capacity(5 + payload.len());
    out.push(0);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

pub fn decode_grpc_frame(frame: &[u8]) -> Result<(&[u8], usize)> {
    if frame.len() < 5 {
        return Err(ZurvanError::Protocol("gRPC frame header truncated".into()));
    }
    if frame[0] != 0 {
        return Err(ZurvanError::Protocol(format!(
            "gRPC compressed frames not supported (flag={})",
            frame[0]
        )));
    }
    let len = u32::from_be_bytes([frame[1], frame[2], frame[3], frame[4]]) as usize;
    if frame.len() < 5 + len {
        return Err(ZurvanError::Protocol("gRPC frame body truncated".into()));
    }
    Ok((&frame[5..5 + len], 5 + len))
}

fn put_pb_varint(out: &mut BytesMut, mut v: u64) {
    while v >= 0x80 {
        out.put_u8(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
    out.put_u8(v as u8);
}

fn read_pb_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0_u64;
    let mut shift = 0_u32;
    while *pos < buf.len() && shift < 64 {
        let b = buf[*pos];
        *pos += 1;
        val |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

fn put_pb_string(out: &mut BytesMut, field: u32, s: &str) {
    if s.is_empty() {
        return;
    }
    put_pb_varint(out, u64::from((field << 3) | 2));
    put_pb_varint(out, s.len() as u64);
    out.put_slice(s.as_bytes());
}

fn put_pb_bytes(out: &mut BytesMut, field: u32, data: &[u8]) {
    put_pb_varint(out, u64::from((field << 3) | 2));
    put_pb_varint(out, data.len() as u64);
    out.put_slice(data);
}

fn put_pb_int64(out: &mut BytesMut, field: u32, v: i64) {
    if v == 0 {
        return;
    }
    put_pb_varint(out, u64::from(field << 3));
    put_pb_varint(out, v.cast_unsigned());
}

fn encode_pb_stat(name: &str, value: i64) -> Vec<u8> {
    let mut out = BytesMut::new();
    put_pb_string(&mut out, 1, name);
    put_pb_int64(&mut out, 2, value);
    out.to_vec()
}

fn parse_pb_query_stats(req: &[u8]) -> (String, bool) {
    let mut pos = 0;
    let mut pattern = String::new();
    let mut reset = false;
    while pos < req.len() {
        let Some(tag) = read_pb_varint(req, &mut pos) else {
            break;
        };
        let field = tag >> 3;
        let wire = tag & 0x7;
        match (field, wire) {
            (1, 2) => {
                if let Some(len) = read_pb_varint(req, &mut pos) {
                    let len = len as usize;
                    if let Some(end) = pos.checked_add(len)
                        && end <= req.len()
                    {
                        pattern = String::from_utf8_lossy(&req[pos..end]).into_owned();
                        pos = end;
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            }
            (2, 0) => {
                if let Some(v) = read_pb_varint(req, &mut pos) {
                    reset = v != 0;
                } else {
                    break;
                }
            }
            (_, 0) => {
                if read_pb_varint(req, &mut pos).is_none() {
                    break;
                }
            }
            (_, 2) => {
                if let Some(len) = read_pb_varint(req, &mut pos)
                    && let Some(end) = pos.checked_add(len as usize)
                    && end <= req.len()
                {
                    pos = end;
                } else {
                    break;
                }
            }
            _ => break,
        }
    }
    (pattern, reset)
}

fn skip_pb_field(buf: &[u8], pos: &mut usize, wire: u64) -> bool {
    match wire {
        0 => read_pb_varint(buf, pos).is_some(),
        1 => {
            if let Some(end) = pos.checked_add(8)
                && end <= buf.len()
            {
                *pos = end;
                true
            } else {
                false
            }
        }
        2 => {
            if let Some(len) = read_pb_varint(buf, pos)
                && let Some(end) = pos.checked_add(len as usize)
                && end <= buf.len()
            {
                *pos = end;
                true
            } else {
                false
            }
        }
        5 => {
            if let Some(end) = pos.checked_add(4)
                && end <= buf.len()
            {
                *pos = end;
                true
            } else {
                false
            }
        }
        _ => false,
    }
}

fn read_pb_bytes<'a>(buf: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let len = read_pb_varint(buf, pos)? as usize;
    let end = pos.checked_add(len)?;
    if end > buf.len() {
        return None;
    }
    let slice = &buf[*pos..end];
    *pos = end;
    Some(slice)
}

fn parse_pb_typed_message(buf: &[u8]) -> (String, Vec<u8>) {
    let mut pos = 0;
    let mut type_url = String::new();
    let mut value = Vec::new();
    while pos < buf.len() {
        let Some(tag) = read_pb_varint(buf, &mut pos) else {
            break;
        };
        let field = tag >> 3;
        let wire = tag & 0x7;
        match (field, wire) {
            (1, 2) => {
                if let Some(b) = read_pb_bytes(buf, &mut pos) {
                    type_url = String::from_utf8_lossy(b).into_owned();
                } else {
                    break;
                }
            }
            (2, 2) => {
                if let Some(b) = read_pb_bytes(buf, &mut pos) {
                    value = b.to_vec();
                } else {
                    break;
                }
            }
            _ => {
                if !skip_pb_field(buf, &mut pos, wire) {
                    break;
                }
            }
        }
    }
    (type_url, value)
}

fn parse_pb_account_credential(buf: &[u8]) -> String {
    let mut pos = 0;
    while pos < buf.len() {
        let Some(tag) = read_pb_varint(buf, &mut pos) else {
            break;
        };
        let field = tag >> 3;
        let wire = tag & 0x7;
        if field == 1 && wire == 2 {
            if let Some(b) = read_pb_bytes(buf, &mut pos)
                && let Ok(s) = std::str::from_utf8(b)
                && !s.is_empty()
            {
                return s.to_owned();
            }
            break;
        }
        if !skip_pb_field(buf, &mut pos, wire) {
            break;
        }
    }
    String::new()
}

fn parse_pb_user_message(buf: &[u8]) -> (String, String) {
    let mut pos = 0;
    let mut email = String::new();
    let mut cred = String::new();
    while pos < buf.len() {
        let Some(tag) = read_pb_varint(buf, &mut pos) else {
            break;
        };
        let field = tag >> 3;
        let wire = tag & 0x7;
        match (field, wire) {
            (2, 2) => {
                if let Some(b) = read_pb_bytes(buf, &mut pos) {
                    email = String::from_utf8_lossy(b).into_owned();
                } else {
                    break;
                }
            }
            (3, 2) => {
                if let Some(b) = read_pb_bytes(buf, &mut pos) {
                    let (_acct_type, acct_val) = parse_pb_typed_message(b);
                    if !acct_val.is_empty() {
                        cred = parse_pb_account_credential(&acct_val);
                    } else if let Ok(s) = std::str::from_utf8(b) {
                        s.clone_into(&mut cred);
                    }
                } else {
                    break;
                }
            }
            _ => {
                if !skip_pb_field(buf, &mut pos, wire) {
                    break;
                }
            }
        }
    }
    (email, cred)
}

fn parse_pb_alter_inbound(req: &[u8]) -> Result<(String, String, String, bool)> {
    let mut pos = 0;
    let mut tag_name = String::new();
    let mut email = String::new();
    let mut cred = String::new();
    let mut is_remove = false;
    while pos < req.len() {
        let Some(tag) = read_pb_varint(req, &mut pos) else {
            return Err(ZurvanError::Protocol(
                "AlterInbound: invalid protobuf tag".into(),
            ));
        };
        let field = tag >> 3;
        let wire = tag & 0x7;
        match (field, wire) {
            (1, 2) => {
                let Some(b) = read_pb_bytes(req, &mut pos) else {
                    return Err(ZurvanError::Protocol(
                        "AlterInbound: truncated tag field".into(),
                    ));
                };
                tag_name = String::from_utf8_lossy(b).into_owned();
            }
            (2, 2) => {
                let Some(sub) = read_pb_bytes(req, &mut pos) else {
                    return Err(ZurvanError::Protocol(
                        "AlterInbound: truncated operation field".into(),
                    ));
                };
                let (op_type, op_value) = parse_pb_typed_message(sub);
                if op_type.ends_with("RemoveUserOperation") {
                    is_remove = true;
                    let mut op_pos = 0;
                    while op_pos < op_value.len() {
                        let Some(st) = read_pb_varint(&op_value, &mut op_pos) else {
                            break;
                        };
                        let sf = st >> 3;
                        let sw = st & 0x7;
                        if sf == 1 && sw == 2 {
                            if let Some(b) = read_pb_bytes(&op_value, &mut op_pos) {
                                email = String::from_utf8_lossy(b).into_owned();
                            }
                            break;
                        }
                        if !skip_pb_field(&op_value, &mut op_pos, sw) {
                            break;
                        }
                    }
                } else if op_type.ends_with("AddUserOperation") {
                    let mut op_pos = 0;
                    while op_pos < op_value.len() {
                        let Some(st) = read_pb_varint(&op_value, &mut op_pos) else {
                            break;
                        };
                        let sf = st >> 3;
                        let sw = st & 0x7;
                        if sf == 1 && sw == 2 {
                            if let Some(user_bytes) = read_pb_bytes(&op_value, &mut op_pos) {
                                let (u_email, u_cred) = parse_pb_user_message(user_bytes);
                                email = u_email;
                                cred = u_cred;
                            }
                            break;
                        }
                        if !skip_pb_field(&op_value, &mut op_pos, sw) {
                            break;
                        }
                    }
                } else {
                    return Err(ZurvanError::Protocol(format!(
                        "AlterInbound: unsupported operation type '{op_type}'"
                    )));
                }
            }
            _ => {
                if !skip_pb_field(req, &mut pos, wire) {
                    return Err(ZurvanError::Protocol(
                        "AlterInbound: malformed protobuf field".into(),
                    ));
                }
            }
        }
    }
    if tag_name.is_empty() {
        return Err(ZurvanError::Protocol(
            "AlterInbound: missing required 'tag' field".into(),
        ));
    }
    if email.is_empty() {
        return Err(ZurvanError::Protocol(
            "AlterInbound: missing required 'email'/'id' field".into(),
        ));
    }
    Ok((tag_name, email, cred, is_remove))
}

fn parse_stat_name(name: &str) -> Option<(&str, &str, bool)> {
    let mut parts = name.split(">>>");
    let kind = parts.next()?;
    let target = parts.next()?;
    let section = parts.next()?;
    let direction = parts.next()?;
    if parts.next().is_some() || section != "traffic" {
        return None;
    }
    let is_downlink = match direction {
        "uplink" => false,
        "downlink" => true,
        _ => return None,
    };
    Some((kind, target, is_downlink))
}

fn percent_encode_grpc_message(msg: &str) -> String {
    let mut out = String::with_capacity(msg.len());
    for b in msg.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b' ') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn grpc_status_for_error(err: &ZurvanError) -> &'static str {
    let msg = err.to_string();
    if msg.contains("not enabled") || msg.contains("unknown V2Ray RPC") {
        "12"
    } else if msg.contains("missing required")
        || msg.contains("invalid")
        || msg.contains("malformed")
        || msg.contains("truncated")
        || msg.contains("unsupported")
        || msg.contains("decode")
    {
        "3"
    } else {
        "13"
    }
}

#[derive(Debug)]
pub struct V2RayApiDispatcher {
    control_plane: Arc<ControlPlane>,
    services: Vec<V2RayServiceKind>,
}

impl V2RayApiDispatcher {
    pub const fn new(control_plane: Arc<ControlPlane>, services: Vec<V2RayServiceKind>) -> Self {
        Self {
            control_plane,
            services,
        }
    }

    pub fn has_service(&self, svc: &V2RayServiceKind) -> bool {
        self.services.contains(svc)
    }

    fn collect_named_stats(&self, pattern: &str, reset: bool) -> Vec<(String, i64)> {
        let user_stats = if pattern.is_empty() {
            self.control_plane.query_user_stats(reset)
        } else {
            let pat = pattern.to_owned();
            self.control_plane.query_user_stats_matching(reset, |name| {
                let up = format!("user>>>{name}>>>traffic>>>uplink");
                let down = format!("user>>>{name}>>>traffic>>>downlink");
                up.contains(&pat) || down.contains(&pat)
            })
        };
        let inbound_stats = if pattern.is_empty() {
            self.control_plane.query_inbound_stats(reset)
        } else {
            let pat = pattern.to_owned();
            self.control_plane
                .query_inbound_stats_matching(reset, |name| {
                    let up = format!("inbound>>>{name}>>>traffic>>>uplink");
                    let down = format!("inbound>>>{name}>>>traffic>>>downlink");
                    up.contains(&pat) || down.contains(&pat)
                })
        };

        let mut items = Vec::with_capacity((user_stats.len() + inbound_stats.len()) * 2);
        for s in user_stats {
            let up_name = format!("user>>>{}>>>traffic>>>uplink", s.name);
            let down_name = format!("user>>>{}>>>traffic>>>downlink", s.name);
            if pattern.is_empty() || up_name.contains(pattern) {
                items.push((up_name, s.bytes_up.cast_signed()));
            }
            if pattern.is_empty() || down_name.contains(pattern) {
                items.push((down_name, s.bytes_down.cast_signed()));
            }
        }
        for s in inbound_stats {
            let up_name = format!("inbound>>>{}>>>traffic>>>uplink", s.name);
            let down_name = format!("inbound>>>{}>>>traffic>>>downlink", s.name);
            if pattern.is_empty() || up_name.contains(pattern) {
                items.push((up_name, s.bytes_up.cast_signed()));
            }
            if pattern.is_empty() || down_name.contains(pattern) {
                items.push((down_name, s.bytes_down.cast_signed()));
            }
        }
        items
    }

    fn query_single_stat(&self, name: &str, reset: bool) -> i64 {
        let Some((kind, target, is_downlink)) = parse_stat_name(name) else {
            return 0;
        };
        if reset {
            let val = match kind {
                "user" => {
                    self.control_plane
                        .query_single_user_traffic(target, !is_downlink, is_downlink)
                }
                "inbound" => self.control_plane.query_single_inbound_traffic(
                    target,
                    !is_downlink,
                    is_downlink,
                ),
                _ => return 0,
            };
            return val.cast_signed();
        }
        let stats = match kind {
            "user" => self
                .control_plane
                .query_user_stats_matching(false, |u| u == target),
            "inbound" => self
                .control_plane
                .query_inbound_stats_matching(false, |t| t == target),
            _ => return 0,
        };
        stats
            .into_iter()
            .find(|s| s.name == target)
            .map_or(0_i64, |s| {
                if is_downlink {
                    s.bytes_down.cast_signed()
                } else {
                    s.bytes_up.cast_signed()
                }
            })
    }

    fn build_balancer_info(&self) -> serde_json::Value {
        let selector_map: std::collections::BTreeMap<String, String> =
            self.control_plane.list_selectors().into_iter().collect();
        let mut balancers = Vec::new();
        if let Some(engine) = self.control_plane.engine() {
            let snap = engine.snapshot();
            for ob in &snap.config.outbounds {
                let (kind, members) = match &ob.settings {
                    zurvan_config::OutboundSettings::Selector { outbounds, .. } => {
                        ("selector", outbounds.as_slice())
                    }
                    zurvan_config::OutboundSettings::UrlTest { outbounds, .. } => {
                        ("urltest", outbounds.as_slice())
                    }
                    zurvan_config::OutboundSettings::Fallback { outbounds } => {
                        ("fallback", outbounds.as_slice())
                    }
                    zurvan_config::OutboundSettings::LoadBalance { outbounds, .. } => {
                        ("load_balance", outbounds.as_slice())
                    }
                    _ => continue,
                };
                let active = selector_map.get(&ob.tag).cloned();
                balancers.push(serde_json::json!({
                    "tag": ob.tag,
                    "type": kind,
                    "members": members,
                    "active": active,
                }));
            }
        } else {
            for (tag, active) in selector_map {
                balancers.push(serde_json::json!({
                    "tag": tag,
                    "type": "selector",
                    "members": [active],
                    "active": active,
                }));
            }
        }
        let principle_tags: Vec<String> = balancers
            .iter()
            .filter_map(|b| {
                b.get("active")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
                    .or_else(|| {
                        b.get("tag")
                            .and_then(serde_json::Value::as_str)
                            .map(str::to_owned)
                    })
            })
            .collect();
        serde_json::json!({
            "balancer": {
                "principleTarget": { "tag": principle_tags },
                "groups": balancers,
            }
        })
    }

    #[allow(clippy::too_many_lines)]
    pub fn handle_rpc(&self, path: &str, req_body: &[u8]) -> Result<Vec<u8>> {
        let is_json = req_body.first().is_some_and(|b| *b == b'{');
        match path {
            "/xray.app.stats.command.StatsService/QueryStats"
            | "/v2ray.core.app.stats.command.StatsService/QueryStats" => {
                if !self.has_service(&V2RayServiceKind::StatsService) {
                    return Err(ZurvanError::Protocol("StatsService not enabled".into()));
                }
                let (pattern, reset) = if is_json {
                    let v: serde_json::Value = serde_json::from_slice(req_body)
                        .map_err(|e| ZurvanError::Protocol(format!("QueryStats decode: {e}")))?;
                    let pat = v
                        .get("pattern")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    let rst = v
                        .get("reset")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);
                    (pat, rst)
                } else {
                    parse_pb_query_stats(req_body)
                };
                let items = self.collect_named_stats(&pattern, reset);
                if is_json {
                    let stat_json: Vec<serde_json::Value> = items
                        .into_iter()
                        .map(|(name, value)| serde_json::json!({ "name": name, "value": value }))
                        .collect();
                    serde_json::to_vec(&serde_json::json!({ "stat": stat_json }))
                        .map_err(|e| ZurvanError::Protocol(format!("StatsService encode: {e}")))
                } else {
                    let mut out = BytesMut::new();
                    for (name, value) in items {
                        let enc = encode_pb_stat(&name, value);
                        put_pb_bytes(&mut out, 1, &enc);
                    }
                    Ok(out.to_vec())
                }
            }
            "/xray.app.stats.command.StatsService/GetStats"
            | "/v2ray.core.app.stats.command.StatsService/GetStats" => {
                if !self.has_service(&V2RayServiceKind::StatsService) {
                    return Err(ZurvanError::Protocol("StatsService not enabled".into()));
                }
                let (name, reset) = if is_json {
                    let v: serde_json::Value = serde_json::from_slice(req_body)
                        .map_err(|e| ZurvanError::Protocol(format!("GetStats decode: {e}")))?;
                    let name = v
                        .get("name")
                        .and_then(serde_json::Value::as_str)
                        .ok_or_else(|| {
                            ZurvanError::Protocol("GetStats: missing required 'name' field".into())
                        })?
                        .to_owned();
                    let rst = v
                        .get("reset")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);
                    (name, rst)
                } else {
                    parse_pb_query_stats(req_body)
                };
                let val = self.query_single_stat(&name, reset);
                if is_json {
                    serde_json::to_vec(&serde_json::json!({
                        "stat": { "name": name, "value": val }
                    }))
                    .map_err(|e| ZurvanError::Protocol(format!("StatsService encode: {e}")))
                } else {
                    let mut out = BytesMut::new();
                    let enc = encode_pb_stat(&name, val);
                    put_pb_bytes(&mut out, 1, &enc);
                    Ok(out.to_vec())
                }
            }
            "/xray.app.stats.command.StatsService/GetSysStats"
            | "/v2ray.core.app.stats.command.StatsService/GetSysStats" => {
                if !self.has_service(&V2RayServiceKind::StatsService) {
                    return Err(ZurvanError::Protocol("StatsService not enabled".into()));
                }
                let health = self.control_plane.health();
                let tracker_snap = self.control_plane.tracker().snapshot();
                let (rss_bytes, open_fds) = probe_process_resources();
                if is_json {
                    serde_json::to_vec(&serde_json::json!({
                        "numGoroutine": health.active_connections,
                        "activeConnections": health.active_connections,
                        "alloc": rss_bytes,
                        "sys": rss_bytes,
                        "uptime": health.uptime_secs,
                        "openFds": open_fds,
                        "bytesUp": tracker_snap.total_bytes_up,
                        "bytesDown": tracker_snap.total_bytes_down,
                    }))
                    .map_err(|e| ZurvanError::Protocol(format!("GetSysStats encode: {e}")))
                } else {
                    let mut out = BytesMut::new();
                    put_pb_int64(
                        &mut out,
                        1,
                        i64::try_from(health.active_connections).unwrap_or(i64::MAX),
                    );
                    put_pb_int64(&mut out, 4, health.uptime_secs.cast_signed());
                    put_pb_int64(&mut out, 5, rss_bytes.cast_signed());
                    put_pb_int64(&mut out, 6, i64::try_from(open_fds).unwrap_or(i64::MAX));
                    put_pb_int64(&mut out, 7, tracker_snap.total_bytes_up.cast_signed());
                    put_pb_int64(&mut out, 8, tracker_snap.total_bytes_down.cast_signed());
                    Ok(out.to_vec())
                }
            }
            "/xray.app.proxyman.command.HandlerService/AlterInbound"
            | "/v2ray.core.app.proxyman.command.HandlerService/AlterInbound" => {
                if !self.has_service(&V2RayServiceKind::HandlerService) {
                    return Err(ZurvanError::Protocol("HandlerService not enabled".into()));
                }
                if is_json {
                    let v: serde_json::Value = serde_json::from_slice(req_body).map_err(|e| {
                        ZurvanError::Protocol(format!("HandlerService decode: {e}"))
                    })?;
                    let id = v
                        .get("email")
                        .or_else(|| v.get("id"))
                        .and_then(serde_json::Value::as_str)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            ZurvanError::Protocol(
                                "AlterInbound: missing required 'email'/'id' field".into(),
                            )
                        })?
                        .to_owned();
                    let is_remove = v
                        .get("remove")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false)
                        || v.get("operation")
                            .or_else(|| v.get("action"))
                            .or_else(|| v.get("type"))
                            .and_then(serde_json::Value::as_str)
                            .is_some_and(|op| op.eq_ignore_ascii_case("remove"));
                    if is_remove {
                        let removed = self.control_plane.remove_user(&id);
                        return serde_json::to_vec(&serde_json::json!({ "removed": removed }))
                            .map_err(|e| {
                                ZurvanError::Protocol(format!("HandlerService encode: {e}"))
                            });
                    }
                    let inbound_tag = v
                        .get("tag")
                        .and_then(serde_json::Value::as_str)
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| {
                            ZurvanError::Protocol(
                                "AlterInbound: missing required 'tag' field".into(),
                            )
                        })?
                        .to_owned();
                    let cred = v
                        .get("uuid")
                        .or_else(|| v.get("password"))
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                    self.control_plane.add_user(DynamicUser {
                        id,
                        inbound_tag,
                        credential: cred,
                    })?;
                    Ok(b"{}".to_vec())
                } else {
                    let (inbound_tag, id, credential, is_remove) =
                        parse_pb_alter_inbound(req_body)?;
                    if is_remove {
                        let _ = self.control_plane.remove_user(&id);
                    } else {
                        self.control_plane.add_user(DynamicUser {
                            id,
                            inbound_tag,
                            credential,
                        })?;
                    }
                    Ok(Vec::new())
                }
            }
            "/xray.app.router.command.RoutingService/GetBalancerInfo"
            | "/v2ray.core.app.router.command.RoutingService/GetBalancerInfo" => {
                if !self.has_service(&V2RayServiceKind::RoutingService) {
                    return Err(ZurvanError::Protocol("RoutingService not enabled".into()));
                }
                let info = self.build_balancer_info();
                if is_json {
                    serde_json::to_vec(&info)
                        .map_err(|e| ZurvanError::Protocol(format!("RoutingService encode: {e}")))
                } else {
                    let mut out = BytesMut::new();
                    if let Some(tags) = info
                        .pointer("/balancer/principleTarget/tag")
                        .and_then(serde_json::Value::as_array)
                    {
                        let mut pt = BytesMut::new();
                        for t in tags {
                            if let Some(s) = t.as_str() {
                                put_pb_string(&mut pt, 1, s);
                            }
                        }
                        let mut balancer = BytesMut::new();
                        put_pb_bytes(&mut balancer, 1, &pt);
                        put_pb_bytes(&mut out, 1, &balancer);
                    }
                    Ok(out.to_vec())
                }
            }
            "/xray.app.log.command.LoggerService/RestartLogger"
            | "/v2ray.core.app.log.command.LoggerService/RestartLogger" => {
                if !self.has_service(&V2RayServiceKind::LoggerService) {
                    return Err(ZurvanError::Protocol("LoggerService not enabled".into()));
                }
                info!("RestartLogger invoked: runtime tracing subscriber remains active");
                if is_json {
                    Ok(br#"{"status":"active","restarted":false,"message":"runtime tracing subscriber is active"}"#.to_vec())
                } else {
                    Ok(Vec::new())
                }
            }
            other => Err(ZurvanError::Protocol(format!("unknown V2Ray RPC: {other}"))),
        }
    }
}

#[derive(Debug)]
pub struct V2RayGrpcServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    dispatcher: Arc<V2RayApiDispatcher>,
}

impl V2RayGrpcServer {
    pub async fn bind(addr: SocketAddr, dispatcher: Arc<V2RayApiDispatcher>) -> Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        Ok(Self {
            listener,
            local_addr,
            dispatcher,
        })
    }

    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn serve(self, cancel: CancellationToken) {
        info!(addr = %self.local_addr, "V2Ray gRPC API listening");
        let sem = Arc::new(tokio::sync::Semaphore::new(64));
        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                res = self.listener.accept() => {
                    let Ok((stream, _)) = res else { break; };
                    let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let disp = Arc::clone(&self.dispatcher);
                    let conn_cancel = cancel.child_token();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let Ok(Ok(mut conn)) = tokio::time::timeout(
                            std::time::Duration::from_secs(10),
                            h2::server::handshake(stream),
                        )
                        .await
                        else {
                            return;
                        };
                        loop {
                            let next_req = tokio::select! {
                                biased;
                                () = conn_cancel.cancelled() => break,
                                req = conn.accept() => req,
                            };
                            let Some(Ok((req, mut respond))) = next_req else { break; };
                            let path = req.uri().path().to_owned();
                            let auth_header = req
                                .headers()
                                .get(http::header::AUTHORIZATION)
                                .and_then(|v| v.to_str().ok())
                                .map(|s| {
                                    let trimmed = s.trim();
                                    if trimmed
                                        .get(..7)
                                        .is_some_and(|p| p.eq_ignore_ascii_case("bearer "))
                                    {
                                        trimmed[7..].trim()
                                    } else {
                                        trimmed
                                    }
                                })
                                .map(str::to_owned);
                            let content_type = req
                                .headers()
                                .get(http::header::CONTENT_TYPE)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("")
                                .to_ascii_lowercase();
                            let is_json_ct = content_type.contains("json");

                            if !disp.control_plane.authorize(auth_header.as_deref()) {
                                send_grpc_response(&mut respond, "16", Some("unauthenticated"), Vec::new());
                                continue;
                            }

                            let mut body = req.into_body();
                            let mut raw = BytesMut::new();
                            let mut too_large = false;
                            while let Some(Ok(chunk)) = body.data().await {
                                let _ = body.flow_control().release_capacity(chunk.len());
                                if raw.len().saturating_add(chunk.len()) > MAX_BODY_BYTES {
                                    too_large = true;
                                    break;
                                }
                                raw.extend_from_slice(&chunk);
                            }
                            if too_large {
                                send_grpc_response(&mut respond, "8", Some("request body exceeds limit"), Vec::new());
                                continue;
                            }

                            let payload = match decode_grpc_frame(&raw) {
                                Ok((p, _)) => p,
                                Err(err) => {
                                    if is_json_ct {
                                        &raw[..]
                                    } else {
                                        let status = if err.to_string().contains("compressed") {
                                            "12"
                                        } else {
                                            "3"
                                        };
                                        send_grpc_response(&mut respond, status, Some(&err.to_string()), Vec::new());
                                        continue;
                                    }
                                }
                            };
                            let (grpc_status, grpc_msg, frame_bytes) = match disp.handle_rpc(&path, payload) {
                                Ok(resp) => match encode_grpc_frame(&resp) {
                                    Ok(f) => ("0", None, f),
                                    Err(err) => ("13", Some(err.to_string()), Vec::new()),
                                },
                                Err(err) => (grpc_status_for_error(&err), Some(err.to_string()), Vec::new()),
                            };
                            send_grpc_response(&mut respond, grpc_status, grpc_msg.as_deref(), frame_bytes);
                        }
                    });
                }
            }
        }
    }
}

fn send_grpc_response(
    respond: &mut h2::server::SendResponse<Bytes>,
    grpc_status: &str,
    grpc_message: Option<&str>,
    frame_bytes: Vec<u8>,
) {
    let resp = http::Response::builder()
        .status(200)
        .header("content-type", "application/grpc")
        .body(())
        .unwrap_or_default();
    if let Ok(mut send) = respond.send_response(resp, false) {
        if !frame_bytes.is_empty() {
            let _ = send.send_data(Bytes::from(frame_bytes), false);
        }
        let mut trailers = http::HeaderMap::new();
        if let Ok(val) = http::HeaderValue::from_str(grpc_status) {
            trailers.insert("grpc-status", val);
        }
        if let Some(msg) = grpc_message {
            let encoded = percent_encode_grpc_message(msg);
            if let Ok(val) = http::HeaderValue::from_str(&encoded) {
                trailers.insert("grpc-message", val);
            }
        }
        let _ = send.send_trailers(trailers);
    }
}

#[derive(Debug)]
pub struct SsmApiHandler {
    control_plane: Arc<ControlPlane>,
}

impl SsmApiHandler {
    pub const fn new(control_plane: Arc<ControlPlane>) -> Self {
        Self { control_plane }
    }

    pub fn handle_request(
        &self,
        method: &str,
        path_and_query: &str,
        body: &[u8],
    ) -> (u16, Vec<u8>) {
        self.handle_request_with_auth(method, path_and_query, body, None)
    }

    pub fn handle_request_with_auth(
        &self,
        method: &str,
        path_and_query: &str,
        body: &[u8],
        auth_token: Option<&str>,
    ) -> (u16, Vec<u8>) {
        if !self.control_plane.authorize(auth_token) {
            return (401, b"{\"error\":\"unauthorized\"}".to_vec());
        }
        let (path, query) = path_and_query
            .split_once('?')
            .unwrap_or((path_and_query, ""));
        let reset = query
            .split('&')
            .any(|kv| kv == "reset=true" || kv == "reset=1");
        match (method, path) {
            ("GET", "/servers/v1/stats") => {
                let stats = self.control_plane.query_user_stats(reset);
                let out = serde_json::to_vec(&serde_json::json!({ "users": stats }))
                    .unwrap_or_else(|_| b"{}".to_vec());
                (200, out)
            }
            ("GET", "/servers/v1/users") => {
                let users: Vec<serde_json::Value> = self
                    .control_plane
                    .list_users()
                    .into_iter()
                    .map(|u| {
                        serde_json::json!({
                            "id": u.id,
                            "inbound_tag": u.inbound_tag,
                        })
                    })
                    .collect();
                let out = serde_json::to_vec(&serde_json::json!({ "users": users }))
                    .unwrap_or_else(|_| b"{}".to_vec());
                (200, out)
            }
            ("POST", "/servers/v1/users") => match serde_json::from_slice::<DynamicUser>(body) {
                Ok(user) => match self.control_plane.add_user(user) {
                    Ok(()) => (201, b"{\"status\":\"ok\"}".to_vec()),
                    Err(err) => (
                        400,
                        serde_json::to_vec(&serde_json::json!({ "error": err.to_string() }))
                            .unwrap_or_else(|_| b"{\"error\":\"add failed\"}".to_vec()),
                    ),
                },
                Err(_) => (400, b"{\"error\":\"invalid user payload\"}".to_vec()),
            },
            ("PUT", p) if p.starts_with("/servers/v1/users/") => {
                let raw_id = p.strip_prefix("/servers/v1/users/").unwrap_or("");
                let id = percent_decode_simple(raw_id);
                if id.is_empty() {
                    return (400, b"{\"error\":\"missing user id\"}".to_vec());
                }
                match serde_json::from_slice::<DynamicUser>(body) {
                    Ok(mut user) => {
                        user.id = id;
                        match self.control_plane.add_user(user) {
                            Ok(()) => (200, b"{\"status\":\"ok\"}".to_vec()),
                            Err(err) => (
                                400,
                                serde_json::to_vec(
                                    &serde_json::json!({ "error": err.to_string() }),
                                )
                                .unwrap_or_else(|_| b"{\"error\":\"update failed\"}".to_vec()),
                            ),
                        }
                    }
                    Err(_) => (400, b"{\"error\":\"invalid user payload\"}".to_vec()),
                }
            }
            ("DELETE", p) if p.starts_with("/servers/v1/users/") => {
                let raw_id = p.strip_prefix("/servers/v1/users/").unwrap_or("");
                let id = percent_decode_simple(raw_id);
                let removed = self.control_plane.remove_user(&id);
                if removed {
                    (204, Vec::new())
                } else {
                    (404, b"{\"error\":\"not found\"}".to_vec())
                }
            }
            _ => (404, b"{\"error\":\"not found\"}".to_vec()),
        }
    }
}

#[derive(Debug)]
pub struct SsmApiServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    handler: Arc<SsmApiHandler>,
}

impl SsmApiServer {
    pub async fn bind(addr: SocketAddr, handler: Arc<SsmApiHandler>) -> Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        Ok(Self {
            listener,
            local_addr,
            handler,
        })
    }

    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn serve(self, cancel: CancellationToken) {
        info!(addr = %self.local_addr, "SSM API listening");
        let sem = Arc::new(tokio::sync::Semaphore::new(64));
        loop {
            tokio::select! {
                biased;
                () = cancel.cancelled() => break,
                res = self.listener.accept() => {
                    let Ok((mut stream, _)) = res else { break; };
                    let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                        drop(stream);
                        continue;
                    };
                    let h = Arc::clone(&self.handler);
                    tokio::spawn(async move {
                        let _permit = permit;
                        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
                        let mut buf = Vec::with_capacity(4096);
                        let mut chunk = [0_u8; 4096];
                        let header_end = loop {
                            let Ok(Ok(n)) = tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await else { return; };
                            if n == 0 {
                                break None;
                            }
                            buf.extend_from_slice(&chunk[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break Some(pos);
                            }
                            if buf.len() > MAX_HEADER_BYTES {
                                let _ = write_ssm_response(&mut stream, 431, br#"{"error":"headers too large"}"#).await;
                                return;
                            }
                        };
                        let Some(sep) = header_end else { return; };
                        let head = String::from_utf8_lossy(&buf[..sep]).into_owned();
                        let content_length: usize = head
                            .lines()
                            .find_map(|line| {
                                let (k, v) = line.split_once(':')?;
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    v.trim().parse::<usize>().ok()
                                } else {
                                    None
                                }
                            })
                            .unwrap_or(0);
                        if content_length > MAX_BODY_BYTES {
                            let _ = write_ssm_response(&mut stream, 413, br#"{"error":"payload too large"}"#).await;
                            return;
                        }
                        let total_needed = sep + 4 + content_length;
                        while buf.len() < total_needed {
                            let Ok(Ok(n)) = tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await else { return; };
                            if n == 0 {
                                break;
                            }
                            buf.extend_from_slice(&chunk[..n]);
                        }
                        let auth_token = head.lines().find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            if !k.trim().eq_ignore_ascii_case("authorization") {
                                return None;
                            }
                            let trimmed = v.trim();
                            if trimmed
                                .get(..7)
                                .is_some_and(|p| p.eq_ignore_ascii_case("bearer "))
                            {
                                Some(trimmed[7..].trim())
                            } else {
                                Some(trimmed)
                            }
                        });
                        let mut first = head.lines().next().unwrap_or("").split_whitespace();
                        let method = first.next().unwrap_or("GET");
                        let path_and_query = first.next().unwrap_or("/");
                        let body_end = total_needed.min(buf.len());
                        let body = buf.get(sep + 4..body_end).unwrap_or(&[]);
                        let (status, resp_body) =
                            h.handle_request_with_auth(method, path_and_query, body, auth_token);
                        let _ = write_ssm_response(&mut stream, status, &resp_body).await;
                    });
                }
            }
        }
    }
}

async fn write_ssm_response(
    stream: &mut tokio::net::TcpStream,
    status: u16,
    resp_body: &[u8],
) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        _ => "Not Found",
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        resp_body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    if !resp_body.is_empty() {
        stream.write_all(resp_body).await?;
    }
    stream.flush().await
}

pub fn warn_invalid_listen(kind: &str, listen: &str, err: &dyn std::fmt::Display) {
    warn!(service = kind, listen = listen, error = %err, "failed to bind auxiliary service");
}
