use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use uuid::Uuid;
use zurvan_common::{Address, Host, Result, TrafficCounters, ZurvanError};

pub const VLESS_VERSION: u8 = 0x00;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum VlessCommand {
    Tcp = 0x01,
    Udp = 0x02,
    Mux = 0x03,
}

impl VlessCommand {
    pub fn from_byte(b: u8) -> Result<Self> {
        match b {
            0x01 => Ok(Self::Tcp),
            0x02 => Ok(Self::Udp),
            0x03 => Ok(Self::Mux),
            other => Err(ZurvanError::Protocol(format!(
                "unsupported VLESS command: {other:#x}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VlessAddons {
    pub flow: String,
    pub seed: Vec<u8>,
}

impl VlessAddons {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.flow.is_empty() {
            out.push(0x0A);
            encode_varint(self.flow.len() as u64, &mut out);
            out.extend_from_slice(self.flow.as_bytes());
        }
        if !self.seed.is_empty() {
            out.push(0x12);
            encode_varint(self.seed.len() as u64, &mut out);
            out.extend_from_slice(&self.seed);
        }
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self> {
        let mut addons = Self::default();
        let mut pos = 0_usize;
        while pos < data.len() {
            let (tag, c1) = decode_varint(&data[pos..])?;
            pos += c1;
            let field_num = tag >> 3;
            let wire_type = tag & 0x07;
            if wire_type != 2 {
                return Err(ZurvanError::Protocol(format!(
                    "unsupported VLESS Addons wire type {wire_type}"
                )));
            }
            let (len, c2) = decode_varint(&data[pos..])?;
            pos += c2;
            let len = usize::try_from(len)
                .map_err(|_| ZurvanError::Protocol("VLESS Addons length overflow".to_owned()))?;
            if pos + len > data.len() {
                return Err(ZurvanError::Protocol(
                    "truncated VLESS Addons field".to_owned(),
                ));
            }
            let slice = &data[pos..pos + len];
            pos += len;
            match field_num {
                1 => {
                    std::str::from_utf8(slice)
                        .map_err(|_| ZurvanError::Protocol("non-UTF8 VLESS flow".to_owned()))?
                        .clone_into(&mut addons.flow);
                }
                2 => addons.seed = slice.to_vec(),
                _ => {}
            }
        }
        Ok(addons)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VlessRequest {
    pub uuid: [u8; 16],
    pub addons: VlessAddons,
    pub command: VlessCommand,
    pub destination: Option<Address>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VlessResponse {
    pub addons: VlessAddons,
}

pub fn encode_vless_request(req: &VlessRequest) -> Result<Vec<u8>> {
    let addons_bytes = req.addons.encode();
    let addons_len = u8::try_from(addons_bytes.len())
        .map_err(|_| ZurvanError::Protocol("VLESS addons exceed 255 bytes".to_owned()))?;

    let mut buf = Vec::with_capacity(64 + addons_bytes.len());
    buf.push(VLESS_VERSION);
    buf.extend_from_slice(&req.uuid);
    buf.push(addons_len);
    buf.extend_from_slice(&addons_bytes);
    buf.push(req.command as u8);

    if req.command != VlessCommand::Mux {
        let dest = req.destination.as_ref().ok_or_else(|| {
            ZurvanError::InvalidAddress("VLESS TCP/UDP request requires destination".to_owned())
        })?;
        buf.extend_from_slice(&dest.port.to_be_bytes());
        match &dest.host {
            Host::Ip(IpAddr::V4(v4)) => {
                buf.push(0x01);
                buf.extend_from_slice(&v4.octets());
            }
            Host::Domain(domain) => {
                let dlen = u8::try_from(domain.len()).map_err(|_| {
                    ZurvanError::InvalidAddress("VLESS domain exceeds 255 bytes".to_owned())
                })?;
                buf.push(0x02);
                buf.push(dlen);
                buf.extend_from_slice(domain.as_bytes());
            }
            Host::Ip(IpAddr::V6(v6)) => {
                buf.push(0x03);
                buf.extend_from_slice(&v6.octets());
            }
        }
    }

    Ok(buf)
}

pub async fn write_vless_request<W: AsyncWrite + Unpin>(
    writer: &mut W,
    req: &VlessRequest,
) -> Result<()> {
    let buf = encode_vless_request(req)?;
    writer.write_all(&buf).await?;
    writer.flush().await?;
    Ok(())
}

pub async fn read_vless_request<R: AsyncRead + Unpin>(reader: &mut R) -> Result<VlessRequest> {
    let mut head = [0_u8; 18];
    reader.read_exact(&mut head).await?;
    if head[0] != VLESS_VERSION {
        return Err(ZurvanError::Protocol(format!(
            "unsupported VLESS version: {:#x}",
            head[0]
        )));
    }
    let mut uuid = [0_u8; 16];
    uuid.copy_from_slice(&head[1..17]);

    let addons_len = usize::from(head[17]);
    let addons = if addons_len > 0 {
        let mut abuf = vec![0_u8; addons_len];
        reader.read_exact(&mut abuf).await?;
        VlessAddons::decode(&abuf)?
    } else {
        VlessAddons::default()
    };

    let command = VlessCommand::from_byte(reader.read_u8().await?)?;
    let destination = if command == VlessCommand::Mux {
        None
    } else {
        let port = reader.read_u16().await?;
        let atyp = reader.read_u8().await?;
        let host = match atyp {
            0x01 => {
                let mut octets = [0_u8; 4];
                reader.read_exact(&mut octets).await?;
                Host::Ip(IpAddr::V4(Ipv4Addr::from(octets)))
            }
            0x02 => {
                let len = usize::from(reader.read_u8().await?);
                let mut d = vec![0_u8; len];
                reader.read_exact(&mut d).await?;
                let s = String::from_utf8(d)
                    .map_err(|_| ZurvanError::InvalidAddress("non-UTF8 VLESS domain".to_owned()))?;
                Host::Domain(s)
            }
            0x03 => {
                let mut octets = [0_u8; 16];
                reader.read_exact(&mut octets).await?;
                Host::Ip(IpAddr::V6(Ipv6Addr::from(octets)))
            }
            other => {
                return Err(ZurvanError::Protocol(format!(
                    "unsupported VLESS address type: {other:#x}"
                )));
            }
        };
        Some(Address { host, port })
    };

    Ok(VlessRequest {
        uuid,
        addons,
        command,
        destination,
    })
}

pub async fn write_vless_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    resp: &VlessResponse,
) -> Result<()> {
    let addons_bytes = resp.addons.encode();
    let addons_len = u8::try_from(addons_bytes.len())
        .map_err(|_| ZurvanError::Protocol("VLESS response addons exceed 255 bytes".to_owned()))?;
    let mut buf = Vec::with_capacity(2 + addons_bytes.len());
    buf.push(VLESS_VERSION);
    buf.push(addons_len);
    buf.extend_from_slice(&addons_bytes);
    writer.write_all(&buf).await?;
    Ok(())
}

pub async fn read_vless_response<R: AsyncRead + Unpin>(reader: &mut R) -> Result<VlessResponse> {
    let mut head = [0_u8; 2];
    reader.read_exact(&mut head).await?;
    if head[0] != VLESS_VERSION {
        return Err(ZurvanError::Protocol(format!(
            "unsupported VLESS response version: {:#x}",
            head[0]
        )));
    }
    let addons_len = usize::from(head[1]);
    let addons = if addons_len > 0 {
        let mut abuf = vec![0_u8; addons_len];
        reader.read_exact(&mut abuf).await?;
        VlessAddons::decode(&abuf)?
    } else {
        VlessAddons::default()
    };
    Ok(VlessResponse { addons })
}

#[derive(Debug, Clone)]
pub struct VlessUserEntry {
    pub name: Arc<str>,
    pub uuid: [u8; 16],
    pub flow: Option<String>,
    pub counters: Arc<TrafficCounters>,
}

#[derive(Debug, Default)]
pub struct VlessUserTable {
    users: dashmap::DashMap<[u8; 16], VlessUserEntry>,
}

impl VlessUserTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_uuid_str(
        &self,
        name: impl Into<Arc<str>>,
        uuid_str: &str,
        flow: Option<String>,
    ) -> Result<[u8; 16]> {
        let parsed = Uuid::parse_str(uuid_str)
            .map_err(|err| ZurvanError::Protocol(format!("invalid VLESS UUID: {err}")))?;
        let bytes = *parsed.as_bytes();
        self.users.insert(
            bytes,
            VlessUserEntry {
                name: name.into(),
                uuid: bytes,
                flow,
                counters: Arc::new(TrafficCounters::new()),
            },
        );
        Ok(bytes)
    }

    pub fn remove_by_name(&self, name: &str) -> bool {
        let before = self.users.len();
        self.users.retain(|_, v| v.name.as_ref() != name);
        self.users.len() < before
    }

    #[inline]
    pub fn get(&self, uuid: &[u8; 16]) -> Option<VlessUserEntry> {
        self.users.get(uuid).map(|r| r.value().clone())
    }

    pub fn len(&self) -> usize {
        self.users.len()
    }

    pub fn is_empty(&self) -> bool {
        self.users.is_empty()
    }
}

fn encode_varint(mut val: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn decode_varint(data: &[u8]) -> Result<(u64, usize)> {
    let mut val = 0_u64;
    for (idx, &b) in data.iter().take(10).enumerate() {
        val |= u64::from(b & 0x7F) << (idx * 7);
        if (b & 0x80) == 0 {
            return Ok((val, idx + 1));
        }
    }
    Err(ZurvanError::Protocol("invalid protobuf varint".to_owned()))
}
