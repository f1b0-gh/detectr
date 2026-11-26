use super::{IocBinding, IocKind};
use crate::{Error, Event, Violation};
use enrichr::Subject;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Key {
    Hash(String),
    Ip(IpAddr),
    Domain(String),
    Prefix(Prefix),
    Endpoint(Transport, SocketAddr),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Transport {
    Tcp,
    Udp,
}
impl Transport {
    fn parse(raw: &str) -> Result<Self, Error> {
        if raw.eq_ignore_ascii_case("tcp") {
            Ok(Self::Tcp)
        } else if raw.eq_ignore_ascii_case("udp") {
            Ok(Self::Udp)
        } else {
            Err(Error::Contract(Violation::Event))
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Prefix {
    network: IpAddr,
    width: u8,
}
impl Prefix {
    pub(super) fn covering(ip: IpAddr, width: u8) -> Result<Self, Error> {
        let network = match ip {
            IpAddr::V4(ip) if width <= 32 => {
                let mask = if width == 0 {
                    0
                } else {
                    u32::MAX << (32 - width)
                };
                IpAddr::V4(Ipv4Addr::from(u32::from(ip) & mask))
            }
            IpAddr::V6(ip) if width <= 128 => {
                let mask = if width == 0 {
                    0
                } else {
                    u128::MAX << (128 - width)
                };
                IpAddr::V6(Ipv6Addr::from(u128::from(ip) & mask))
            }
            _ => return Err(Error::Contract(Violation::Source)),
        };
        Ok(Self { network, width })
    }
    pub(super) fn family_width(self) -> (bool, u8) {
        (self.network.is_ipv6(), self.width)
    }
    fn parse(raw: &str) -> Result<Self, Error> {
        let (address, width) = raw
            .split_once('/')
            .ok_or(Error::Contract(Violation::Source))?;
        let ip: IpAddr = address.parse()?;
        let bits: u8 = width.parse()?;
        if width != bits.to_string() {
            return Err(Error::Contract(Violation::Source));
        }
        let prefix = Self::covering(ip, bits)?;
        // A source must identify the network explicitly, not smuggle host bits
        // into a value that would silently cover a broader range.
        if prefix.network != ip {
            return Err(Error::Contract(Violation::Source));
        }
        Ok(prefix)
    }
}

impl Key {
    pub(super) fn parse(kind: IocKind, raw: &str) -> Result<Self, Error> {
        if raw.len() > 256 {
            return Err(Error::Contract(Violation::Limit));
        }
        Ok(match kind {
            IocKind::Sha256 => {
                let value = raw.to_ascii_lowercase();
                Subject::Hash(value.clone()).validate()?;
                Self::Hash(value)
            }
            IocKind::Ip => Self::Ip(raw.parse()?),
            IocKind::Domain => {
                let value = raw.strip_suffix('.').unwrap_or(raw).to_ascii_lowercase();
                Subject::Domain(value.clone()).validate()?;
                Self::Domain(value)
            }
            IocKind::IpPrefix => Self::Prefix(Prefix::parse(raw)?),
            IocKind::Endpoint => {
                let (transport, address) = raw
                    .split_once("://")
                    .ok_or(Error::Contract(Violation::Source))?;
                if address.contains('%') {
                    return Err(Error::Contract(Violation::Source));
                }
                let address: SocketAddr = address.parse()?;
                if address.port() == 0 {
                    return Err(Error::Contract(Violation::Source));
                }
                Self::Endpoint(Transport::parse(transport)?, address)
            }
        })
    }
    pub(super) fn canonical(&self) -> String {
        match self {
            Self::Hash(s) | Self::Domain(s) => s.clone(),
            Self::Ip(ip) => ip.to_string(),
            Self::Prefix(prefix) => format!("{}/{}", prefix.network, prefix.width),
            Self::Endpoint(transport, address) => format!("{}://{address}", transport.name()),
        }
    }
}

impl IocBinding {
    pub(super) fn observed(&self, event: &Event) -> Result<Option<Key>, Error> {
        let get = |field: &str| event.fields.get(field).filter(|v| !v.is_null());
        let raw = get(&self.field)
            .map(|v| v.as_str().ok_or(Error::Contract(Violation::Event)))
            .transpose()?;
        if raw.is_some_and(|s| s.len() > 256) {
            return Err(Error::Contract(Violation::Limit));
        }
        if self.kind == IocKind::Endpoint {
            let port_field = self
                .port_field
                .as_deref()
                .ok_or(Error::Contract(Violation::Package))?;
            let protocol_field = self
                .protocol_field
                .as_deref()
                .ok_or(Error::Contract(Violation::Package))?;
            // Validate every present constituent before deciding that the binding
            // is missing. An absent field must not hide malformed input elsewhere.
            let ip = raw.map(str::parse::<IpAddr>).transpose()?;
            let port = get(port_field)
                .map(|port| {
                    port.as_u64()
                        .and_then(|n| u16::try_from(n).ok())
                        .filter(|n| *n > 0)
                        .ok_or(Error::Contract(Violation::Event))
                })
                .transpose()?;
            let transport = get(protocol_field)
                .map(|protocol| {
                    Transport::parse(protocol.as_str().ok_or(Error::Contract(Violation::Event))?)
                })
                .transpose()?;
            let (Some(ip), Some(port), Some(transport)) = (ip, port, transport) else {
                return Ok(None);
            };
            return Ok(Some(Key::Endpoint(transport, SocketAddr::new(ip, port))));
        }
        let Some(raw) = raw else {
            return Ok(None);
        };
        let kind = if self.kind == IocKind::IpPrefix {
            IocKind::Ip
        } else {
            self.kind
        };
        Ok(Some(Key::parse(kind, raw)?))
    }
}
