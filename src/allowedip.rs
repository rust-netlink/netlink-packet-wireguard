// SPDX-License-Identifier: MIT

use std::net::IpAddr;

use bitflags::bitflags;
use netlink_packet_core::{
    append_bytes, append_u16, append_u32, parse_ip, parse_u16, parse_u32,
    parse_u8, DecodeError, DefaultNla, EmitWriter, Emitable, EncodeError,
    EncodeErrorKind, ErrorContext, Nla, NlaBuffer, Parseable, NLA_F_NESTED,
};

use crate::nla::{check_known_nla_flags, check_nla_index};

const WGALLOWEDIP_A_FAMILY: u16 = 1;
const WGALLOWEDIP_A_IPADDR: u16 = 2;
const WGALLOWEDIP_A_CIDR_MASK: u16 = 3;
const WGALLOWEDIP_A_FLAGS: u16 = 4;

/// One entry in the `WGPEER_A_ALLOWEDIPS` indexed array.
///
/// `index` is used as the nested attribute type. The kernel currently emits
/// zero on `GET_DEVICE` and ignores it on `SET_DEVICE`; non-zero values are
/// still preserved for lossless round trips.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct WireguardAllowedIp {
    /// Nested attribute type for this entry.
    ///
    /// Must not exceed `NLA_TYPE_MASK` (`0x3fff`); emission fails otherwise.
    pub index: u16,
    /// Attributes describing this allowed IP prefix.
    pub attributes: Vec<WireguardAllowedIpAttr>,
}

impl WireguardAllowedIp {
    /// Create an indexed allowed-IP entry.
    pub fn new(index: u16, attributes: Vec<WireguardAllowedIpAttr>) -> Self {
        Self { index, attributes }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for WireguardAllowedIp {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        Ok(Self {
            index: buf.kind_bare(),
            attributes: Vec::<WireguardAllowedIpAttr>::parse(buf)?,
        })
    }
}

impl Nla for WireguardAllowedIp {
    fn kind(&self) -> u16 {
        self.index | NLA_F_NESTED
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        check_nla_index(self.index, "WireguardAllowedIp")?;
        self.validate()?;
        self.attributes.as_slice().emit_nested(out)
    }
}

impl WireguardAllowedIp {
    pub(crate) fn validate(&self) -> Result<(), EncodeError> {
        let mut family = None;
        let mut ip = None;
        let mut cidr = None;

        for attr in &self.attributes {
            match attr {
                WireguardAllowedIpAttr::Family(value) => family = Some(*value),
                WireguardAllowedIpAttr::IpAddr(value) => ip = Some(*value),
                WireguardAllowedIpAttr::Cidr(value) => cidr = Some(*value),
                WireguardAllowedIpAttr::Flags(_) => {}
                WireguardAllowedIpAttr::Other(nla) => {
                    if !is_known_allowedip_attr(nla.kind_bare()) {
                        continue;
                    }
                    match parse_raw_attr(nla)? {
                        WireguardAllowedIpAttr::Family(value) => {
                            family = Some(value)
                        }
                        WireguardAllowedIpAttr::IpAddr(value) => {
                            ip = Some(value)
                        }
                        WireguardAllowedIpAttr::Cidr(value) => {
                            cidr = Some(value)
                        }
                        WireguardAllowedIpAttr::Flags(_)
                        | WireguardAllowedIpAttr::Other(_) => {}
                    }
                }
            }
        }

        let family = family.ok_or_else(|| {
            invalid_allowed_ip("missing WGALLOWEDIP_A_FAMILY")
        })?;
        let ip = ip.ok_or_else(|| {
            invalid_allowed_ip("missing WGALLOWEDIP_A_IPADDR")
        })?;
        let cidr = cidr.ok_or_else(|| {
            invalid_allowed_ip("missing WGALLOWEDIP_A_CIDR_MASK")
        })?;

        let max_cidr = match (family, ip) {
            (WireguardAddressFamily::Ipv4, IpAddr::V4(_)) => 32,
            (WireguardAddressFamily::Ipv6, IpAddr::V6(_)) => 128,
            (
                WireguardAddressFamily::Ipv4 | WireguardAddressFamily::Ipv6,
                _,
            ) => {
                return Err(invalid_allowed_ip(format!(
                    "address family {family:?} does not match address {ip}"
                )));
            }
            // The kernel currently defines only AF_INET and AF_INET6. Keep
            // unknown families lossless so packets from newer producers can
            // still round-trip.
            (WireguardAddressFamily::Other(_), _) => return Ok(()),
        };
        if cidr > max_cidr {
            return Err(invalid_allowed_ip(format!(
                "CIDR prefix length {cidr} exceeds {max_cidr} for {ip}"
            )));
        }
        Ok(())
    }
}

fn invalid_allowed_ip(message: impl Into<String>) -> EncodeError {
    EncodeError::new(EncodeErrorKind::InvalidValue, message)
}

fn decode_to_encode(err: DecodeError) -> EncodeError {
    invalid_allowed_ip(err.to_string())
}

fn is_known_allowedip_attr(kind: u16) -> bool {
    matches!(
        kind,
        WGALLOWEDIP_A_FAMILY
            | WGALLOWEDIP_A_IPADDR
            | WGALLOWEDIP_A_CIDR_MASK
            | WGALLOWEDIP_A_FLAGS
    )
}

fn parse_raw_attr(
    nla: &DefaultNla,
) -> Result<WireguardAllowedIpAttr, EncodeError> {
    let mut raw = Vec::new();
    nla.emit(&mut raw)?;
    let buf = NlaBuffer::new(&raw).map_err(decode_to_encode)?;
    WireguardAllowedIpAttr::parse(&buf).map_err(decode_to_encode)
}

const AF_INET6: u16 = 10;
const AF_INET: u16 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WireguardAddressFamily {
    Ipv4,
    Ipv6,
    Other(u16),
}

impl From<u16> for WireguardAddressFamily {
    fn from(d: u16) -> Self {
        match d {
            AF_INET6 => Self::Ipv6,
            AF_INET => Self::Ipv4,
            _ => Self::Other(d),
        }
    }
}

impl From<WireguardAddressFamily> for u16 {
    fn from(v: WireguardAddressFamily) -> u16 {
        match v {
            WireguardAddressFamily::Ipv6 => AF_INET6,
            WireguardAddressFamily::Ipv4 => AF_INET,
            WireguardAddressFamily::Other(d) => d,
        }
    }
}

const WGALLOWEDIP_F_REMOVE_ME: u32 = 1;

bitflags! {
    /// Flags of a WireGuard allowed-IP operation.
    ///
    /// `all()` contains only flags defined by the kernel. Unknown bits are
    /// retained when parsing.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[non_exhaustive]
    pub struct WireguardAllowedIpFlags: u32 {
        const RemoveMe = WGALLOWEDIP_F_REMOVE_ME;
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WireguardAllowedIpAttr {
    Family(WireguardAddressFamily),
    IpAddr(IpAddr),
    Cidr(u8),
    Flags(WireguardAllowedIpFlags),
    /// An attribute not recognized by this crate.
    ///
    /// A known attribute supplied through this variant must use the canonical
    /// [`Nla::kind`] flags. Emission rejects mismatched flags.
    Other(DefaultNla),
}

impl Nla for WireguardAllowedIpAttr {
    fn kind(&self) -> u16 {
        match self {
            Self::Family(_) => WGALLOWEDIP_A_FAMILY,
            Self::IpAddr(_) => WGALLOWEDIP_A_IPADDR,
            Self::Cidr(_) => WGALLOWEDIP_A_CIDR_MASK,
            Self::Flags(_) => WGALLOWEDIP_A_FLAGS,
            Self::Other(nla) => nla.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.validate()?;
        match self {
            Self::Family(v) => append_u16(out, u16::from(*v)),
            Self::IpAddr(ip) => match ip {
                IpAddr::V4(ip) => append_bytes(out, &ip.octets()),
                IpAddr::V6(ip) => append_bytes(out, &ip.octets()),
            },
            Self::Cidr(v) => out.push(*v),
            Self::Flags(v) => append_u32(out, v.bits()),
            Self::Other(nla) => return nla.emit_value(out),
        }
        Ok(())
    }
}

impl WireguardAllowedIpAttr {
    fn validate(&self) -> Result<(), EncodeError> {
        if let Self::Other(nla) = self {
            if is_known_allowedip_attr(nla.kind_bare()) {
                let parsed = parse_raw_attr(nla)?;
                check_known_nla_flags(
                    nla.kind(),
                    parsed.kind(),
                    "WireGuard allowed-IP",
                )?;
            }
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for WireguardAllowedIpAttr {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            WGALLOWEDIP_A_FAMILY => Self::Family(
                parse_u16(payload)
                    .context("invalid WGALLOWEDIP_A_FAMILY value")?
                    .into(),
            ),
            WGALLOWEDIP_A_IPADDR => Self::IpAddr(
                parse_ip(payload)
                    .context("invalid WGALLOWEDIP_A_IPADDR value")?,
            ),
            WGALLOWEDIP_A_CIDR_MASK => Self::Cidr(
                parse_u8(payload)
                    .context("invalid WGALLOWEDIP_A_CIDR_MASK value")?,
            ),
            WGALLOWEDIP_A_FLAGS => {
                Self::Flags(WireguardAllowedIpFlags::from_bits_retain(
                    parse_u32(payload)
                        .context("invalid WGALLOWEDIP_A_FLAGS value")?,
                ))
            }
            kind => Self::Other(
                DefaultNla::parse(buf)
                    .context(format!("unknown NLA type {kind}"))?,
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use netlink_packet_core::{
        NLA_F_NESTED, NLA_F_NET_BYTEORDER, NLA_TYPE_MASK,
    };

    use super::*;

    fn allowed_ip(
        family: WireguardAddressFamily,
        ip: IpAddr,
        cidr: u8,
    ) -> WireguardAllowedIp {
        WireguardAllowedIp::new(
            0,
            vec![
                WireguardAllowedIpAttr::Family(family),
                WireguardAllowedIpAttr::IpAddr(ip),
                WireguardAllowedIpAttr::Cidr(cidr),
            ],
        )
    }

    #[test]
    fn validates_family_address_and_prefix_length() {
        for allowed_ip in [
            allowed_ip(
                WireguardAddressFamily::Ipv4,
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                32,
            ),
            allowed_ip(
                WireguardAddressFamily::Ipv6,
                IpAddr::V6(Ipv6Addr::from(0x2001_0db8_u128 << 96 | 1)),
                128,
            ),
            allowed_ip(
                WireguardAddressFamily::Ipv4,
                IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                0,
            ),
        ] {
            assert!(allowed_ip.emit(&mut Vec::new()).is_ok());
        }

        for invalid in [
            allowed_ip(
                WireguardAddressFamily::Ipv4,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                33,
            ),
            allowed_ip(
                WireguardAddressFamily::Ipv6,
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                129,
            ),
            allowed_ip(
                WireguardAddressFamily::Ipv6,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                32,
            ),
            allowed_ip(
                WireguardAddressFamily::Ipv4,
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                32,
            ),
            WireguardAllowedIp::new(0, vec![WireguardAllowedIpAttr::Cidr(0)]),
        ] {
            let mut output = vec![0xa5];
            assert!(invalid.emit(&mut output).is_err());
            assert_eq!(output, [0xa5]);
        }
    }

    #[test]
    fn validates_known_attributes_supplied_through_other() {
        let raw_valid = WireguardAllowedIp::new(
            0,
            vec![
                WireguardAllowedIpAttr::Other(DefaultNla::new(
                    WGALLOWEDIP_A_CIDR_MASK,
                    vec![32],
                )),
                WireguardAllowedIpAttr::Other(DefaultNla::new(
                    WGALLOWEDIP_A_FAMILY,
                    AF_INET.to_ne_bytes().to_vec(),
                )),
                WireguardAllowedIpAttr::Other(DefaultNla::new(
                    WGALLOWEDIP_A_IPADDR,
                    Ipv4Addr::LOCALHOST.octets().to_vec(),
                )),
            ],
        );
        assert!(raw_valid.emit(&mut Vec::new()).is_ok());

        let raw_invalid = WireguardAllowedIp::new(
            0,
            vec![
                WireguardAllowedIpAttr::Cidr(32),
                WireguardAllowedIpAttr::Family(WireguardAddressFamily::Ipv4),
                WireguardAllowedIpAttr::IpAddr(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                WireguardAllowedIpAttr::Other(DefaultNla::new(
                    WGALLOWEDIP_A_FAMILY,
                    AF_INET6.to_ne_bytes().to_vec(),
                )),
            ],
        );
        let mut output = vec![0xa5];
        assert!(raw_invalid.emit(&mut output).is_err());
        assert_eq!(output, [0xa5]);

        let malformed = WireguardAllowedIp::new(
            0,
            vec![WireguardAllowedIpAttr::Other(DefaultNla::new(
                WGALLOWEDIP_A_FAMILY,
                vec![0],
            ))],
        );
        assert!(malformed.emit(&mut Vec::new()).is_err());
    }

    #[test]
    fn raw_known_attributes_require_canonical_flags() {
        for kind in [
            WGALLOWEDIP_A_FAMILY | NLA_F_NESTED,
            WGALLOWEDIP_A_FAMILY | NLA_F_NET_BYTEORDER,
            WGALLOWEDIP_A_FAMILY | NLA_F_NESTED | NLA_F_NET_BYTEORDER,
        ] {
            let attribute = WireguardAllowedIpAttr::Other(DefaultNla::new(
                kind,
                AF_INET.to_ne_bytes().to_vec(),
            ));
            let mut output = vec![0xa5];
            assert!(attribute.emit(&mut output).is_err());
            assert_eq!(output, [0xa5]);
        }
    }

    #[test]
    fn unknown_address_family_round_trips() {
        let allowed_ip = WireguardAllowedIp::new(
            0,
            vec![
                WireguardAllowedIpAttr::Family(WireguardAddressFamily::Other(
                    0x1234,
                )),
                WireguardAllowedIpAttr::IpAddr(IpAddr::V4(Ipv4Addr::new(
                    192, 0, 2, 1,
                ))),
                WireguardAllowedIpAttr::Cidr(u8::MAX),
            ],
        );
        let mut raw = Vec::new();
        allowed_ip.emit(&mut raw).unwrap();
        assert_eq!(
            WireguardAllowedIp::parse(&NlaBuffer::new(&raw).unwrap()).unwrap(),
            allowed_ip
        );
    }

    #[test]
    fn all_allowed_ip_flags_are_known_bits() {
        assert_eq!(
            WireguardAllowedIpFlags::all().bits(),
            WGALLOWEDIP_F_REMOVE_ME
        );
        assert_eq!(
            WireguardAllowedIpFlags::from_bits_retain(1 << 31).bits(),
            1 << 31
        );
    }

    #[test]
    fn nested_entry_index_round_trips() {
        let mut value = Vec::new();
        WireguardAllowedIpAttr::Cidr(24).emit(&mut value).unwrap();
        WireguardAllowedIpAttr::Family(WireguardAddressFamily::Ipv4)
            .emit(&mut value)
            .unwrap();
        WireguardAllowedIpAttr::IpAddr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)))
            .emit(&mut value)
            .unwrap();

        let mut raw = Vec::new();
        DefaultNla::new(7 | NLA_F_NESTED, value)
            .emit(&mut raw)
            .unwrap();
        let parsed =
            WireguardAllowedIp::parse(&NlaBuffer::new(&raw).unwrap()).unwrap();
        assert_eq!(parsed.index, 7);
        assert_eq!(Nla::kind(&parsed), 7 | NLA_F_NESTED);
        assert!(Nla::is_nested(&parsed));
        let mut emitted = Vec::new();
        parsed.emit(&mut emitted).unwrap();
        assert_eq!(emitted, raw);
    }

    #[test]
    fn nested_entry_index_limit_is_enforced() {
        let attributes = vec![
            WireguardAllowedIpAttr::Family(WireguardAddressFamily::Ipv4),
            WireguardAllowedIpAttr::IpAddr(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            WireguardAllowedIpAttr::Cidr(0),
        ];
        let valid = WireguardAllowedIp::new(NLA_TYPE_MASK, attributes.clone());
        let mut raw = Vec::new();
        valid.emit(&mut raw).unwrap();
        assert_eq!(
            u16::from_ne_bytes([raw[2], raw[3]]),
            NLA_TYPE_MASK | NLA_F_NESTED
        );

        let invalid = WireguardAllowedIp::new(NLA_TYPE_MASK + 1, attributes);
        let mut output = vec![0xa5];
        let error = invalid.emit(&mut output).unwrap_err();
        assert_eq!(error.kind(), EncodeErrorKind::InvalidValue);
        assert_eq!(output, [0xa5]);
    }
}
