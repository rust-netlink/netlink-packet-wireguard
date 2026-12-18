// SPDX-License-Identifier: MIT

use std::net::IpAddr;

use bitflags::bitflags;
use netlink_packet_core::{
    append_bytes, append_u16, append_u32, parse_ip, parse_u16, parse_u32,
    parse_u8, DecodeError, DefaultNla, EmitWriter, Emitable, EncodeError,
    ErrorContext, Nla, NlaBuffer, NlasIterator, Parseable, NLA_F_NESTED,
};
const WGALLOWEDIP_A_FAMILY: u16 = 1;
const WGALLOWEDIP_A_IPADDR: u16 = 2;
const WGALLOWEDIP_A_CIDR_MASK: u16 = 3;
const WGALLOWEDIP_A_FLAGS: u16 = 4;

pub(crate) struct WireguardAllowedIps(pub(crate) Vec<WireguardAllowedIp>);

impl<'a> Parseable<NlaBuffer<'a>> for WireguardAllowedIps {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let mut ret = Vec::new();
        for nla in NlasIterator::new(buf.value())? {
            ret.push(WireguardAllowedIp::parse(&nla)?);
        }
        Ok(Self(ret))
    }
}

impl std::ops::Deref for WireguardAllowedIps {
    type Target = Vec<WireguardAllowedIp>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireguardAllowedIp(pub Vec<WireguardAllowedIpAttr>);

impl<'a> Parseable<NlaBuffer<'a>> for WireguardAllowedIp {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let mut ret = Vec::new();
        for nla in NlasIterator::new(buf.value())? {
            ret.push(WireguardAllowedIpAttr::parse(&nla)?);
        }
        Ok(Self(ret))
    }
}

impl Nla for WireguardAllowedIp {
    fn kind(&self) -> u16 {
        // linux kernel always set it to 0
        NLA_F_NESTED
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.0.as_slice().emit_nested(out)
    }
}

impl std::ops::Deref for WireguardAllowedIp {
    type Target = Vec<WireguardAllowedIpAttr>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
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

// TODO: Once wireguard-tools support this flag, add unit test for using
//       captured netlink packet.
bitflags! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[non_exhaustive]
    pub struct WireguardAllowedIpFlags: u32 {
        const RemoveMe = WGALLOWEDIP_F_REMOVE_ME;
        const _ = !0;
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WireguardAllowedIpAttr {
    Family(WireguardAddressFamily),
    IpAddr(IpAddr),
    Cidr(u8),
    Flags(WireguardAllowedIpFlags),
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
