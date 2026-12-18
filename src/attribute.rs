// SPDX-License-Identifier: MIT

use std::convert::TryInto;

use bitflags::bitflags;
use netlink_packet_core::{
    append_bytes, append_u16, append_u32, parse_string, parse_u16, parse_u32,
    DecodeError, DefaultNla, EmitWriter, Emitable, EncodeError, ErrorContext,
    Nla, NlaBuffer, Parseable, NLA_F_NESTED,
};

use super::peer::WireguardPeers;
use crate::WireguardPeer;
const WG_KEY_LEN: usize = 32;

const WGDEVICE_A_IFINDEX: u16 = 1;
const WGDEVICE_A_IFNAME: u16 = 2;
const WGDEVICE_A_PRIVATE_KEY: u16 = 3;
const WGDEVICE_A_PUBLIC_KEY: u16 = 4;
const WGDEVICE_A_FLAGS: u16 = 5;
const WGDEVICE_A_LISTEN_PORT: u16 = 6;
const WGDEVICE_A_FWMARK: u16 = 7;
const WGDEVICE_A_PEERS: u16 = 8;

const WGDEVICE_F_REPLACE_PEERS: u32 = 1;

bitflags! {
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[non_exhaustive]
    pub struct WireguardDeviceFlags: u32 {
        const ReplacePeers = WGDEVICE_F_REPLACE_PEERS;
        const _ = !0;
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WireguardAttribute {
    IfIndex(u32),
    IfName(String),
    PrivateKey([u8; WG_KEY_LEN]),
    PublicKey([u8; WG_KEY_LEN]),
    ListenPort(u16),
    Fwmark(u32),
    Peers(Vec<WireguardPeer>),
    Flags(WireguardDeviceFlags),
    Other(DefaultNla),
}

impl WireguardAttribute {
    pub const WG_KEY_LEN: usize = WG_KEY_LEN;
}

impl Nla for WireguardAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::IfIndex(_) => WGDEVICE_A_IFINDEX,
            Self::IfName(_) => WGDEVICE_A_IFNAME,
            Self::PrivateKey(_) => WGDEVICE_A_PRIVATE_KEY,
            Self::PublicKey(_) => WGDEVICE_A_PUBLIC_KEY,
            Self::ListenPort(_) => WGDEVICE_A_LISTEN_PORT,
            Self::Fwmark(_) => WGDEVICE_A_FWMARK,
            Self::Peers(_) => WGDEVICE_A_PEERS | NLA_F_NESTED,
            Self::Flags(_) => WGDEVICE_A_FLAGS,
            Self::Other(attr) => attr.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        match self {
            Self::IfIndex(v) => append_u32(out, *v),
            Self::IfName(s) => {
                append_bytes(out, s.as_bytes());
                out.push(0);
            }
            Self::PrivateKey(v) => append_bytes(out, v),
            Self::PublicKey(v) => append_bytes(out, v),
            Self::ListenPort(v) => append_u16(out, *v),
            Self::Fwmark(v) => append_u32(out, *v),
            Self::Peers(v) => v.as_slice().emit_nested(out)?,
            Self::Flags(v) => append_u32(out, v.bits()),
            Self::Other(attr) => return attr.emit_value(out),
        }
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for WireguardAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            WGDEVICE_A_IFINDEX => Self::IfIndex(
                parse_u32(payload)
                    .context("invalid WGDEVICE_A_IFINDEX value")?,
            ),
            WGDEVICE_A_IFNAME => Self::IfName(
                parse_string(payload)
                    .context("invalid WGDEVICE_A_IFNAME value")?,
            ),
            WGDEVICE_A_PRIVATE_KEY => Self::PrivateKey(
                payload
                    .try_into()
                    .map_err(|e: std::array::TryFromSliceError| {
                        DecodeError::from(e.to_string())
                    })
                    .context("invalid WGDEVICE_A_PRIVATE_KEY value")?,
            ),
            WGDEVICE_A_PUBLIC_KEY => Self::PublicKey(
                payload
                    .try_into()
                    .map_err(|e: std::array::TryFromSliceError| {
                        DecodeError::from(e.to_string())
                    })
                    .context("invalid WGDEVICE_A_PUBLIC_KEY value")?,
            ),
            WGDEVICE_A_LISTEN_PORT => Self::ListenPort(
                parse_u16(payload)
                    .context("invalid WGDEVICE_A_LISTEN_PORT value")?,
            ),
            WGDEVICE_A_FWMARK => Self::Fwmark(
                parse_u32(payload)
                    .context("invalid WGDEVICE_A_FWMARK value")?,
            ),
            WGDEVICE_A_PEERS => Self::Peers(WireguardPeers::parse(buf)?.0),
            WGDEVICE_A_FLAGS => {
                Self::Flags(WireguardDeviceFlags::from_bits_retain(
                    parse_u32(payload)
                        .context("invalid WGDEVICE_A_FLAGS value")?,
                ))
            }
            kind => Self::Other(
                DefaultNla::parse(buf)
                    .context(format!("unknown NLA type {kind}"))?,
            ),
        })
    }
}
