// SPDX-License-Identifier: MIT

use bitflags::bitflags;
use netlink_packet_core::{
    append_bytes, append_u16, append_u32, parse_u16, parse_u32, DecodeError,
    DefaultNla, EmitWriter, Emitable, EncodeError, EncodeErrorKind,
    ErrorContext, Nla, NlaBuffer, Parseable, NLA_F_NESTED,
};

use super::{
    ifname::WireguardIfName,
    key::{WireguardPrivateKey, WireguardPublicKey, WG_KEY_LEN},
};
use crate::{nla::check_known_nla_flags, WireguardPeer};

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
    /// Flags of a WireGuard device operation.
    ///
    /// `all()` contains only flags defined by the kernel. Unknown bits are
    /// retained when parsing.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[non_exhaustive]
    pub struct WireguardDeviceFlags: u32 {
        const ReplacePeers = WGDEVICE_F_REPLACE_PEERS;
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WireguardAttribute {
    IfIndex(u32),
    IfName(WireguardIfName),
    PrivateKey(WireguardPrivateKey),
    PublicKey(WireguardPublicKey),
    ListenPort(u16),
    Fwmark(u32),
    Peers(Vec<WireguardPeer>),
    Flags(WireguardDeviceFlags),
    /// An attribute not recognized by this crate.
    ///
    /// A known attribute supplied through this variant must use the canonical
    /// [`Nla::kind`] flags. Emission rejects mismatched flags.
    Other(DefaultNla),
}

impl WireguardAttribute {
    pub const WG_KEY_LEN: usize = WG_KEY_LEN;

    pub(crate) fn is_interface_attribute(&self) -> bool {
        match self {
            Self::IfIndex(_) | Self::IfName(_) => true,
            Self::Other(nla) => matches!(
                nla.kind_bare(),
                WGDEVICE_A_IFINDEX | WGDEVICE_A_IFNAME
            ),
            _ => false,
        }
    }

    fn validate(&self) -> Result<(), EncodeError> {
        match self {
            Self::Peers(peers) => {
                for peer in peers {
                    for attribute in &peer.attributes {
                        attribute.validate()?;
                    }
                }
            }
            Self::Other(nla) if is_known_device_attr(nla.kind_bare()) => {
                let parsed = parse_raw_attr(nla)?;
                check_known_nla_flags(
                    nla.kind(),
                    parsed.kind(),
                    "WireGuard device",
                )?;
                if let Self::Peers(peers) = parsed {
                    for peer in peers {
                        for attribute in &peer.attributes {
                            attribute.validate()?;
                        }
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
}

fn is_known_device_attr(kind: u16) -> bool {
    matches!(
        kind,
        WGDEVICE_A_IFINDEX
            | WGDEVICE_A_IFNAME
            | WGDEVICE_A_PRIVATE_KEY
            | WGDEVICE_A_PUBLIC_KEY
            | WGDEVICE_A_FLAGS
            | WGDEVICE_A_LISTEN_PORT
            | WGDEVICE_A_FWMARK
            | WGDEVICE_A_PEERS
    )
}

fn parse_raw_attr(nla: &DefaultNla) -> Result<WireguardAttribute, EncodeError> {
    let mut raw = Vec::new();
    nla.emit(&mut raw)?;
    let buf = NlaBuffer::new(&raw).map_err(decode_to_encode)?;
    WireguardAttribute::parse(&buf).map_err(decode_to_encode)
}

fn decode_to_encode(err: DecodeError) -> EncodeError {
    EncodeError::new(EncodeErrorKind::InvalidValue, err.to_string())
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
        self.validate()?;
        match self {
            Self::IfIndex(v) => append_u32(out, *v),
            Self::IfName(v) => v.append_to(out),
            Self::PrivateKey(v) => append_bytes(out, v.as_bytes()),
            Self::PublicKey(v) => append_bytes(out, v.as_bytes()),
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
                WireguardIfName::parse(payload)
                    .context("invalid WGDEVICE_A_IFNAME value")?,
            ),
            WGDEVICE_A_PRIVATE_KEY => Self::PrivateKey(
                WireguardPrivateKey::try_from(payload)
                    .context("invalid WGDEVICE_A_PRIVATE_KEY value")?,
            ),
            WGDEVICE_A_PUBLIC_KEY => Self::PublicKey(
                WireguardPublicKey::try_from(payload)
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
            WGDEVICE_A_PEERS => Self::Peers(Vec::<WireguardPeer>::parse(buf)?),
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

#[cfg(test)]
mod tests {
    use netlink_packet_core::NLA_F_NET_BYTEORDER;

    use super::*;

    fn encode_nla(nla: DefaultNla) -> Vec<u8> {
        let mut raw = Vec::new();
        nla.emit(&mut raw).unwrap();
        raw
    }

    #[test]
    fn raw_known_device_attributes_are_validated() {
        let invalid_attributes = [
            WireguardAttribute::Other(DefaultNla::new(
                WGDEVICE_A_IFNAME,
                b"bad/name\0".to_vec(),
            )),
            WireguardAttribute::Other(DefaultNla::new(
                WGDEVICE_A_PRIVATE_KEY,
                vec![0; 31],
            )),
            WireguardAttribute::Other(DefaultNla::new(
                WGDEVICE_A_PEERS | NLA_F_NESTED,
                encode_nla(DefaultNla::new(
                    0,
                    encode_nla(DefaultNla::new(4, vec![0; 16])),
                )),
            )),
        ];
        for attribute in invalid_attributes {
            let mut output = vec![0xa5];
            assert!(attribute.emit(&mut output).is_err());
            assert_eq!(output, [0xa5]);
        }

        for attribute in [
            WireguardAttribute::Other(DefaultNla::new(
                WGDEVICE_A_IFNAME,
                b"wg0\0".to_vec(),
            )),
            WireguardAttribute::Other(DefaultNla::new(99, vec![1, 2, 3])),
        ] {
            assert!(attribute.emit(&mut Vec::new()).is_ok());
        }
    }

    #[test]
    fn raw_known_device_attributes_require_canonical_flags() {
        let peer = encode_nla(DefaultNla::new(NLA_F_NESTED, Vec::new()));
        let invalid_attributes = [
            WireguardAttribute::Other(DefaultNla::new(
                WGDEVICE_A_IFNAME | NLA_F_NESTED,
                b"wg0\0".to_vec(),
            )),
            WireguardAttribute::Other(DefaultNla::new(
                WGDEVICE_A_IFNAME | NLA_F_NET_BYTEORDER,
                b"wg0\0".to_vec(),
            )),
            WireguardAttribute::Other(DefaultNla::new(
                WGDEVICE_A_PEERS,
                peer.clone(),
            )),
            WireguardAttribute::Other(DefaultNla::new(
                WGDEVICE_A_PEERS | NLA_F_NESTED | NLA_F_NET_BYTEORDER,
                peer.clone(),
            )),
        ];
        for attribute in invalid_attributes {
            let mut output = vec![0xa5];
            assert!(attribute.emit(&mut output).is_err());
            assert_eq!(output, [0xa5]);
        }

        let valid = WireguardAttribute::Other(DefaultNla::new(
            WGDEVICE_A_PEERS | NLA_F_NESTED,
            peer,
        ));
        assert!(valid.emit(&mut Vec::new()).is_ok());
    }

    #[test]
    fn nested_flag_is_part_of_kind() {
        let peers = WireguardAttribute::Peers(Vec::new());
        assert_eq!(Nla::kind(&peers), WGDEVICE_A_PEERS | NLA_F_NESTED);
        assert!(Nla::is_nested(&peers));
    }

    #[test]
    fn unknown_attribute_flags_round_trip() {
        let kind = 99 | NLA_F_NESTED | NLA_F_NET_BYTEORDER;
        let attribute =
            WireguardAttribute::Other(DefaultNla::new(kind, vec![1, 2, 3]));
        let mut raw = Vec::new();
        attribute.emit(&mut raw).unwrap();
        assert_eq!(u16::from_ne_bytes([raw[2], raw[3]]), kind);
        assert_eq!(Nla::kind(&attribute), kind);
        assert_eq!(
            Nla::kind(
                &WireguardAttribute::parse(&NlaBuffer::new(&raw).unwrap())
                    .unwrap()
            ),
            kind
        );
    }

    #[test]
    fn all_device_flags_are_known_bits() {
        assert_eq!(
            WireguardDeviceFlags::all().bits(),
            WGDEVICE_F_REPLACE_PEERS
        );
        assert_eq!(
            WireguardDeviceFlags::from_bits_retain(1 << 31).bits(),
            1 << 31
        );
    }
}
