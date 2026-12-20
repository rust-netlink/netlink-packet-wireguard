// SPDX-License-Identifier: MIT

use std::{mem::size_of, net::SocketAddr};

use bitflags::bitflags;
use netlink_packet_core::{
    append_bytes, append_u16, append_u32, append_u64, parse_u16, parse_u32,
    parse_u64, DecodeError, DefaultNla, EmitWriter, Emitable, EncodeError,
    EncodeErrorKind, ErrorContext, Nla, NlaBuffer, Parseable, NLA_F_NESTED,
};
use zerocopy::{
    byteorder::native_endian::I64 as NativeI64, FromBytes, Immutable,
    IntoBytes, KnownLayout, Unaligned,
};

use super::{
    key::{WireguardPresharedKey, WireguardPublicKey},
    socket_addr::{emit_socket_addr, parse_socket_addr},
};
use crate::{
    nla::{check_known_nla_flags, check_nla_index},
    WireguardAllowedIp,
};

/// One entry in the `WGDEVICE_A_PEERS` indexed array.
///
/// `index` is used as the nested attribute type. The kernel currently emits
/// zero on `GET_DEVICE` and ignores it on `SET_DEVICE`; non-zero values are
/// still preserved for lossless round trips.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct WireguardPeer {
    /// Nested attribute type for this peer.
    ///
    /// Must not exceed `NLA_TYPE_MASK` (`0x3fff`); emission fails otherwise.
    pub index: u16,
    /// Attributes describing this peer.
    pub attributes: Vec<WireguardPeerAttribute>,
}

impl WireguardPeer {
    /// Create an indexed peer entry.
    pub fn new(index: u16, attributes: Vec<WireguardPeerAttribute>) -> Self {
        Self { index, attributes }
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for WireguardPeer {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        Ok(Self {
            index: buf.kind_bare(),
            attributes: Vec::<WireguardPeerAttribute>::parse(buf)?,
        })
    }
}

impl Nla for WireguardPeer {
    fn kind(&self) -> u16 {
        self.index | NLA_F_NESTED
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        check_nla_index(self.index, "WireguardPeer")?;
        for attribute in &self.attributes {
            attribute.validate()?;
        }
        self.attributes.as_slice().emit_nested(out)
    }
}

/// `struct __kernel_timespec` from the Linux UAPI.
#[derive(Debug, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C, packed)]
struct TimespecBuffer {
    seconds: NativeI64,
    nano_seconds: NativeI64,
}

const TIMESPEC_LEN: usize = size_of::<TimespecBuffer>();

/// A timestamp in the ABI-fixed `struct __kernel_timespec` format.
///
/// The kernel encodes `WGPEER_A_LAST_HANDSHAKE_TIME` as exactly this
/// two-field struct. Any additional time-related data would need a new
/// netlink attribute rather than another field here.
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireguardTimeSpec {
    /// Seconds since the UNIX epoch.
    pub seconds: i64,
    /// Nanoseconds after the second began.
    pub nano_seconds: i64,
}

impl Emitable for WireguardTimeSpec {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        let raw = TimespecBuffer {
            seconds: NativeI64::new(self.seconds),
            nano_seconds: NativeI64::new(self.nano_seconds),
        };
        append_bytes(out, raw.as_bytes());
        Ok(())
    }
}

impl<'a> Parseable<NlaBuffer<'a>> for WireguardTimeSpec {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let data = buf.value();
        let raw = TimespecBuffer::ref_from_bytes(data).map_err(|_| {
            DecodeError::from(format!(
                "Invalid WGPEER_A_LAST_HANDSHAKE_TIME, expecting size {}, but \
                 got {:?}",
                TIMESPEC_LEN, data
            ))
        })?;
        Ok(Self {
            seconds: raw.seconds.get(),
            nano_seconds: raw.nano_seconds.get(),
        })
    }
}

const WGPEER_A_PUBLIC_KEY: u16 = 1;
const WGPEER_A_PRESHARED_KEY: u16 = 2;
const WGPEER_A_FLAGS: u16 = 3;
const WGPEER_A_ENDPOINT: u16 = 4;
const WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL: u16 = 5;
const WGPEER_A_LAST_HANDSHAKE_TIME: u16 = 6;
const WGPEER_A_RX_BYTES: u16 = 7;
const WGPEER_A_TX_BYTES: u16 = 8;
const WGPEER_A_ALLOWEDIPS: u16 = 9;
const WGPEER_A_PROTOCOL_VERSION: u16 = 10;

const WGPEER_F_REMOVE_ME: u32 = 1;
const WGPEER_F_REPLACE_ALLOWEDIPS: u32 = 2;
const WGPEER_F_UPDATE_ONLY: u32 = 4;
const WG_PROTOCOL_VERSION_1: u32 = 1;

bitflags! {
    /// Flags of a WireGuard peer operation.
    ///
    /// `all()` contains only flags defined by the kernel. Unknown bits are
    /// retained when parsing.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[non_exhaustive]
    pub struct WireguardPeerFlags: u32 {
        const RemoveMe = WGPEER_F_REMOVE_ME;
        const ReplaceAllowedIps = WGPEER_F_REPLACE_ALLOWEDIPS;
        const UpdateOnly = WGPEER_F_UPDATE_ONLY;
    }
}

/// WireGuard protocol version carried by `WGPEER_A_PROTOCOL_VERSION`.
///
/// Version 1 is the only version currently defined by the kernel. Unknown
/// values are retained for forward-compatible parsing and emission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WireguardProtocolVersion {
    V1,
    Other(u32),
}

impl From<u32> for WireguardProtocolVersion {
    fn from(version: u32) -> Self {
        match version {
            WG_PROTOCOL_VERSION_1 => Self::V1,
            _ => Self::Other(version),
        }
    }
}

impl From<WireguardProtocolVersion> for u32 {
    fn from(version: WireguardProtocolVersion) -> Self {
        match version {
            WireguardProtocolVersion::V1 => WG_PROTOCOL_VERSION_1,
            WireguardProtocolVersion::Other(version) => version,
        }
    }
}

impl std::fmt::Display for WireguardProtocolVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::V1 => f.write_str("1"),
            Self::Other(version) => write!(f, "{version}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WireguardPeerAttribute {
    PublicKey(WireguardPublicKey),
    PresharedKey(WireguardPresharedKey),
    Endpoint(SocketAddr),
    PersistentKeepalive(u16),
    LastHandshake(WireguardTimeSpec),
    RxBytes(u64),
    TxBytes(u64),
    AllowedIps(Vec<WireguardAllowedIp>),
    ProtocolVersion(WireguardProtocolVersion),
    Flags(WireguardPeerFlags),
    /// An attribute not recognized by this crate.
    ///
    /// A known attribute supplied through this variant must use the canonical
    /// [`Nla::kind`] flags. Emission rejects mismatched flags.
    Other(DefaultNla),
}

impl Nla for WireguardPeerAttribute {
    fn kind(&self) -> u16 {
        match self {
            Self::PublicKey(_) => WGPEER_A_PUBLIC_KEY,
            Self::PresharedKey(_) => WGPEER_A_PRESHARED_KEY,
            Self::Endpoint(_) => WGPEER_A_ENDPOINT,
            Self::PersistentKeepalive(_) => {
                WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL
            }
            Self::LastHandshake(_) => WGPEER_A_LAST_HANDSHAKE_TIME,
            Self::RxBytes(_) => WGPEER_A_RX_BYTES,
            Self::TxBytes(_) => WGPEER_A_TX_BYTES,
            Self::AllowedIps(_) => WGPEER_A_ALLOWEDIPS | NLA_F_NESTED,
            Self::ProtocolVersion(_) => WGPEER_A_PROTOCOL_VERSION,
            Self::Flags(_) => WGPEER_A_FLAGS,
            Self::Other(v) => v.kind(),
        }
    }

    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        self.validate()?;
        match self {
            Self::PublicKey(v) => append_bytes(out, v.as_bytes()),
            Self::PresharedKey(v) => append_bytes(out, v.as_bytes()),
            Self::Endpoint(v) => emit_socket_addr(v, out),
            Self::PersistentKeepalive(v) => append_u16(out, *v),
            Self::LastHandshake(v) => v.emit_nested(out)?,
            Self::RxBytes(v) => append_u64(out, *v),
            Self::TxBytes(v) => append_u64(out, *v),
            Self::AllowedIps(v) => v.as_slice().emit_nested(out)?,
            Self::ProtocolVersion(v) => append_u32(out, u32::from(*v)),
            Self::Flags(v) => append_u32(out, v.bits()),
            Self::Other(v) => return v.emit_value(out),
        }
        Ok(())
    }
}

impl WireguardPeerAttribute {
    pub(crate) fn validate(&self) -> Result<(), EncodeError> {
        match self {
            Self::AllowedIps(ips) => {
                for ip in ips {
                    ip.validate()?;
                }
            }
            Self::Other(nla) if is_known_peer_attr(nla.kind_bare()) => {
                let parsed = parse_raw_attr(nla)?;
                check_known_nla_flags(
                    nla.kind(),
                    parsed.kind(),
                    "WireGuard peer",
                )?;
                if let Self::AllowedIps(ips) = parsed {
                    for ip in ips {
                        ip.validate()?;
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }
}

fn is_known_peer_attr(kind: u16) -> bool {
    matches!(
        kind,
        WGPEER_A_PUBLIC_KEY
            | WGPEER_A_PRESHARED_KEY
            | WGPEER_A_FLAGS
            | WGPEER_A_ENDPOINT
            | WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL
            | WGPEER_A_LAST_HANDSHAKE_TIME
            | WGPEER_A_RX_BYTES
            | WGPEER_A_TX_BYTES
            | WGPEER_A_ALLOWEDIPS
            | WGPEER_A_PROTOCOL_VERSION
    )
}

fn parse_raw_attr(
    nla: &DefaultNla,
) -> Result<WireguardPeerAttribute, EncodeError> {
    let mut raw = Vec::new();
    nla.emit(&mut raw)?;
    let buf = NlaBuffer::new(&raw).map_err(decode_to_encode)?;
    WireguardPeerAttribute::parse(&buf).map_err(decode_to_encode)
}

fn decode_to_encode(err: DecodeError) -> EncodeError {
    EncodeError::new(EncodeErrorKind::InvalidValue, err.to_string())
}

impl<'a> Parseable<NlaBuffer<'a>> for WireguardPeerAttribute {
    fn parse(buf: &NlaBuffer<'a>) -> Result<Self, DecodeError> {
        let payload = buf.value();
        Ok(match buf.kind_bare() {
            WGPEER_A_PUBLIC_KEY => Self::PublicKey(
                WireguardPublicKey::try_from(payload)
                    .context("invalid WGPEER_A_PUBLIC_KEY")?,
            ),
            WGPEER_A_PRESHARED_KEY => Self::PresharedKey(
                WireguardPresharedKey::try_from(payload)
                    .context("invalid WGPEER_A_PRESHARED_KEY")?,
            ),
            WGPEER_A_ENDPOINT => Self::Endpoint(
                parse_socket_addr(payload)
                    .context("invalid WGPEER_A_ENDPOINT")?,
            ),
            WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL => {
                Self::PersistentKeepalive(parse_u16(payload).context(
                    "invalid WGPEER_A_PERSISTENT_KEEPALIVE_INTERVAL value",
                )?)
            }
            WGPEER_A_LAST_HANDSHAKE_TIME => Self::LastHandshake(
                WireguardTimeSpec::parse(buf)
                    .context("invalid WGPEER_A_LAST_HANDSHAKE_TIME")?,
            ),
            WGPEER_A_RX_BYTES => Self::RxBytes(
                parse_u64(payload)
                    .context("invalid WGPEER_A_RX_BYTES value")?,
            ),
            WGPEER_A_TX_BYTES => Self::TxBytes(
                parse_u64(payload)
                    .context("invalid WGPEER_A_TX_BYTES value")?,
            ),
            WGPEER_A_ALLOWEDIPS => {
                Self::AllowedIps(Vec::<WireguardAllowedIp>::parse(buf)?)
            }
            WGPEER_A_PROTOCOL_VERSION => Self::ProtocolVersion(
                parse_u32(payload)
                    .context("invalid WGPEER_A_PROTOCOL_VERSION value")?
                    .into(),
            ),
            WGPEER_A_FLAGS => {
                Self::Flags(WireguardPeerFlags::from_bits_retain(
                    parse_u32(payload)
                        .context("invalid WGPEER_A_FLAGS value")?,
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
    use std::net::{IpAddr, Ipv4Addr};

    use netlink_packet_core::{
        Emitable, Nla, NlaBuffer, Parseable, NLA_F_NESTED, NLA_F_NET_BYTEORDER,
        NLA_TYPE_MASK,
    };

    use super::*;
    use crate::{WireguardAddressFamily, WireguardAllowedIpAttr};

    fn valid_allowed_ips_payload() -> Vec<u8> {
        let mut payload = Vec::new();
        WireguardAllowedIp::new(
            0,
            vec![
                WireguardAllowedIpAttr::Family(WireguardAddressFamily::Ipv4),
                WireguardAllowedIpAttr::IpAddr(IpAddr::V4(Ipv4Addr::LOCALHOST)),
                WireguardAllowedIpAttr::Cidr(32),
            ],
        )
        .emit(&mut payload)
        .unwrap();
        payload
    }

    #[test]
    fn last_handshake_uses_native_endian_struct_fields() {
        let handshake = WireguardTimeSpec {
            seconds: -0x0102_0304_0506_0708,
            nano_seconds: 0x1122_3344_5566_7788,
        };
        let mut payload = Vec::new();
        payload.extend_from_slice(&handshake.seconds.to_ne_bytes());
        payload.extend_from_slice(&handshake.nano_seconds.to_ne_bytes());

        let mut raw = Vec::new();
        DefaultNla::new(WGPEER_A_LAST_HANDSHAKE_TIME, payload)
            .emit(&mut raw)
            .unwrap();
        let parsed =
            WireguardTimeSpec::parse(&NlaBuffer::new(&raw).unwrap()).unwrap();
        assert_eq!(parsed, handshake);

        let mut emitted = Vec::new();
        handshake.emit(&mut emitted).unwrap();
        assert_eq!(emitted, raw[4..]);
    }

    #[test]
    fn raw_known_peer_attributes_are_validated() {
        for attribute in [
            WireguardPeerAttribute::Other(DefaultNla::new(
                WGPEER_A_ENDPOINT,
                vec![0; 16],
            )),
            WireguardPeerAttribute::Other(DefaultNla::new(
                WGPEER_A_ALLOWEDIPS | NLA_F_NESTED,
                vec![3, 0, 0, 0],
            )),
        ] {
            let mut output = vec![0xa5];
            assert!(attribute.emit(&mut output).is_err());
            assert_eq!(output, [0xa5]);
        }

        let mut endpoint = vec![0; 16];
        endpoint[..2].copy_from_slice(&2u16.to_ne_bytes());
        let valid_endpoint = WireguardPeerAttribute::Other(DefaultNla::new(
            WGPEER_A_ENDPOINT,
            endpoint,
        ));
        assert!(valid_endpoint.emit(&mut Vec::new()).is_ok());
    }

    #[test]
    fn raw_known_peer_attributes_require_canonical_flags() {
        let mut endpoint = vec![0; 16];
        endpoint[..2].copy_from_slice(&2u16.to_ne_bytes());
        let allowed_ips = valid_allowed_ips_payload();
        let invalid_attributes = [
            WireguardPeerAttribute::Other(DefaultNla::new(
                WGPEER_A_ENDPOINT | NLA_F_NESTED,
                endpoint.clone(),
            )),
            WireguardPeerAttribute::Other(DefaultNla::new(
                WGPEER_A_ENDPOINT | NLA_F_NET_BYTEORDER,
                endpoint,
            )),
            WireguardPeerAttribute::Other(DefaultNla::new(
                WGPEER_A_ALLOWEDIPS,
                allowed_ips.clone(),
            )),
            WireguardPeerAttribute::Other(DefaultNla::new(
                WGPEER_A_ALLOWEDIPS | NLA_F_NESTED | NLA_F_NET_BYTEORDER,
                allowed_ips.clone(),
            )),
        ];
        for attribute in invalid_attributes {
            let mut output = vec![0xa5];
            assert!(attribute.emit(&mut output).is_err());
            assert_eq!(output, [0xa5]);
        }

        let valid = WireguardPeerAttribute::Other(DefaultNla::new(
            WGPEER_A_ALLOWEDIPS | NLA_F_NESTED,
            allowed_ips,
        ));
        assert!(valid.emit(&mut Vec::new()).is_ok());
    }

    #[test]
    fn nested_flags_are_part_of_kind() {
        let peer = WireguardPeer::new(7, Vec::new());
        assert_eq!(Nla::kind(&peer), 7 | NLA_F_NESTED);
        assert!(Nla::is_nested(&peer));

        let allowed_ips = WireguardPeerAttribute::AllowedIps(Vec::new());
        assert_eq!(Nla::kind(&allowed_ips), WGPEER_A_ALLOWEDIPS | NLA_F_NESTED);
        assert!(Nla::is_nested(&allowed_ips));
    }

    #[test]
    fn protocol_versions_and_unknowns_round_trip() {
        for value in [0, WG_PROTOCOL_VERSION_1, 2, u32::MAX] {
            let version = WireguardProtocolVersion::from(value);
            assert_eq!(u32::from(version), value);

            let attribute = WireguardPeerAttribute::ProtocolVersion(version);
            let mut raw = Vec::new();
            attribute.emit(&mut raw).unwrap();
            assert_eq!(
                WireguardPeerAttribute::parse(&NlaBuffer::new(&raw).unwrap())
                    .unwrap(),
                attribute
            );
        }
        assert_eq!(WireguardProtocolVersion::V1.to_string(), "1");
        assert_eq!(WireguardProtocolVersion::Other(42).to_string(), "42");
    }

    #[test]
    fn all_peer_flags_are_known_bits() {
        assert_eq!(
            WireguardPeerFlags::all().bits(),
            WGPEER_F_REMOVE_ME
                | WGPEER_F_REPLACE_ALLOWEDIPS
                | WGPEER_F_UPDATE_ONLY
        );
        assert_eq!(
            WireguardPeerFlags::from_bits_retain(1 << 31).bits(),
            1 << 31
        );
    }

    #[test]
    fn nested_entry_index_round_trips() {
        let mut value = Vec::new();
        WireguardPeerAttribute::PublicKey(WireguardPublicKey::new([0; 32]))
            .emit(&mut value)
            .unwrap();

        let mut raw = Vec::new();
        DefaultNla::new(5 | NLA_F_NESTED, value)
            .emit(&mut raw)
            .unwrap();
        let parsed =
            WireguardPeer::parse(&NlaBuffer::new(&raw).unwrap()).unwrap();
        assert_eq!(parsed.index, 5);
        let mut emitted = Vec::new();
        parsed.emit(&mut emitted).unwrap();
        assert_eq!(emitted, raw);
    }

    #[test]
    fn nested_entry_index_limit_is_enforced() {
        let valid = WireguardPeer::new(NLA_TYPE_MASK, Vec::new());
        let mut raw = Vec::new();
        valid.emit(&mut raw).unwrap();
        assert_eq!(
            u16::from_ne_bytes([raw[2], raw[3]]),
            NLA_TYPE_MASK | NLA_F_NESTED
        );

        let invalid = WireguardPeer::new(NLA_TYPE_MASK + 1, Vec::new());
        let mut output = vec![0xa5];
        let error = invalid.emit(&mut output).unwrap_err();
        assert_eq!(error.kind(), EncodeErrorKind::InvalidValue);
        assert_eq!(output, [0xa5]);
    }
}
