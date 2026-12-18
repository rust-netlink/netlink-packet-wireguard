// SPDX-License-Identifier: MIT

use std::{
    mem::size_of,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
};

use netlink_packet_core::{append_bytes, DecodeError, EmitWriter};
use zerocopy::{
    byteorder::{
        native_endian::{U16 as NativeU16, U32 as NativeU32},
        network_endian::{U16 as NetworkU16, U32 as NetworkU32},
    },
    FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned,
};

const AF_INET6: u16 = 10;
const AF_INET: u16 = 2;

/// `struct sockaddr_in` from the Linux UAPI.
#[derive(Debug, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C, packed)]
struct SockaddrInBuffer {
    family: NativeU16,
    port: NetworkU16,
    addr: [u8; 4],
    _pad: [u8; 8],
}

/// `struct sockaddr_in6` from the Linux UAPI.
#[derive(Debug, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
#[repr(C, packed)]
struct SockaddrIn6Buffer {
    family: NativeU16,
    port: NetworkU16,
    flowinfo: NetworkU32,
    addr: [u8; 16],
    scope_id: NativeU32,
}

pub(crate) const SOCKET_ADDR_V4_LEN: usize = size_of::<SockaddrInBuffer>();
pub(crate) const SOCKET_ADDR_V6_LEN: usize = size_of::<SockaddrIn6Buffer>();

/// Parse an IPv4 socket address, defined as `struct sockaddr_in` in kernel.
fn parse_socket_addr_v4(payload: &[u8]) -> Result<SocketAddrV4, DecodeError> {
    let raw = SockaddrInBuffer::ref_from_bytes(payload).map_err(|_| {
        DecodeError::from(format!(
            "invalid sockaddr_in length {}, expecting {}",
            payload.len(),
            SOCKET_ADDR_V4_LEN
        ))
    })?;
    if raw.family.get() != AF_INET {
        return Err(DecodeError::from(format!(
            "invalid sockaddr_in address family {}, expecting {}",
            raw.family.get(),
            AF_INET
        )));
    }
    Ok(SocketAddrV4::new(Ipv4Addr::from(raw.addr), raw.port.get()))
}

/// Parse an IPv6 socket address, defined as `sockaddr_in6` in kernel.
fn parse_socket_addr_v6(payload: &[u8]) -> Result<SocketAddrV6, DecodeError> {
    let raw = SockaddrIn6Buffer::ref_from_bytes(payload).map_err(|_| {
        DecodeError::from(format!(
            "invalid sockaddr_in6 length {}, expecting {}",
            payload.len(),
            SOCKET_ADDR_V6_LEN
        ))
    })?;
    if raw.family.get() != AF_INET6 {
        return Err(DecodeError::from(format!(
            "invalid sockaddr_in6 address family {}, expecting {}",
            raw.family.get(),
            AF_INET6
        )));
    }
    Ok(SocketAddrV6::new(
        Ipv6Addr::from(raw.addr),
        raw.port.get(),
        raw.flowinfo.get(),
        raw.scope_id.get(),
    ))
}

fn emit_socket_addr_v4(addr: &SocketAddrV4, out: &mut EmitWriter<'_>) {
    let raw = SockaddrInBuffer {
        family: NativeU16::new(AF_INET),
        port: NetworkU16::new(addr.port()),
        addr: addr.ip().octets(),
        _pad: [0; 8],
    };
    append_bytes(out, raw.as_bytes());
}

fn emit_socket_addr_v6(addr: &SocketAddrV6, out: &mut EmitWriter<'_>) {
    let raw = SockaddrIn6Buffer {
        family: NativeU16::new(AF_INET6),
        port: NetworkU16::new(addr.port()),
        flowinfo: NetworkU32::new(addr.flowinfo()),
        addr: addr.ip().octets(),
        scope_id: NativeU32::new(addr.scope_id()),
    };
    append_bytes(out, raw.as_bytes());
}

pub(crate) fn emit_socket_addr(addr: &SocketAddr, out: &mut EmitWriter<'_>) {
    match addr {
        SocketAddr::V4(v4) => emit_socket_addr_v4(v4, out),
        SocketAddr::V6(v6) => emit_socket_addr_v6(v6, out),
    }
}

pub(crate) fn parse_socket_addr(buf: &[u8]) -> Result<SocketAddr, DecodeError> {
    match buf.len() {
        SOCKET_ADDR_V4_LEN => Ok(SocketAddr::V4(parse_socket_addr_v4(buf)?)),
        SOCKET_ADDR_V6_LEN => Ok(SocketAddr::V6(parse_socket_addr_v6(buf)?)),
        _ => Err(format!(
            "invalid socket address (should be 16 or 28 bytes): {:x?}",
            buf
        )
        .into()),
    }
}

// test data are using hard coded little endian byte order, not for big-endian
#[cfg(not(target_endian = "big"))]
#[cfg(test)]
mod test {
    use std::str::FromStr;

    use super::*;

    // 127.0.0.1:7290
    const SOCKADDR_IN_BYTES_1: &[u8] = &[
        0x02, 0x00, 0x1c, 0x7a, 0x7f, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ];
    // 192.168.1.1:51820
    const SOCKADDR_IN_BYTES_2: &[u8] = &[
        0x02, 0x00, 0xca, 0x6c, 0xc0, 0xa8, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ];

    // nlmon capture of the `WGPEER_A_ENDPOINT` sent by `wg set` for
    // [fe80::e458:8ead:89bb:8e25%lo]:51820. `wg` leaves `sin6_flowinfo`
    // zero.
    const SOCKADDR_IN6_BYTES_1: &[u8] = &[
        0x0a, 0x00, 0xca, 0x6c, 0x00, 0x00, 0x00, 0x00, 0xfe, 0x80, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xe4, 0x58, 0x8e, 0xad, 0x89, 0xbb, 0x8e, 0x25,
        0x01, 0x00, 0x00, 0x00,
    ];

    // nlmon capture of a `WG_CMD_GET_DEVICE` reply for an endpoint whose
    // `sin6_flowinfo` was set to 0x01020304. The kernel declares it as
    // `__be32`, so the captured bytes are 01 02 03 04.
    const SOCKADDR_IN6_BYTES_2: &[u8] = &[
        0x0a, 0x00, 0xca, 0x6c, 0x01, 0x02, 0x03, 0x04, 0xfe, 0x80, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xe4, 0x58, 0x8e, 0xad, 0x89, 0xbb, 0x8e, 0x25,
        0x01, 0x00, 0x00, 0x00,
    ];

    #[test]
    fn test_parse_socket_addr_in_1() {
        let ipaddr = parse_socket_addr(SOCKADDR_IN_BYTES_1).unwrap();
        assert_eq!(ipaddr, SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7290).into());
    }

    #[test]
    fn test_parse_socket_addr_in_2() {
        let ipaddr = parse_socket_addr(SOCKADDR_IN_BYTES_2).unwrap();
        assert_eq!(
            ipaddr,
            SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 1), 51820).into()
        );
    }

    #[test]
    fn test_parse_socket_addr_in6_1() {
        let ipaddr = parse_socket_addr(SOCKADDR_IN6_BYTES_1).unwrap();
        assert_eq!(
            ipaddr,
            SocketAddrV6::new(
                Ipv6Addr::from_str("fe80::e458:8ead:89bb:8e25").unwrap(),
                51820,
                0,
                1
            )
            .into()
        );
    }

    #[test]
    fn test_parse_socket_addr_in6_flow_info() {
        let ipaddr = parse_socket_addr(SOCKADDR_IN6_BYTES_2).unwrap();
        assert_eq!(
            ipaddr,
            SocketAddrV6::new(
                Ipv6Addr::from_str("fe80::e458:8ead:89bb:8e25").unwrap(),
                51820,
                0x0102_0304,
                1
            )
            .into()
        );
    }

    #[test]
    fn test_parse_socket_addr_family_mismatch() {
        let mut bytes = SOCKADDR_IN_BYTES_1.to_vec();
        bytes[0..2].copy_from_slice(&AF_INET6.to_ne_bytes());
        assert!(parse_socket_addr(&bytes).is_err());

        let mut bytes = SOCKADDR_IN6_BYTES_1.to_vec();
        bytes[0..2].copy_from_slice(&AF_INET.to_ne_bytes());
        assert!(parse_socket_addr(&bytes).is_err());
    }

    #[test]
    fn test_emit_socket_addr_in6_flow_info() {
        let addr: SocketAddr = SocketAddrV6::new(
            Ipv6Addr::from_str("fe80::e458:8ead:89bb:8e25").unwrap(),
            51820,
            0x0102_0304,
            1,
        )
        .into();
        let mut buffer = Vec::new();
        emit_socket_addr(&addr, &mut EmitWriter::new(&mut buffer));
        assert_eq!(buffer, SOCKADDR_IN6_BYTES_2);
    }
}

#[cfg(test)]
mod endian_tests {
    use super::*;

    #[test]
    fn socket_addresses_use_uapi_field_byte_orders() {
        let ipv4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 0x1234);
        let mut ipv4_bytes = Vec::new();
        ipv4_bytes.extend_from_slice(&AF_INET.to_ne_bytes());
        ipv4_bytes.extend_from_slice(&ipv4.port().to_be_bytes());
        ipv4_bytes.extend_from_slice(&ipv4.ip().octets());
        ipv4_bytes.extend_from_slice(&[0; 8]);
        let ipv4_addr: SocketAddr = ipv4.into();
        assert_eq!(parse_socket_addr(&ipv4_bytes).unwrap(), ipv4_addr);
        let mut emitted = Vec::new();
        emit_socket_addr(&ipv4_addr, &mut EmitWriter::new(&mut emitted));
        assert_eq!(emitted, ipv4_bytes);

        let ipv6 = SocketAddrV6::new(
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            0x1234,
            0x0102_0304,
            0x0506_0708,
        );
        let mut ipv6_bytes = Vec::new();
        ipv6_bytes.extend_from_slice(&AF_INET6.to_ne_bytes());
        ipv6_bytes.extend_from_slice(&ipv6.port().to_be_bytes());
        ipv6_bytes.extend_from_slice(&ipv6.flowinfo().to_be_bytes());
        ipv6_bytes.extend_from_slice(&ipv6.ip().octets());
        ipv6_bytes.extend_from_slice(&ipv6.scope_id().to_ne_bytes());
        let ipv6_addr: SocketAddr = ipv6.into();
        assert_eq!(parse_socket_addr(&ipv6_bytes).unwrap(), ipv6_addr);
        let mut emitted = Vec::new();
        emit_socket_addr(&ipv6_addr, &mut EmitWriter::new(&mut emitted));
        assert_eq!(emitted, ipv6_bytes);
    }
}
