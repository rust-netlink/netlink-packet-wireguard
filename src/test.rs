// SPDX-License-Identifier: MIT

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

use base64::prelude::{Engine as _, BASE64_STANDARD};
use netlink_packet_core::{
    Emitable, NlaBuffer, Parseable, ParseableParametrized,
};
use netlink_packet_generic::GenlHeader;
use pretty_assertions::assert_eq;

use crate::{
    WireguardAddressFamily, WireguardAllowedIp, WireguardAllowedIpAttr,
    WireguardAllowedIpFlags, WireguardAttribute, WireguardCmd,
    WireguardDeviceFlags, WireguardIfName, WireguardMessage, WireguardPeer,
    WireguardPeerAttribute, WireguardPeerFlags, WireguardPresharedKey,
    WireguardPrivateKey, WireguardProtocolVersion, WireguardPublicKey,
    WireguardTimeSpec,
};

// nlmon capture of netlink packet sent by `sudo wg` command with netlink
// header purged(generic netlink command is first byte).
#[test]
fn test_query_request() {
    let raw: Vec<u8> = vec![
        0x00, 0x01, 0x00, 0x00, 0x07, 0x00, 0x02, 0x00, 0x63, 0x6e, 0x00, 0x00,
    ];

    let expected = WireguardMessage::new(
        WireguardCmd::GetDevice,
        vec![WireguardAttribute::IfName(
            WireguardIfName::new("cn").unwrap(),
        )],
    );

    let header = GenlHeader::parse(&raw[..]).unwrap();

    assert_eq!(
        expected,
        WireguardMessage::parse_with_param(&raw[4..], header).unwrap(),
    );

    let mut buffer = Vec::new();
    header.emit(&mut buffer).unwrap();
    expected.emit(&mut buffer).unwrap();
    assert_eq!(&buffer, &raw);
}

// nlmon capture of kernel netlink packet reply of `sudo wg` command with
// netlink header purged(generic netlink command is first byte).
//  * private key is masked to vec![01..31]
//  * ip address is masked to 1.1.1.1:1111
#[test]
fn test_query_reply() {
    let raw: Vec<u8> = vec![
        0x00, 0x01, 0x00, 0x00, 0x06, 0x00, 0x06, 0x00, 0x2c, 0x80, 0x00, 0x00,
        0x08, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x01, 0x00,
        0x03, 0x00, 0x00, 0x00, 0x07, 0x00, 0x02, 0x00, 0x63, 0x6e, 0x00, 0x00,
        0x24, 0x00, 0x03, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13,
        0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
        0x24, 0x00, 0x04, 0x00, 0xcc, 0xaf, 0x10, 0xe1, 0xa9, 0xd7, 0xd0, 0x5f,
        0xf2, 0xbd, 0xd2, 0xa0, 0xf1, 0x78, 0x2d, 0x97, 0x46, 0x9a, 0x1c, 0xf7,
        0xbe, 0x88, 0x0f, 0x68, 0x75, 0xa7, 0x79, 0x93, 0x5d, 0x1d, 0x21, 0x75,
        0xc0, 0x00, 0x08, 0x80, 0xbc, 0x00, 0x00, 0x80, 0x24, 0x00, 0x01, 0x00,
        0x77, 0xdc, 0x9a, 0xc0, 0xb3, 0xf0, 0xc5, 0xe7, 0x5b, 0xb8, 0xd3, 0x42,
        0x2d, 0x88, 0xec, 0x92, 0xd1, 0x3a, 0x34, 0x23, 0x22, 0x90, 0x87, 0x82,
        0x15, 0x51, 0x57, 0x19, 0x69, 0xde, 0xa0, 0x44, 0x24, 0x00, 0x02, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0x06, 0x00,
        0x9a, 0x24, 0x77, 0x69, 0x00, 0x00, 0x00, 0x00, 0x02, 0x0e, 0xa8, 0x0f,
        0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x05, 0x00, 0x19, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x08, 0x00, 0x80, 0x40, 0x1d, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x0c, 0x00, 0x07, 0x00, 0x98, 0x44, 0xd0, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x08, 0x00, 0x0a, 0x00, 0x01, 0x00, 0x00, 0x00, 0x14, 0x00, 0x04, 0x00,
        0x02, 0x00, 0x04, 0x57, 0x01, 0x01, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x09, 0x80, 0x1c, 0x00, 0x00, 0x80,
        0x05, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x01, 0x00,
        0x02, 0x00, 0x00, 0x00, 0x08, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];

    let expected = WireguardMessage::new(
        WireguardCmd::GetDevice,
        vec![
            WireguardAttribute::ListenPort(32812),
            WireguardAttribute::Fwmark(0),
            WireguardAttribute::IfIndex(3),
            WireguardAttribute::IfName(WireguardIfName::new("cn").unwrap()),
            WireguardAttribute::PrivateKey(WireguardPrivateKey::new([
                0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
            ])),
            WireguardAttribute::PublicKey(WireguardPublicKey::new([
                204, 175, 16, 225, 169, 215, 208, 95, 242, 189, 210, 160, 241,
                120, 45, 151, 70, 154, 28, 247, 190, 136, 15, 104, 117, 167,
                121, 147, 93, 29, 33, 117,
            ])),
            WireguardAttribute::Peers(vec![WireguardPeer::new(
                0,
                vec![
                    WireguardPeerAttribute::PublicKey(WireguardPublicKey::new(
                        [
                            119, 220, 154, 192, 179, 240, 197, 231, 91, 184,
                            211, 66, 45, 136, 236, 146, 209, 58, 52, 35, 34,
                            144, 135, 130, 21, 81, 87, 25, 105, 222, 160, 68,
                        ],
                    )),
                    WireguardPeerAttribute::PresharedKey(
                        WireguardPresharedKey::new([
                            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        ]),
                    ),
                    WireguardPeerAttribute::LastHandshake(WireguardTimeSpec {
                        seconds: 1769415834,
                        nano_seconds: 262671874,
                    }),
                    WireguardPeerAttribute::PersistentKeepalive(25),
                    WireguardPeerAttribute::TxBytes(1917056),
                    WireguardPeerAttribute::RxBytes(30426264),
                    WireguardPeerAttribute::ProtocolVersion(
                        WireguardProtocolVersion::V1,
                    ),
                    WireguardPeerAttribute::Endpoint(
                        std::net::SocketAddr::from_str("1.1.1.1:1111").unwrap(),
                    ),
                    WireguardPeerAttribute::AllowedIps(vec![
                        WireguardAllowedIp::new(
                            0,
                            vec![
                                WireguardAllowedIpAttr::Cidr(0),
                                WireguardAllowedIpAttr::Family(
                                    WireguardAddressFamily::Ipv4,
                                ),
                                WireguardAllowedIpAttr::IpAddr(IpAddr::V4(
                                    Ipv4Addr::UNSPECIFIED,
                                )),
                            ],
                        ),
                    ]),
                ],
            )]),
        ],
    );

    let header = GenlHeader::parse(&raw[..]).unwrap();

    assert_eq!(
        expected,
        WireguardMessage::parse_with_param(&raw[4..], header).unwrap(),
    );

    let mut buffer = Vec::new();
    header.emit(&mut buffer).unwrap();
    expected.emit(&mut buffer).unwrap();
    assert_eq!(&buffer, &raw);
}

// nlmon capture from the dev VM running Linux 7.3.9 and wireguard-tools
// 1.0.20260223. `wg set` configured synthetic keys and addresses, and
// `wg show wgcapture0 dump` generated this kernel reply.
#[test]
fn test_dev_query_reply_with_typed_fields() {
    let raw =
        decode_capture(include_str!("../tests/fixtures/wg_query_reply.b64"));
    let header = GenlHeader::parse(&raw).unwrap();
    assert_eq!(
        header,
        GenlHeader {
            cmd: WireguardCmd::GetDevice.into(),
            version: 1,
        }
    );

    let message =
        WireguardMessage::parse_with_param(&raw[4..], header).unwrap();
    assert_eq!(message.cmd, WireguardCmd::GetDevice);
    assert_eq!(
        message.attributes[..4],
        [
            WireguardAttribute::ListenPort(51821),
            WireguardAttribute::Fwmark(0x1234),
            WireguardAttribute::IfIndex(36),
            WireguardAttribute::IfName(
                WireguardIfName::new("wgcapture0").unwrap()
            ),
        ]
    );

    let peer = single_peer(&message);
    assert_eq!(peer.index, 0);
    let peer_public_key = [
        0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c,
        0x2d, 0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
        0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40,
    ];
    let preshared_key = [
        0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c,
        0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58,
        0x59, 0x5a, 0x5b, 0x5c, 0x5d, 0x5e, 0x5f, 0x60,
    ];
    assert_eq!(
        peer.attributes[0],
        WireguardPeerAttribute::PublicKey(WireguardPublicKey::new(
            peer_public_key
        ))
    );
    assert_eq!(
        peer.attributes[1],
        WireguardPeerAttribute::PresharedKey(WireguardPresharedKey::new(
            preshared_key
        ))
    );
    assert_eq!(
        peer.attributes[2],
        WireguardPeerAttribute::LastHandshake(WireguardTimeSpec {
            seconds: 0,
            nano_seconds: 0,
        })
    );
    assert_eq!(
        peer.attributes[3],
        WireguardPeerAttribute::PersistentKeepalive(25)
    );
    assert_eq!(peer.attributes[4], WireguardPeerAttribute::TxBytes(0));
    assert_eq!(peer.attributes[5], WireguardPeerAttribute::RxBytes(0));
    assert_eq!(
        peer.attributes[6],
        WireguardPeerAttribute::ProtocolVersion(WireguardProtocolVersion::V1)
    );
    assert_eq!(
        peer.attributes[7],
        WireguardPeerAttribute::Endpoint("192.0.2.1:51820".parse().unwrap())
    );

    let ips = allowed_ips(peer);
    assert_eq!(ips[0].index, 0);
    assert_eq!(ips[1].index, 0);
    assert_ipv4_prefix(&ips[0], [192, 0, 2, 0], 24);
    assert_eq!(
        ips[1].attributes,
        [
            WireguardAllowedIpAttr::Cidr(64),
            WireguardAllowedIpAttr::Family(WireguardAddressFamily::Ipv6),
            WireguardAllowedIpAttr::IpAddr(IpAddr::V6(
                Ipv6Addr::from_str("2001:db8::").unwrap()
            )),
        ]
    );

    let mut emitted = Vec::new();
    header.emit(&mut emitted).unwrap();
    message.emit(&mut emitted).unwrap();
    assert_eq!(emitted, raw);
}

// nlmon capture of kernel netlink packet reply of `sudo wg setconf` command
// against existing wireguard interface
#[test]
fn test_setconf_against_exiting_wg() {
    let raw: Vec<u8> = vec![
        0x01, 0x01, 0x00, 0x00, 0x08, 0x00, 0x02, 0x00, 0x77, 0x67, 0x30, 0x00,
        0x24, 0x00, 0x03, 0x00, 0x08, 0xf8, 0x74, 0x0f, 0xc2, 0x87, 0xda, 0x7a,
        0x1c, 0x44, 0xfc, 0x1a, 0x73, 0x5c, 0xec, 0xf3, 0xb0, 0x9e, 0x33, 0x81,
        0x18, 0x22, 0x08, 0x75, 0x34, 0x8b, 0x88, 0xac, 0x75, 0x5b, 0xfe, 0x59,
        0x06, 0x00, 0x06, 0x00, 0x03, 0xd9, 0x00, 0x00, 0x08, 0x00, 0x07, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x7c, 0x00, 0x08, 0x80, 0x78, 0x00, 0x00, 0x80, 0x24, 0x00, 0x01, 0x00,
        0x7b, 0xff, 0x32, 0x8c, 0x65, 0x6b, 0x0d, 0xa2, 0x38, 0x58, 0x16, 0xee,
        0x0b, 0x47, 0xe9, 0xdc, 0x5b, 0xba, 0x3b, 0xf7, 0x79, 0x82, 0xd8, 0xdc,
        0x99, 0x34, 0x73, 0xed, 0xe5, 0x72, 0xb4, 0x0f, 0x08, 0x00, 0x03, 0x00,
        0x02, 0x00, 0x00, 0x00, 0x48, 0x00, 0x09, 0x80, 0x1c, 0x00, 0x00, 0x80,
        0x06, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x08, 0x00, 0x02, 0x00,
        0xc0, 0x00, 0x02, 0x02, 0x05, 0x00, 0x03, 0x00, 0x20, 0x00, 0x00, 0x00,
        0x28, 0x00, 0x00, 0x80, 0x06, 0x00, 0x01, 0x00, 0x0a, 0x00, 0x00, 0x00,
        0x14, 0x00, 0x02, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x05, 0x00, 0x03, 0x00,
        0x80, 0x00, 0x00, 0x00,
    ];

    let expected = WireguardMessage::new(
        WireguardCmd::SetDevice,
        vec![
            WireguardAttribute::IfName(WireguardIfName::new("wg0").unwrap()),
            WireguardAttribute::PrivateKey(WireguardPrivateKey::new([
                8, 248, 116, 15, 194, 135, 218, 122, 28, 68, 252, 26, 115, 92,
                236, 243, 176, 158, 51, 129, 24, 34, 8, 117, 52, 139, 136, 172,
                117, 91, 254, 89,
            ])),
            WireguardAttribute::ListenPort(55555),
            WireguardAttribute::Fwmark(0),
            WireguardAttribute::Flags(WireguardDeviceFlags::ReplacePeers),
            WireguardAttribute::Peers(vec![WireguardPeer::new(
                0,
                vec![
                    WireguardPeerAttribute::PublicKey(WireguardPublicKey::new(
                        [
                            123, 255, 50, 140, 101, 107, 13, 162, 56, 88, 22,
                            238, 11, 71, 233, 220, 91, 186, 59, 247, 121, 130,
                            216, 220, 153, 52, 115, 237, 229, 114, 180, 15,
                        ],
                    )),
                    WireguardPeerAttribute::Flags(
                        WireguardPeerFlags::ReplaceAllowedIps,
                    ),
                    WireguardPeerAttribute::AllowedIps(vec![
                        WireguardAllowedIp::new(
                            0,
                            vec![
                                WireguardAllowedIpAttr::Family(
                                    WireguardAddressFamily::Ipv4,
                                ),
                                WireguardAllowedIpAttr::IpAddr(IpAddr::V4(
                                    Ipv4Addr::new(192, 0, 2, 2),
                                )),
                                WireguardAllowedIpAttr::Cidr(32),
                            ],
                        ),
                        WireguardAllowedIp::new(
                            0,
                            vec![
                                WireguardAllowedIpAttr::Family(
                                    WireguardAddressFamily::Ipv6,
                                ),
                                WireguardAllowedIpAttr::IpAddr(IpAddr::V6(
                                    Ipv6Addr::from_str("2001:db8:1::2")
                                        .unwrap(),
                                )),
                                WireguardAllowedIpAttr::Cidr(128),
                            ],
                        ),
                    ]),
                ],
            )]),
        ],
    );

    let header = GenlHeader::parse(&raw[..]).unwrap();

    assert_eq!(
        expected,
        WireguardMessage::parse_with_param(&raw[4..], header).unwrap(),
    );

    let mut buffer = Vec::new();
    header.emit(&mut buffer).unwrap();
    expected.emit(&mut buffer).unwrap();
    assert_eq!(&buffer, &raw);
}

// The kernel's `WGALLOWEDIP_A_CIDR_MASK` policy is `NLA_U8`, so an empty or
// oversized payload must be rejected instead of indexing the first byte.
#[test]
fn test_allowedip_cidr_mask_payload_length() {
    let empty = [0x04, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00];
    assert!(
        WireguardAllowedIpAttr::parse(&NlaBuffer::new(&empty).unwrap())
            .is_err()
    );

    let oversized = [0x06, 0x00, 0x03, 0x00, 0x20, 0x00, 0x00, 0x00];
    assert!(WireguardAllowedIpAttr::parse(
        &NlaBuffer::new(&oversized).unwrap()
    )
    .is_err());
}

// nlmon capture from the dev VM running Linux 7.3.9 and wireguard-tools
// 1.0.20260223. `wg set wgtodo0 peer ... allowed-ips -192.0.2.1/32` produced
// this incremental removal request.
#[test]
fn test_allowedip_remove_flag_capture() {
    let raw = decode_capture(
        "AQEAAAwAAgB3Z3RvZG8wAFQACIBQAACAJAABAPG3UK1S6osN2aBwrnDYdWHx9Iglrskr\
         Z4ka/Lex9uBZKAAJgCQAAIAGAAEAAgAAAAgAAgDAAAIBBQADACAAAAAIAAQAAQAAAA==",
    );
    let expected = WireguardMessage::new(
        WireguardCmd::SetDevice,
        vec![
            WireguardAttribute::IfName(
                WireguardIfName::new("wgtodo0").unwrap(),
            ),
            WireguardAttribute::Peers(vec![WireguardPeer::new(
                0,
                vec![
                    WireguardPeerAttribute::PublicKey(WireguardPublicKey::new(
                        [
                            0xf1, 0xb7, 0x50, 0xad, 0x52, 0xea, 0x8b, 0x0d,
                            0xd9, 0xa0, 0x70, 0xae, 0x70, 0xd8, 0x75, 0x61,
                            0xf1, 0xf4, 0x88, 0x25, 0xae, 0xc9, 0x2b, 0x67,
                            0x89, 0x1a, 0xfc, 0xb7, 0xb1, 0xf6, 0xe0, 0x59,
                        ],
                    )),
                    WireguardPeerAttribute::AllowedIps(vec![
                        WireguardAllowedIp::new(
                            0,
                            vec![
                                WireguardAllowedIpAttr::Family(
                                    WireguardAddressFamily::Ipv4,
                                ),
                                WireguardAllowedIpAttr::IpAddr(IpAddr::V4(
                                    Ipv4Addr::new(192, 0, 2, 1),
                                )),
                                WireguardAllowedIpAttr::Cidr(32),
                                WireguardAllowedIpAttr::Flags(
                                    WireguardAllowedIpFlags::RemoveMe,
                                ),
                            ],
                        ),
                    ]),
                ],
            )]),
        ],
    );
    let header = GenlHeader::parse(&raw).unwrap();

    assert_eq!(
        header,
        GenlHeader {
            cmd: WireguardCmd::SetDevice.into(),
            version: 1,
        }
    );
    assert_eq!(
        expected,
        WireguardMessage::parse_with_param(&raw[4..], header).unwrap()
    );

    let mut buffer = Vec::new();
    header.emit(&mut buffer).unwrap();
    expected.emit(&mut buffer).unwrap();
    assert_eq!(buffer, raw);
}

fn assert_peer_flag_capture(encoded: &str, expected_flag: WireguardPeerFlags) {
    let raw = decode_capture(encoded);
    let expected = WireguardMessage::new(
        WireguardCmd::SetDevice,
        vec![
            WireguardAttribute::IfName(
                WireguardIfName::new("wgflags0").unwrap(),
            ),
            WireguardAttribute::Peers(vec![WireguardPeer::new(
                0,
                vec![
                    WireguardPeerAttribute::PublicKey(WireguardPublicKey::new(
                        [
                            0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
                            0x29, 0x2a, 0x2b, 0x2c, 0x2d, 0x2e, 0x2f, 0x30,
                            0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
                            0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e, 0x3f, 0x40,
                        ],
                    )),
                    WireguardPeerAttribute::Flags(expected_flag),
                ],
            )]),
        ],
    );
    let header = GenlHeader::parse(&raw).unwrap();

    assert_eq!(
        header,
        GenlHeader {
            cmd: WireguardCmd::SetDevice.into(),
            version: 1,
        }
    );
    assert_eq!(
        expected,
        WireguardMessage::parse_with_param(&raw[4..], header).unwrap()
    );

    let mut buffer = Vec::new();
    header.emit(&mut buffer).unwrap();
    expected.emit(&mut buffer).unwrap();
    assert_eq!(buffer, raw);
}

// nlmon capture from the dev VM running Linux 7.3.9 and wireguard-tools
// 1.0.20260223. `wg set wgflags0 peer ... remove` produced this request.
#[test]
fn test_peer_remove_flag_capture() {
    assert_peer_flag_capture(
        "AQEAAA0AAgB3Z2ZsYWdzMAAAAAA0AAiAMAAAgCQAAQAhIiMkJSYnKCkqKywtLi8w\
         MTIzNDU2Nzg5Ojs8PT4/QAgAAwABAAAA",
        WireguardPeerFlags::RemoveMe,
    );
}

// nlmon capture from the dev VM running Linux 7.3.9. The `wg` CLI does not
// expose update-only, so a raw WG_CMD_SET_DEVICE request carrying this flag
// was sent to an existing peer.
#[test]
fn test_peer_update_only_flag_capture() {
    assert_peer_flag_capture(
        "AQEAAA0AAgB3Z2ZsYWdzMAAAAAA0AAiAMAAAgCQAAQAhIiMkJSYnKCkqKywtLi8w\
         MTIzNDU2Nzg5Ojs8PT4/QAgAAwAEAAAA",
        WireguardPeerFlags::UpdateOnly,
    );
}

// nlmon capture from the dev VM running Linux 7.3.9. One synthetic WireGuard
// peer was configured with 140 IPv4 /32 allowed IPs. The kernel split its
// WG_CMD_GET_DEVICE dump into two messages: the first is full (4092 bytes on
// wire) and the second repeats the peer public key for the final allowed IP.
#[test]
fn test_fragmented_dump_replies() {
    let first = decode_capture(include_str!(
        "../tests/fixtures/wg_dump_fragment_1.b64"
    ));
    let second = decode_capture(
        "AAEAAAYABgAAAAAACAAHAAAAAAAIAAEAGAAAAAwAAgB3Z3RvZG8wAEwACIBIAACAJAAB\
         APG3UK1S6osN2aBwrnDYdWHx9IglrskrZ4ka/Lex9uBZIAAJgBwAAIAFAAMAIAAAAAYA\
         AQACAAAACAACAAoAAIs=",
    );
    assert_eq!(first.len(), 4076);
    assert_eq!(second.len(), 116);

    let first_header = GenlHeader::parse(&first).unwrap();
    let first_message =
        WireguardMessage::parse_with_param(&first[4..], first_header).unwrap();
    assert_eq!(first_header.version, 1);
    assert_eq!(first_message.cmd, WireguardCmd::GetDevice);
    assert_device_attributes(&first_message);

    let first_peer = single_peer(&first_message);
    let first_public_key = peer_public_key(first_peer);
    assert_eq!(first_public_key.as_bytes(), &captured_public_key());
    assert_eq!(
        first_peer.attributes[0],
        WireguardPeerAttribute::PublicKey(WireguardPublicKey::new(
            captured_public_key()
        ))
    );
    assert_eq!(
        first_peer.attributes[1],
        WireguardPeerAttribute::PresharedKey(WireguardPresharedKey::new(
            [0; 32]
        ))
    );
    assert_eq!(
        first_peer.attributes[2],
        WireguardPeerAttribute::LastHandshake(WireguardTimeSpec {
            seconds: 0,
            nano_seconds: 0,
        })
    );
    assert_eq!(
        first_peer.attributes[3],
        WireguardPeerAttribute::PersistentKeepalive(0)
    );
    assert_eq!(first_peer.attributes[4], WireguardPeerAttribute::TxBytes(0));
    assert_eq!(first_peer.attributes[5], WireguardPeerAttribute::RxBytes(0));
    assert_eq!(
        first_peer.attributes[6],
        WireguardPeerAttribute::ProtocolVersion(WireguardProtocolVersion::V1)
    );
    let first_allowed_ips = allowed_ips(first_peer);
    assert_eq!(first_allowed_ips.len(), 139);
    assert_ipv4_prefix(&first_allowed_ips[0], [10, 0, 0, 0], 32);
    assert_ipv4_prefix(&first_allowed_ips[138], [10, 0, 0, 138], 32);

    let second_header = GenlHeader::parse(&second).unwrap();
    let second_message =
        WireguardMessage::parse_with_param(&second[4..], second_header)
            .unwrap();
    assert_eq!(second_header.version, 1);
    assert_eq!(second_message.cmd, WireguardCmd::GetDevice);
    assert_device_attributes(&second_message);

    let second_peer = single_peer(&second_message);
    assert_eq!(peer_public_key(second_peer), first_public_key);
    assert_eq!(second_peer.attributes.len(), 2);
    assert_eq!(
        second_peer.attributes[0],
        WireguardPeerAttribute::PublicKey(WireguardPublicKey::new(
            captured_public_key()
        ))
    );
    let second_allowed_ips = allowed_ips(second_peer);
    assert_eq!(second_allowed_ips.len(), 1);
    assert_ipv4_prefix(&second_allowed_ips[0], [10, 0, 0, 139], 32);

    for (header, message, raw) in [
        (first_header, first_message, first),
        (second_header, second_message, second),
    ] {
        let mut buffer = Vec::new();
        header.emit(&mut buffer).unwrap();
        message.emit(&mut buffer).unwrap();
        assert_eq!(buffer, raw);
    }
}

// nlmon capture from the dev VM running Linux 7.3.9. The interface had one
// small peer followed by a peer with 140 IPv4 /32 allowed IPs. After the first
// peer completed, the dump continuation omitted every device attribute and
// carried only the final seven allowed IPs for the second peer.
#[test]
fn test_dump_continuation_without_device_attributes() {
    let raw = decode_capture(include_str!(
        "../tests/fixtures/wg_dump_continuation_without_device.b64"
    ));
    let header = GenlHeader::parse(&raw).unwrap();
    let message =
        WireguardMessage::parse_with_param(&raw[4..], header).unwrap();

    assert_eq!(
        header,
        GenlHeader {
            cmd: WireguardCmd::GetDevice.into(),
            version: 1,
        }
    );
    assert_eq!(message.interface_attribute_count(), 0);
    assert!(matches!(
        message.attributes.as_slice(),
        [WireguardAttribute::Peers(_)]
    ));

    let peer = single_peer(&message);
    assert_eq!(peer.index, 0);
    assert_eq!(peer.attributes.len(), 2);
    assert_eq!(
        peer.attributes[0],
        WireguardPeerAttribute::PublicKey(WireguardPublicKey::new([
            0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab,
            0xac, 0xad, 0xae, 0xaf, 0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6,
            0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf, 0xc0,
        ]))
    );
    let ips = allowed_ips(peer);
    assert_eq!(ips.len(), 7);
    for (offset, allowed_ip) in ips.iter().enumerate() {
        assert_ipv4_prefix(allowed_ip, [10, 20, 0, 133 + offset as u8], 32);
    }

    let mut buffer = Vec::new();
    header.emit(&mut buffer).unwrap();
    message.emit(&mut buffer).unwrap();
    assert_eq!(buffer, raw);
}

fn decode_capture(encoded: &str) -> Vec<u8> {
    let encoded: String = encoded.split_whitespace().collect();
    BASE64_STANDARD.decode(encoded).unwrap()
}

fn captured_public_key() -> [u8; 32] {
    [
        0xf1, 0xb7, 0x50, 0xad, 0x52, 0xea, 0x8b, 0x0d, 0xd9, 0xa0, 0x70, 0xae,
        0x70, 0xd8, 0x75, 0x61, 0xf1, 0xf4, 0x88, 0x25, 0xae, 0xc9, 0x2b, 0x67,
        0x89, 0x1a, 0xfc, 0xb7, 0xb1, 0xf6, 0xe0, 0x59,
    ]
}

fn assert_device_attributes(message: &WireguardMessage) {
    assert_eq!(
        message.attributes[..4],
        [
            WireguardAttribute::ListenPort(0),
            WireguardAttribute::Fwmark(0),
            WireguardAttribute::IfIndex(24),
            WireguardAttribute::IfName(
                WireguardIfName::new("wgtodo0").unwrap()
            ),
        ]
    );
}

fn single_peer(message: &WireguardMessage) -> &WireguardPeer {
    let mut peers = message.attributes.iter().filter_map(|attribute| {
        if let WireguardAttribute::Peers(peers) = attribute {
            Some(peers)
        } else {
            None
        }
    });
    let peer_list = peers.next().unwrap();
    assert!(peers.next().is_none());
    assert_eq!(peer_list.len(), 1);
    &peer_list[0]
}

fn peer_public_key(peer: &WireguardPeer) -> &WireguardPublicKey {
    peer.attributes
        .iter()
        .find_map(|attribute| {
            if let WireguardPeerAttribute::PublicKey(key) = attribute {
                Some(key)
            } else {
                None
            }
        })
        .unwrap()
}

fn allowed_ips(peer: &WireguardPeer) -> &[WireguardAllowedIp] {
    peer.attributes
        .iter()
        .find_map(|attribute| {
            if let WireguardPeerAttribute::AllowedIps(ips) = attribute {
                Some(ips.as_slice())
            } else {
                None
            }
        })
        .unwrap()
}

fn assert_ipv4_prefix(
    allowed_ip: &WireguardAllowedIp,
    address: [u8; 4],
    prefix: u8,
) {
    assert_eq!(
        allowed_ip.attributes,
        [
            WireguardAllowedIpAttr::Cidr(prefix),
            WireguardAllowedIpAttr::Family(WireguardAddressFamily::Ipv4),
            WireguardAllowedIpAttr::IpAddr(IpAddr::V4(Ipv4Addr::from(address))),
        ]
    );
}
