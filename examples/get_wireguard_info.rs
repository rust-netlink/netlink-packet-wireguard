// SPDX-License-Identifier: MIT

#[path = "common/support.rs"]
mod common;

use std::{env::args, process::ExitCode};

use base64::prelude::{Engine as _, BASE64_STANDARD};
use libc::NETLINK_GENERIC;
use netlink_packet_core::{
    DoneMessage, Emitable, NetlinkMessage, NetlinkPayload, NLM_F_DUMP,
    NLM_F_REQUEST,
};
use netlink_packet_generic::GenlMessage;
use netlink_packet_wireguard::{
    WireguardAllowedIpAttr, WireguardAttribute, WireguardCmd, WireguardIfName,
    WireguardMessage, WireguardPeerAttribute,
};
use netlink_sys::{Socket, SocketAddr};

fn main() -> ExitCode {
    let argv: Vec<String> = args().collect();
    if argv.len() < 2 {
        eprintln!("Usage: get_wireguard_info <ifname>");
        return ExitCode::FAILURE;
    }

    let mut socket = Socket::new(NETLINK_GENERIC as isize).unwrap();
    socket.bind_auto().unwrap();
    socket.connect(&SocketAddr::new(0, 0)).unwrap();

    let family_id = common::resolve_family_id(&mut socket, "wireguard");
    let ifname = WireguardIfName::new(argv[1].as_bytes()).unwrap();

    let mut genlmsg: GenlMessage<WireguardMessage> =
        GenlMessage::from_payload(WireguardMessage {
            cmd: WireguardCmd::GetDevice,
            attributes: vec![WireguardAttribute::IfName(ifname)],
        });
    genlmsg.set_resolved_family_id(family_id);
    let mut nlmsg = NetlinkMessage::from(genlmsg);
    nlmsg.header.flags = NLM_F_REQUEST | NLM_F_DUMP;

    let mut txbuf = Vec::new();
    nlmsg.emit(&mut txbuf).unwrap();
    socket.send(&txbuf, 0).unwrap();

    'outer: loop {
        let (rxbuf, _) = socket.recv_from_full().unwrap();
        let mut offset = 0;

        loop {
            let buf = &rxbuf[offset..];
            let msg =
                <NetlinkMessage<GenlMessage<WireguardMessage>>>::deserialize(
                    buf,
                )
                .unwrap();

            match msg.payload {
                NetlinkPayload::Done(done) => {
                    if let Err(message) = check_dump_done(&done) {
                        eprintln!("{message}");
                        return ExitCode::FAILURE;
                    }
                    break 'outer;
                }
                NetlinkPayload::InnerMessage(genlmsg) => {
                    print_wg_payload(genlmsg.payload);
                }
                NetlinkPayload::Error(err) => {
                    eprintln!("Received a netlink error message: {err:?}");
                    return ExitCode::FAILURE;
                }
                _ => {}
            }

            offset += msg.header.length as usize;
            if offset == rxbuf.len() || msg.header.length == 0 {
                break;
            }
        }
    }

    ExitCode::SUCCESS
}

fn check_dump_done(done: &DoneMessage) -> Result<(), String> {
    let Some(code) = done.code else {
        return Ok(());
    };
    if code == 0 {
        return Ok(());
    }
    let detail = done
        .extended_ack_message()
        .map(|message| format!(": {message}"))
        .unwrap_or_default();
    Err(format!("Received a netlink dump error {code}{detail}"))
}

fn print_wg_payload(wg: WireguardMessage) {
    for attr in &wg.attributes {
        match attr {
            WireguardAttribute::IfIndex(v) => println!("IfIndex: {}", v),
            WireguardAttribute::IfName(v) => println!("IfName: {}", v),
            WireguardAttribute::PrivateKey(_) => {
                println!("PrivateKey: (hidden)")
            }
            WireguardAttribute::PublicKey(v) => {
                println!("PublicKey: {}", BASE64_STANDARD.encode(v.as_bytes()))
            }
            WireguardAttribute::ListenPort(v) => println!("ListenPort: {}", v),
            WireguardAttribute::Fwmark(v) => println!("Fwmark: {}", v),
            WireguardAttribute::Peers(peers) => {
                for peer in peers {
                    println!("Peer: ");
                    print_wg_peer(&peer.attributes);
                }
            }
            _ => (),
        }
    }
}

fn print_wg_peer(attrs: &[WireguardPeerAttribute]) {
    for attr in attrs {
        match attr {
            WireguardPeerAttribute::PublicKey(v) => {
                println!(
                    "  PublicKey: {}",
                    BASE64_STANDARD.encode(v.as_bytes())
                )
            }
            WireguardPeerAttribute::PresharedKey(_) => {
                println!("  PresharedKey: (hidden)")
            }
            WireguardPeerAttribute::Endpoint(v) => {
                println!("  Endpoint: {}", v)
            }
            WireguardPeerAttribute::PersistentKeepalive(v) => {
                println!("  PersistentKeepalive: {}", v)
            }
            WireguardPeerAttribute::LastHandshake(v) => {
                println!("  LastHandshake: {:?}", v)
            }
            WireguardPeerAttribute::RxBytes(v) => println!("  RxBytes: {}", v),
            WireguardPeerAttribute::TxBytes(v) => println!("  TxBytes: {}", v),
            WireguardPeerAttribute::ProtocolVersion(v) => {
                println!("  ProtocolVersion: {}", v)
            }
            WireguardPeerAttribute::AllowedIps(ips) => {
                for ip in ips {
                    print_wg_allowedip(&ip.attributes);
                }
            }
            _ => (),
        }
    }
}

fn print_wg_allowedip(nlas: &[WireguardAllowedIpAttr]) -> Option<()> {
    let ipaddr = nlas.iter().find_map(|nla| {
        if let WireguardAllowedIpAttr::IpAddr(addr) = nla {
            Some(*addr)
        } else {
            None
        }
    })?;
    let cidr = nlas.iter().find_map(|nla| {
        if let WireguardAllowedIpAttr::Cidr(cidr) = nla {
            Some(*cidr)
        } else {
            None
        }
    })?;
    println!("  AllowedIp: {}/{}", ipaddr, cidr);
    Some(())
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{DoneMessage, ExtendedAckAttribute};

    use super::check_dump_done;

    #[test]
    fn reports_dump_error_codes() {
        assert_eq!(check_dump_done(&DoneMessage::empty()), Ok(()));
        assert_eq!(check_dump_done(&DoneMessage::new(0)), Ok(()));
        assert_eq!(
            check_dump_done(&DoneMessage::new(-5)),
            Err(String::from("Received a netlink dump error -5"))
        );
        assert_eq!(
            check_dump_done(&DoneMessage::with_extended_ack(
                -22,
                vec![ExtendedAckAttribute::Msg(String::from(
                    "invalid interface"
                ))],
            )),
            Err(String::from(
                "Received a netlink dump error -22: invalid interface"
            ))
        );
    }
}
