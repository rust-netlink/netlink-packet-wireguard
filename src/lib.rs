// SPDX-License-Identifier: MIT

// Work around a rustc false positive in zerocopy-derived packed structs.
#![allow(uncommon_codepoints)]

//! The `netlink-packet-wireguard` crate is designed to parse and emit generic
//! netlink packets for WireGuard interfaces. The goal of this crate is to save
//! users from reading kernel netlink code.

mod allowedip;
mod attribute;
mod ifname;
mod key;
mod message;
mod nla;
mod peer;
mod socket_addr;

// test data are using hard coded little endian byte order, not for big-endian
#[cfg(not(target_endian = "big"))]
#[cfg(test)]
mod test;

pub use self::{
    allowedip::{
        WireguardAddressFamily, WireguardAllowedIp, WireguardAllowedIpAttr,
        WireguardAllowedIpFlags,
    },
    attribute::{WireguardAttribute, WireguardDeviceFlags},
    ifname::WireguardIfName,
    key::{WireguardPresharedKey, WireguardPrivateKey, WireguardPublicKey},
    message::{WireguardCmd, WireguardMessage},
    peer::{
        WireguardPeer, WireguardPeerAttribute, WireguardPeerFlags,
        WireguardProtocolVersion, WireguardTimeSpec,
    },
};
