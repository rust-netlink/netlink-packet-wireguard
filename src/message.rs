// SPDX-License-Identifier: MIT

use netlink_packet_core::{
    DecodeError, EmitWriter, Emitable, EncodeError, EncodeErrorKind,
    NlasIterator, Parseable, ParseableParametrized,
};
use netlink_packet_generic::{GenlFamily, GenlHeader};

use crate::WireguardAttribute;
const WG_CMD_GET_DEVICE: u8 = 0;
const WG_CMD_SET_DEVICE: u8 = 1;
const WG_GENL_VERSION: u8 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WireguardCmd {
    GetDevice,
    SetDevice,
    Other(u8),
}

impl From<WireguardCmd> for u8 {
    fn from(cmd: WireguardCmd) -> Self {
        match cmd {
            WireguardCmd::GetDevice => WG_CMD_GET_DEVICE,
            WireguardCmd::SetDevice => WG_CMD_SET_DEVICE,
            WireguardCmd::Other(d) => d,
        }
    }
}

impl From<u8> for WireguardCmd {
    fn from(value: u8) -> Self {
        match value {
            WG_CMD_GET_DEVICE => Self::GetDevice,
            WG_CMD_SET_DEVICE => Self::SetDevice,
            cmd => Self::Other(cmd),
        }
    }
}

/// A WireGuard generic netlink message: the command and its attributes.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct WireguardMessage {
    pub cmd: WireguardCmd,
    pub attributes: Vec<WireguardAttribute>,
}

impl WireguardMessage {
    /// Create a WireGuard message with the given command and attributes.
    pub fn new(cmd: WireguardCmd, attributes: Vec<WireguardAttribute>) -> Self {
        Self { cmd, attributes }
    }

    /// Return the number of `WGDEVICE_A_IFINDEX` or `WGDEVICE_A_IFNAME`
    /// attributes.
    ///
    /// Known selector attributes preserved as
    /// [`WireguardAttribute::Other`] are included.
    pub fn interface_attribute_count(&self) -> usize {
        self.attributes
            .iter()
            .filter(|attribute| attribute.is_interface_attribute())
            .count()
    }
}

impl GenlFamily for WireguardMessage {
    fn family_name() -> &'static str {
        "wireguard"
    }

    fn outbound_version() -> u8 {
        WG_GENL_VERSION
    }

    fn command(&self) -> u8 {
        self.cmd.into()
    }
}

impl Emitable for WireguardMessage {
    fn emit_value(&self, out: &mut EmitWriter<'_>) -> Result<(), EncodeError> {
        // A GET_DEVICE reply can contain both interface attributes, while a
        // dump continuation can omit them, so only SET_DEVICE has an
        // unambiguous request shape here.
        if u8::from(self.cmd) == WG_CMD_SET_DEVICE {
            let interface_attributes = self.interface_attribute_count();
            if interface_attributes != 1 {
                return Err(EncodeError::new(
                    EncodeErrorKind::InvalidValue,
                    format!(
                        "WG_CMD_SET_DEVICE requires exactly one \
                         WGDEVICE_A_IFINDEX or WGDEVICE_A_IFNAME, got \
                         {interface_attributes}"
                    ),
                ));
            }
        }
        self.attributes.as_slice().emit_nested(out)
    }
}

impl ParseableParametrized<[u8], GenlHeader> for WireguardMessage {
    fn parse_with_param(
        buf: &[u8],
        header: GenlHeader,
    ) -> Result<Self, DecodeError> {
        if header.version != WG_GENL_VERSION {
            return Err(DecodeError::from(format!(
                "unsupported WireGuard generic netlink version {}, expecting \
                 {}",
                header.version, WG_GENL_VERSION
            )));
        }
        Ok(Self {
            cmd: header.cmd.into(),
            attributes: parse_attributes(buf)?,
        })
    }
}

fn parse_attributes(
    buf: &[u8],
) -> Result<Vec<WireguardAttribute>, DecodeError> {
    let mut attributes = Vec::new();
    for nla in NlasIterator::new(buf)? {
        attributes.push(WireguardAttribute::parse(&nla)?);
    }
    Ok(attributes)
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{DefaultNla, Emitable, ParseableParametrized};

    use super::*;
    use crate::WireguardIfName;

    #[test]
    fn rejects_unsupported_generic_netlink_version() {
        let header = GenlHeader {
            cmd: WG_CMD_GET_DEVICE,
            version: WG_GENL_VERSION + 1,
        };
        assert!(WireguardMessage::parse_with_param(&[], header).is_err());
    }

    #[test]
    fn set_device_requires_exactly_one_interface_attribute() {
        let invalid_messages = [
            WireguardMessage::new(WireguardCmd::SetDevice, vec![]),
            WireguardMessage::new(
                WireguardCmd::Other(WG_CMD_SET_DEVICE),
                vec![],
            ),
            WireguardMessage::new(
                WireguardCmd::SetDevice,
                vec![
                    WireguardAttribute::IfIndex(1),
                    WireguardAttribute::IfName(
                        WireguardIfName::new("wg0").unwrap(),
                    ),
                ],
            ),
            WireguardMessage::new(
                WireguardCmd::SetDevice,
                vec![
                    WireguardAttribute::IfIndex(1),
                    WireguardAttribute::Other(DefaultNla::new(
                        2,
                        b"wg0\0".to_vec(),
                    )),
                ],
            ),
        ];
        for message in invalid_messages {
            let mut output = vec![0xa5];
            assert!(message.emit(&mut output).is_err());
            assert_eq!(output, [0xa5]);
        }

        for attribute in [
            WireguardAttribute::IfIndex(1),
            WireguardAttribute::IfName(WireguardIfName::new("wg0").unwrap()),
        ] {
            assert!(WireguardMessage::new(
                WireguardCmd::SetDevice,
                vec![attribute]
            )
            .emit(&mut Vec::new())
            .is_ok());
        }
    }

    #[test]
    fn get_device_replies_can_have_zero_or_both_interface_attributes() {
        for attributes in [
            vec![],
            vec![
                WireguardAttribute::IfIndex(1),
                WireguardAttribute::IfName(
                    WireguardIfName::new("wg0").unwrap(),
                ),
            ],
        ] {
            assert!(WireguardMessage::new(WireguardCmd::GetDevice, attributes)
                .emit(&mut Vec::new())
                .is_ok());
        }
    }

    #[test]
    fn interface_attribute_count_includes_raw_known_selectors() {
        let message = WireguardMessage::new(
            WireguardCmd::GetDevice,
            vec![
                WireguardAttribute::IfIndex(1),
                WireguardAttribute::IfName(
                    WireguardIfName::new("wg0").unwrap(),
                ),
                WireguardAttribute::Other(DefaultNla::new(
                    1,
                    b"garbage".to_vec(),
                )),
                WireguardAttribute::Other(DefaultNla::new(3, vec![0; 32])),
            ],
        );

        assert_eq!(message.interface_attribute_count(), 3);
    }
}
