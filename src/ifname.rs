// SPDX-License-Identifier: MIT

use std::{
    borrow::Cow,
    fmt,
    str::{FromStr, Utf8Error},
};

use netlink_packet_core::{DecodeError, EmitWriter};

/// `IFNAMSIZ` of the kernel: the longest interface name plus its NUL.
const IFNAMSIZ: usize = 16;

/// A Linux network interface name, as carried by `WGDEVICE_A_IFNAME`.
///
/// The name is stored like the kernel's `char[IFNAMSIZ]`: up to 15 bytes
/// followed by NUL padding. Linux interface names are bytes and need not be
/// valid UTF-8.
///
/// Every value satisfies the rules the kernel enforces on network interface
/// names: the name must fit in `IFNAMSIZ` including its NUL, and must not be
/// empty, `.`, `..`, or contain `/`, `:`, or whitespace. The kernel's
/// `isspace()` also matches byte 0xa0, which occurs inside UTF-8 sequences
/// such as `à` (0xc3 0xa0).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WireguardIfName([u8; IFNAMSIZ]);

impl WireguardIfName {
    /// Create an interface name from its bytes, without a terminating NUL.
    pub fn new(name: impl AsRef<[u8]>) -> Result<Self, DecodeError> {
        let name = name.as_ref();
        validate(name)?;
        let mut buffer = [0; IFNAMSIZ];
        buffer[..name.len()].copy_from_slice(name);
        Ok(Self(buffer))
    }

    /// Create an interface name from anything that can be borrowed as a
    /// `str`, such as `Cow<str>` or `Box<str>`.
    pub fn from_str_ref(name: impl AsRef<str>) -> Result<Self, DecodeError> {
        Self::new(name.as_ref())
    }

    /// Create an interface name from anything convertible into a `String`,
    /// such as a `char`.
    pub fn from_string(name: impl Into<String>) -> Result<Self, DecodeError> {
        Self::new(name.into())
    }

    /// The name without NUL padding.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0[..self.len()]
    }

    /// The name as the kernel's NUL-padded `char[IFNAMSIZ]` buffer.
    pub fn as_array(&self) -> &[u8; IFNAMSIZ] {
        &self.0
    }

    /// The name as a `str`, if it is valid UTF-8.
    pub fn to_str(&self) -> Result<&str, Utf8Error> {
        std::str::from_utf8(self.as_bytes())
    }

    /// The name as a `str`, replacing invalid UTF-8 with U+FFFD.
    pub fn to_string_lossy(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(self.as_bytes())
    }

    // A valid name always ends before the last byte of the buffer.
    fn len(&self) -> usize {
        self.0
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(IFNAMSIZ)
    }

    // Parse the value of `WGDEVICE_A_IFNAME`. The kernel's netlink policy
    // (`NLA_NUL_STRING` with `.len = IFNAMSIZ - 1`) rejects a payload longer
    // than `IFNAMSIZ` including one trailing NUL, then reads the name as a C
    // string, ignoring anything after the first NUL. Like
    // `netlink-packet-core::parse_string`, tolerate an unterminated shorter
    // payload for compatibility with userspace producers.
    pub(crate) fn parse(payload: &[u8]) -> Result<Self, DecodeError> {
        let len = payload
            .strip_suffix(&[0])
            .map_or(payload.len(), <[u8]>::len);
        if len >= IFNAMSIZ {
            return Err(DecodeError::from(format!(
                "payload of {} bytes exceeds IFNAMSIZ ({IFNAMSIZ}) including \
                 the NUL",
                payload.len()
            )));
        }
        Self::new(c_string(payload))
    }

    pub(crate) fn append_to(&self, out: &mut EmitWriter<'_>) {
        let len = self.len();
        out.extend_from_slice(&self.0[..len]);
        out.push(0);
    }
}

fn validate(name: &[u8]) -> Result<(), DecodeError> {
    let error = |reason: &str| {
        Err(DecodeError::from(format!(
            "invalid interface name \"{}\": {reason}",
            name.escape_ascii()
        )))
    };
    if name.is_empty() {
        error("empty name")
    } else if name.len() >= IFNAMSIZ {
        error(&format!(
            "too long: {} > {} bytes",
            name.len(),
            IFNAMSIZ - 1
        ))
    } else if name == b"." || name == b".." {
        error("reserved name")
    } else if let Some(byte) = name.iter().find(|byte| is_invalid_byte(**byte))
    {
        error(&format!("contains invalid byte {byte:#04x}"))
    } else {
        Ok(())
    }
}

fn is_invalid_byte(byte: u8) -> bool {
    matches!(byte, 0 | b'/' | b':' | b'\t'..=b'\r' | b' ' | 0xa0)
}

// The bytes before the first NUL, or all of them if there is none.
fn c_string(bytes: &[u8]) -> &[u8] {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    &bytes[..end]
}

impl fmt::Debug for WireguardIfName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WireguardIfName(\"{}\")", self.as_bytes().escape_ascii())
    }
}

/// Lossy: invalid UTF-8 is shown as U+FFFD.
impl fmt::Display for WireguardIfName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_string_lossy())
    }
}

impl AsRef<[u8]> for WireguardIfName {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl From<WireguardIfName> for [u8; IFNAMSIZ] {
    fn from(name: WireguardIfName) -> Self {
        name.0
    }
}

impl FromStr for WireguardIfName {
    type Err = DecodeError;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::new(name)
    }
}

impl TryFrom<&str> for WireguardIfName {
    type Error = DecodeError;

    fn try_from(name: &str) -> Result<Self, Self::Error> {
        Self::new(name)
    }
}

impl TryFrom<String> for WireguardIfName {
    type Error = DecodeError;

    fn try_from(name: String) -> Result<Self, Self::Error> {
        Self::new(name)
    }
}

impl TryFrom<&String> for WireguardIfName {
    type Error = DecodeError;

    fn try_from(name: &String) -> Result<Self, Self::Error> {
        Self::new(name)
    }
}

impl TryFrom<&[u8]> for WireguardIfName {
    type Error = DecodeError;

    fn try_from(name: &[u8]) -> Result<Self, Self::Error> {
        Self::new(name)
    }
}

impl TryFrom<Vec<u8>> for WireguardIfName {
    type Error = DecodeError;

    fn try_from(name: Vec<u8>) -> Result<Self, Self::Error> {
        Self::new(name)
    }
}

/// Takes the bytes before the first NUL as the name, as the kernel does.
impl TryFrom<[u8; IFNAMSIZ]> for WireguardIfName {
    type Error = DecodeError;

    fn try_from(buffer: [u8; IFNAMSIZ]) -> Result<Self, Self::Error> {
        Self::new(c_string(&buffer))
    }
}

#[cfg(test)]
mod tests {
    use netlink_packet_core::{Nla, NlaBuffer, Parseable};

    use super::*;
    use crate::WireguardAttribute;

    #[test]
    fn interface_names_are_byte_strings() {
        let name = WireguardIfName::new(b"wg\xff0").unwrap();
        assert_eq!(name.as_bytes(), b"wg\xff0");
        assert_eq!(name.as_array()[4], 0);
        assert!(name.to_str().is_err());
        assert!(name.to_string_lossy().contains('\u{fffd}'));
        assert_eq!(format!("{name:?}"), r#"WireguardIfName("wg\xff0")"#);

        let attribute = WireguardAttribute::IfName(name);
        let mut raw = Vec::new();
        attribute.emit(&mut raw).unwrap();
        assert_eq!(
            WireguardAttribute::parse(&NlaBuffer::new(&raw).unwrap()).unwrap(),
            attribute
        );
    }

    #[test]
    fn interface_name_validation_matches_kernel_rules() {
        assert!(WireguardIfName::new(b"").is_err());
        assert!(WireguardIfName::new(b"1234567890123456").is_err());
        assert!(WireguardIfName::new(b".").is_err());
        assert!(WireguardIfName::new(b"..").is_err());
        assert!(WireguardIfName::new(b"wg0").is_ok());

        for name in [
            &b"wg/0"[..],
            b"wg:0",
            b"wg 0",
            b"wg\t0",
            b"wg\xa00",
            b"wg\0",
        ] {
            assert!(
                WireguardIfName::new(name).is_err(),
                "{}",
                name.escape_ascii()
            );
        }
    }

    #[test]
    fn interface_name_parsing_reads_a_c_string() {
        for (payload, expected) in [
            (&b"wg0\0\0\0"[..], &b"wg0"[..]),
            (&b"wg0\0suffix\0"[..], &b"wg0"[..]),
            (&b"123456789012345\0"[..], &b"123456789012345"[..]),
        ] {
            assert_eq!(
                WireguardIfName::parse(payload).unwrap().as_bytes(),
                expected
            );
        }

        for payload in [
            &b"\0\0"[..],
            b"\0suffix\0",
            b"1234567890123456",
            b"123456789012345\0\0",
        ] {
            assert!(
                WireguardIfName::parse(payload).is_err(),
                "{}",
                payload.escape_ascii()
            );
        }
    }

    #[test]
    fn interface_name_conversions_follow_c_string_semantics() {
        let wg0 = WireguardIfName::new("wg0").unwrap();
        assert_eq!(WireguardIfName::from_str_ref("wg0").unwrap(), wg0);
        assert_eq!(
            WireguardIfName::from_string(String::from("wg0")).unwrap(),
            wg0
        );
        assert_eq!("wg0".parse::<WireguardIfName>().unwrap(), wg0);
        assert_eq!(
            WireguardIfName::try_from(*b"wg0\0garbage\0\0\0\0\0").unwrap(),
            wg0
        );
        assert!(WireguardIfName::try_from([b'x'; 16]).is_err());
    }
}
