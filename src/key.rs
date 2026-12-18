// SPDX-License-Identifier: MIT

use std::fmt;

use netlink_packet_core::DecodeError;
use zeroize::Zeroize;

pub(crate) const WG_KEY_LEN: usize = 32;

/// The private key of a WireGuard interface.
///
/// The key is redacted in `Debug` output and wiped from memory when dropped.
/// Copies made elsewhere, such as the array it was created from, explicit
/// clones, or netlink buffers it was parsed from or emitted to, are not
/// wiped.
#[derive(Clone, PartialEq, Eq)]
pub struct WireguardPrivateKey([u8; WG_KEY_LEN]);

impl WireguardPrivateKey {
    /// The length of a WireGuard key.
    pub const LEN: usize = WG_KEY_LEN;

    /// Create a private key from its wire representation.
    pub const fn new(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    /// Return the private key bytes.
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl From<[u8; WireguardPrivateKey::LEN]> for WireguardPrivateKey {
    fn from(bytes: [u8; Self::LEN]) -> Self {
        Self::new(bytes)
    }
}

impl TryFrom<&[u8]> for WireguardPrivateKey {
    type Error = DecodeError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let bytes = bytes
            .try_into()
            .map_err(|_| DecodeError::invalid_number(Self::LEN, bytes.len()))?;
        Ok(Self(bytes))
    }
}

impl fmt::Debug for WireguardPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WireguardPrivateKey([REDACTED])")
    }
}

impl Drop for WireguardPrivateKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// The public key of a WireGuard interface or peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WireguardPublicKey([u8; WG_KEY_LEN]);

impl WireguardPublicKey {
    /// The length of a WireGuard key.
    pub const LEN: usize = WG_KEY_LEN;

    /// Create a public key from its wire representation.
    pub const fn new(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    /// Return the public key bytes.
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl From<[u8; WireguardPublicKey::LEN]> for WireguardPublicKey {
    fn from(bytes: [u8; Self::LEN]) -> Self {
        Self::new(bytes)
    }
}

impl TryFrom<&[u8]> for WireguardPublicKey {
    type Error = DecodeError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let bytes = bytes
            .try_into()
            .map_err(|_| DecodeError::invalid_number(Self::LEN, bytes.len()))?;
        Ok(Self(bytes))
    }
}

/// The preshared key of a WireGuard peer.
///
/// The key is redacted in `Debug` output and wiped from memory when dropped.
/// Copies made elsewhere, such as the array it was created from, explicit
/// clones, or netlink buffers it was parsed from or emitted to, are not
/// wiped.
#[derive(Clone, PartialEq, Eq)]
pub struct WireguardPresharedKey([u8; WG_KEY_LEN]);

impl WireguardPresharedKey {
    /// The length of a WireGuard key.
    pub const LEN: usize = WG_KEY_LEN;

    /// Create a preshared key from its wire representation.
    pub const fn new(bytes: [u8; Self::LEN]) -> Self {
        Self(bytes)
    }

    /// Return the preshared key bytes.
    pub const fn as_bytes(&self) -> &[u8; Self::LEN] {
        &self.0
    }
}

impl From<[u8; WireguardPresharedKey::LEN]> for WireguardPresharedKey {
    fn from(bytes: [u8; Self::LEN]) -> Self {
        Self::new(bytes)
    }
}

impl TryFrom<&[u8]> for WireguardPresharedKey {
    type Error = DecodeError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let bytes = bytes
            .try_into()
            .map_err(|_| DecodeError::invalid_number(Self::LEN, bytes.len()))?;
        Ok(Self(bytes))
    }
}

impl fmt::Debug for WireguardPresharedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WireguardPresharedKey([REDACTED])")
    }
}

impl Drop for WireguardPresharedKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_keys_are_redacted_in_debug_output() {
        let private = WireguardPrivateKey::new([0xab; 32]);
        let preshared = WireguardPresharedKey::new([0xcd; 32]);

        assert_eq!(format!("{private:?}"), "WireguardPrivateKey([REDACTED])");
        assert_eq!(
            format!("{preshared:?}"),
            "WireguardPresharedKey([REDACTED])"
        );
        assert!(!format!("{private:?}").contains("171"));
        assert!(!format!("{preshared:?}").contains("205"));
    }

    #[test]
    fn keys_require_exactly_32_bytes() {
        assert!(WireguardPrivateKey::try_from(&[0; 31][..]).is_err());
        assert!(WireguardPublicKey::try_from(&[0; 33][..]).is_err());
        assert!(WireguardPresharedKey::try_from(&[0; 32][..]).is_ok());
    }
}
