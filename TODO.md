# TODO

## Public API design

- [ ] Wrap WireGuard key material (`PrivateKey`, `PublicKey`, and
  `PresharedKey`) in a dedicated type instead of `[u8; 32]`. This would
  prevent mixing key roles, redact private and preshared keys from `Debug`,
  and allow zeroization on drop. It changes the public API and requires
  coordinated changes in `nl-wireguard`.
- [ ] Decide how to represent `WGDEVICE_A_IFNAME`. The kernel treats it as a
  NUL-terminated byte string, while the crate uses `String` and rejects
  non-UTF-8 names. A byte-string type or `OsString` would match the kernel
  more closely.
- [ ] Decide whether to wrap `WGALLOWEDIP_A_CIDR_MASK` (`u8`) in a newtype
  that validates the prefix length against the address family.
- [ ] Decide whether to validate the generic netlink version in
  `WireguardMessage::parse_with_param()` instead of ignoring it.

## Validation

- [ ] Decide whether to validate cross-attribute constraints when emitting:
  exactly one of `IfIndex` and `IfName`, endpoint address family versus
  payload length, and allowed-IP family versus IP address.

## Tests

- [ ] Add non-little-endian tests by constructing native-endian fields
  programmatically, so coverage is not limited to the nlmon capture tests
  gated by `cfg(not(target_endian = "big"))`.
- [ ] Add an nlmon capture test for `WGALLOWEDIP_A_FLAGS` once
  wireguard-tools can generate `WGALLOWEDIP_F_REMOVE_ME`.
- [ ] Add nlmon capture tests for dump replies fragmented across several
  messages, including peers that are repeated for additional allowed IPs.
