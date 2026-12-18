# TODO

## Downstream integration

- [ ] Migrate `nl-wireguard` to the typed key, interface-name,
  protocol-version, and indexed peer/allowed-IP APIs. Its examples and tests
  still use the previous raw-array and tuple structs.

## Public API decisions

- [ ] Decide whether to rename `WireguardAllowedIpAttr` to
  `WireguardAllowedIpAttribute` for consistency with the other attribute
  enums, or preserve the older abbreviated name for compatibility.
- [ ] Decide whether to mark `WireguardMessage` and `WireguardTimeSpec`
  `#[non_exhaustive]`, following `netlink-packet-route`. This would require a
  constructor or `Default` path for external struct construction.

## Validation and lossless parsing

- [ ] Preserve future allowed-IP payloads whose address is not 4 or 16 bytes.
  Unknown address family values now round-trip, but `IpAddr` can only retain
  IPv4 and IPv6 payload sizes. A raw address variant would be required if a
  future family uses another size.
- [ ] Separate outbound `WG_CMD_GET_DEVICE` requests from dump replies if API
  direction matters. Both share `WireguardCmd::GetDevice`; only `SetDevice`
  currently enforces exactly one interface selector because replies may omit
  or include both selectors.
- [ ] Decide whether known attributes supplied through `Other(DefaultNla)`
  should reject unexpected `NLA_F_NESTED` or `NLA_F_NET_BYTEORDER` flags.
  Payloads are validated today, while raw unknown attribute flags remain
  lossless.

## Kernel capture and platform coverage

- [ ] Add nlmon captures for `WGPEER_F_REMOVE_ME`, `WGPEER_F_UPDATE_ONLY`, and
  continuation replies that omit device attributes.
- [ ] Run the portable test suite on a big-endian target. Little-endian nlmon
  fixtures are gated, and native-endian payload tests need execution on that
  target rather than compile-only coverage.
