# TODO

## Validation and lossless parsing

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
