# TODO

## Validation and lossless parsing

- [ ] Decide whether known attributes supplied through `Other(DefaultNla)`
  should reject unexpected `NLA_F_NESTED` or `NLA_F_NET_BYTEORDER` flags.
  Payloads are validated today, while raw unknown attribute flags remain
  lossless.

## Kernel capture and platform coverage

- [ ] Add nlmon captures for `WGPEER_F_REMOVE_ME`, `WGPEER_F_UPDATE_ONLY`, and
  continuation replies that omit device attributes.
