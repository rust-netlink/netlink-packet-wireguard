// SPDX-License-Identifier: MIT

use netlink_packet_core::{EncodeError, EncodeErrorKind, NLA_TYPE_MASK};

/// Reject flag bits that do not match the canonical kind for a known
/// attribute.
pub(crate) fn check_known_nla_flags(
    actual_kind: u16,
    expected_kind: u16,
    context: &str,
) -> Result<(), EncodeError> {
    if actual_kind == expected_kind {
        return Ok(());
    }
    Err(EncodeError::new(
        EncodeErrorKind::InvalidValue,
        format!(
            "known {context} attribute kind {actual_kind:#06x} has unexpected \
             NLA flags; expected kind {expected_kind:#06x}"
        ),
    ))
}

/// Reject a nested container index that does not fit in the NLA type field.
pub(crate) fn check_nla_index(
    index: u16,
    container: &str,
) -> Result<(), EncodeError> {
    if index > NLA_TYPE_MASK {
        return Err(EncodeError::new(
            EncodeErrorKind::InvalidValue,
            format!(
                "{container} index {index:#x} exceeds NLA_TYPE_MASK \
                 {NLA_TYPE_MASK:#x}"
            ),
        ));
    }
    Ok(())
}
