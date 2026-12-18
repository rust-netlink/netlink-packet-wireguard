// SPDX-License-Identifier: MIT

use netlink_packet_core::{EncodeError, EncodeErrorKind, NLA_TYPE_MASK};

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
