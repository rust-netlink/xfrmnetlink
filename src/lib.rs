// SPDX-License-Identifier: MIT

//! This crate provides methods to manipulate IPsec tunnel resources (policies, SAs)
//! via the netlink protocol.

#![allow(clippy::module_inception)]

mod connection;
pub use crate::connection::*;

pub mod constants;
pub use crate::constants::*;

mod errors;
pub use crate::errors::*;

mod handle;
pub use crate::handle::*;

mod macros;

mod policy;
pub use crate::policy::*;

mod state;
pub use crate::state::*;

/// Convert raw flag bits or a typed bitflags value into raw flag bits.
pub trait IntoBits<B> {
    /// Return the raw bits of the flags value.
    fn into_bits(self) -> B;
}

impl IntoBits<u8> for u8 {
    fn into_bits(self) -> u8 {
        self
    }
}

impl IntoBits<u32> for u32 {
    fn into_bits(self) -> u32 {
        self
    }
}

impl IntoBits<u8> for netlink_packet_xfrm::XfrmPolicyFlags {
    fn into_bits(self) -> u8 {
        self.bits()
    }
}

impl IntoBits<u8> for netlink_packet_xfrm::XfrmStateFlags {
    fn into_bits(self) -> u8 {
        self.bits()
    }
}

impl IntoBits<u8> for netlink_packet_xfrm::XfrmOffloadFlags {
    fn into_bits(self) -> u8 {
        self.bits()
    }
}

impl IntoBits<u32> for netlink_packet_xfrm::XfrmSaExtraFlags {
    fn into_bits(self) -> u32 {
        self.bits()
    }
}

pub(crate) fn security_context(secctx: &[u8]) -> netlink_packet_xfrm::XfrmSecurityCtx {
    let mut context = netlink_packet_xfrm::XfrmSecurityCtx::default();
    let secctx = &secctx[..secctx.len().min(255)];
    context
        .set_context(secctx)
        .expect("security context is at most 255 bytes");
    context
}
