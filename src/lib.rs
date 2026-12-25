// SPDX-License-Identifier: MIT

//! This crate provides methods to manipulate IPsec tunnel resources (policies, SAs)
//! via the netlink protocol.
//!
//! # Upstream crate re-exports
//!
//! The [`packet_core`], [`packet_xfrm`], [`proto`] and [`sys`] modules re-export
//! the upstream crates whose types are part of this crate's public API.

#![allow(clippy::module_inception)]
#![allow(clippy::result_large_err)]

pub use netlink_packet_core as packet_core;
pub use netlink_packet_xfrm as packet_xfrm;
pub use netlink_proto as proto;
pub use netlink_proto::sys;

mod connection;
pub use crate::connection::*;

mod constants;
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

pub(crate) fn security_context(secctx: &[u8]) -> netlink_packet_xfrm::XfrmSecurityCtx {
    let mut context = netlink_packet_xfrm::XfrmSecurityCtx::default();
    let secctx = &secctx[..secctx.len().min(255)];
    context
        .set_context(secctx)
        .expect("security context is at most 255 bytes");
    context
}
