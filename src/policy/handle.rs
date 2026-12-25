// SPDX-License-Identifier: MIT

use std::net::IpAddr;

use super::{
    PolicyDeleteRequest, PolicyDumpRequest, PolicyFlushRequest, PolicyGetDefaultRequest,
    PolicyGetSpdInfoRequest, PolicyLookupRequest, PolicyModifyRequest, PolicySetDefaultRequest,
    PolicySetSpdInfoRequest,
};
use crate::{Error, Handle};
use netlink_packet_xfrm::XfrmPolicyDefaultAction;

/// A handle for issuing XFRM policy requests.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PolicyHandle(Handle);

impl PolicyHandle {
    /// Create a policy handle from a shared [`Handle`].
    pub fn new(handle: Handle) -> Self {
        PolicyHandle(handle)
    }

    /// Add xfrm policy (equivalent to `ip xfrm policy add`)
    pub fn add(
        &self,
        src_addr: IpAddr,
        src_prefix_len: u8,
        dst_addr: IpAddr,
        dst_prefix_len: u8,
    ) -> Result<PolicyModifyRequest, Error> {
        PolicyModifyRequest::new(
            self.0.clone(),
            false,
            src_addr,
            src_prefix_len,
            dst_addr,
            dst_prefix_len,
        )
    }

    /// Delete xfrm policy specifying selector parameters (equivalent to `ip xfrm policy delete <selector>`)
    pub fn delete(
        &self,
        src_addr: IpAddr,
        src_prefix_len: u8,
        dst_addr: IpAddr,
        dst_prefix_len: u8,
    ) -> Result<PolicyDeleteRequest, Error> {
        PolicyDeleteRequest::new(
            self.0.clone(),
            src_addr,
            src_prefix_len,
            dst_addr,
            dst_prefix_len,
        )
    }

    /// Delete xfrm policy specifying the index (equivalent to `ip xfrm policy delete index`)
    pub fn delete_index(&self, index: u32) -> PolicyDeleteRequest {
        PolicyDeleteRequest::new_index(self.0.clone(), index)
    }

    /// Flush xfrm policies (equivalent to `ip xfrm policy flush`)
    pub fn flush(&self) -> PolicyFlushRequest {
        PolicyFlushRequest::new(self.0.clone())
    }

    /// Look up one xfrm policy specifying selector parameters (equivalent to
    /// `ip xfrm policy get <selector>`)
    pub fn lookup(
        &self,
        src_addr: IpAddr,
        src_prefix_len: u8,
        dst_addr: IpAddr,
        dst_prefix_len: u8,
    ) -> Result<PolicyLookupRequest, Error> {
        PolicyLookupRequest::new(
            self.0.clone(),
            src_addr,
            src_prefix_len,
            dst_addr,
            dst_prefix_len,
        )
    }

    /// Get the default xfrm action for input, output, forward policies (equivalent to `ip xfrm policy getdefault`)
    pub fn get_default_action(&self) -> PolicyGetDefaultRequest {
        PolicyGetDefaultRequest::new(self.0.clone())
    }

    /// Dump all xfrm policies (equivalent to `ip xfrm policy list`)
    pub fn dump(&self) -> PolicyDumpRequest {
        PolicyDumpRequest::new(self.0.clone())
    }

    /// Look up one xfrm policy specifying the index (equivalent to
    /// `ip xfrm policy get index`)
    pub fn lookup_index(&self, index: u32) -> PolicyLookupRequest {
        PolicyLookupRequest::new_index(self.0.clone(), index)
    }

    /// Get xfrm spd statistics (equivalent to `ip xfrm policy count`)
    pub fn get_spdinfo(&self) -> PolicyGetSpdInfoRequest {
        PolicyGetSpdInfoRequest::new(self.0.clone())
    }

    /// Set the default xfrm action for input, output, forward policies (equivalent to `ip xfrm policy setdefault`)
    pub fn set_default_action(
        &self,
        in_act: impl Into<XfrmPolicyDefaultAction>,
        fwd_act: impl Into<XfrmPolicyDefaultAction>,
        out_act: impl Into<XfrmPolicyDefaultAction>,
    ) -> PolicySetDefaultRequest {
        PolicySetDefaultRequest::new(self.0.clone(), in_act, fwd_act, out_act)
    }

    /// Set xfrm spd statistics (equivalent to `ip xfrm policy set`)
    pub fn set_spdinfo(&self) -> PolicySetSpdInfoRequest {
        PolicySetSpdInfoRequest::new(self.0.clone())
    }

    /// Update xfrm policy (equivalent to `ip xfrm policy update`)
    pub fn update(
        &self,
        src_addr: IpAddr,
        src_prefix_len: u8,
        dst_addr: IpAddr,
        dst_prefix_len: u8,
    ) -> Result<PolicyModifyRequest, Error> {
        PolicyModifyRequest::new(
            self.0.clone(),
            true,
            src_addr,
            src_prefix_len,
            dst_addr,
            dst_prefix_len,
        )
    }
}
