// SPDX-License-Identifier: MIT

use std::net::IpAddr;

use super::{
    PolicyDeleteRequest, PolicyDumpRequest, PolicyFlushRequest, PolicyGetDefaultRequest,
    PolicyGetSpdInfoRequest, PolicyLookupRequest, PolicyModifyRequest, PolicySetDefaultRequest,
    PolicySetSpdInfoRequest,
};
use crate::{selector, validate_selector, Handle, XfrmError};
use netlink_packet_xfrm::{XfrmPolicyDefaultAction, XfrmSelector};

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
    ) -> Result<PolicyModifyRequest, XfrmError> {
        self.add_with_selector(selector(
            src_addr,
            src_prefix_len,
            dst_addr,
            dst_prefix_len,
        )?)
    }

    /// Add xfrm policy for a selector (equivalent to `ip xfrm policy add`)
    ///
    /// In contrast to the arguments of [`Self::add`], an [`XfrmSelector`] also
    /// holds the protocol, the ports, and their masks. It can be stored to
    /// refer to the same policy later on:
    ///
    /// ```
    /// use std::net::Ipv4Addr;
    /// use xfrmnetlink::packet_xfrm::{XfrmPolicyDirection, XfrmSelector};
    /// use xfrmnetlink::{XfrmError, Handle};
    ///
    /// async fn add_and_delete(handle: Handle) -> Result<(), XfrmError> {
    ///     let local = Ipv4Addr::new(10, 1, 0, 0);
    ///     let remote = Ipv4Addr::new(10, 2, 0, 0);
    ///     let selector = XfrmSelector::new(local, 24, remote, 24)
    ///         .map_err(XfrmError::from)?
    ///         .with_protocol(6u8)
    ///         .with_destination_port(443);
    ///
    ///     handle
    ///         .policy()
    ///         .add_with_selector(selector)?
    ///         .direction(XfrmPolicyDirection::Out)
    ///         .execute()
    ///         .await?;
    ///
    ///     handle
    ///         .policy()
    ///         .delete_with_selector(selector)?
    ///         .direction(XfrmPolicyDirection::Out)
    ///         .execute()
    ///         .await
    /// }
    /// ```
    ///
    /// Returns an error if the address family is neither IPv4 nor IPv6 or a
    /// prefix length is invalid.
    pub fn add_with_selector(
        &self,
        selector: XfrmSelector,
    ) -> Result<PolicyModifyRequest, XfrmError> {
        let selector = validate_selector(selector)?;
        Ok(PolicyModifyRequest::new(self.0.clone(), false, selector))
    }

    /// Delete xfrm policy specifying selector parameters (equivalent to `ip xfrm policy delete <selector>`)
    pub fn delete(
        &self,
        src_addr: IpAddr,
        src_prefix_len: u8,
        dst_addr: IpAddr,
        dst_prefix_len: u8,
    ) -> Result<PolicyDeleteRequest, XfrmError> {
        self.delete_with_selector(selector(
            src_addr,
            src_prefix_len,
            dst_addr,
            dst_prefix_len,
        )?)
    }

    /// Delete the xfrm policy with a selector (equivalent to
    /// `ip xfrm policy delete <selector>`)
    ///
    /// The kernel compares all fields of the selector, even ports whose mask is
    /// zero. This alone does not identify a policy, so also set the direction,
    /// type, mark, interface ID, and security context it was added with.
    ///
    /// Returns an error if the address family is neither IPv4 nor IPv6 or a
    /// prefix length is invalid.
    pub fn delete_with_selector(
        &self,
        selector: XfrmSelector,
    ) -> Result<PolicyDeleteRequest, XfrmError> {
        let selector = validate_selector(selector)?;
        Ok(PolicyDeleteRequest::new(self.0.clone(), selector))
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
    ) -> Result<PolicyLookupRequest, XfrmError> {
        self.lookup_with_selector(selector(
            src_addr,
            src_prefix_len,
            dst_addr,
            dst_prefix_len,
        )?)
    }

    /// Look up the xfrm policy with a selector (equivalent to
    /// `ip xfrm policy get <selector>`)
    ///
    /// The kernel compares all fields of the selector, even ports whose mask is
    /// zero. This alone does not identify a policy, so also set the direction,
    /// type, mark, interface ID, and security context it was added with.
    ///
    /// Returns an error if the address family is neither IPv4 nor IPv6 or a
    /// prefix length is invalid.
    pub fn lookup_with_selector(
        &self,
        selector: XfrmSelector,
    ) -> Result<PolicyLookupRequest, XfrmError> {
        let selector = validate_selector(selector)?;
        Ok(PolicyLookupRequest::new(self.0.clone(), selector))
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
    ) -> Result<PolicyModifyRequest, XfrmError> {
        self.update_with_selector(selector(
            src_addr,
            src_prefix_len,
            dst_addr,
            dst_prefix_len,
        )?)
    }

    /// Update xfrm policy for a selector (equivalent to
    /// `ip xfrm policy update`)
    ///
    /// Returns an error if the address family is neither IPv4 nor IPv6 or a
    /// prefix length is invalid.
    pub fn update_with_selector(
        &self,
        selector: XfrmSelector,
    ) -> Result<PolicyModifyRequest, XfrmError> {
        let selector = validate_selector(selector)?;
        Ok(PolicyModifyRequest::new(self.0.clone(), true, selector))
    }
}
