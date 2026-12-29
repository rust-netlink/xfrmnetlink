// SPDX-License-Identifier: MIT

use std::net::IpAddr;

use super::{
    StateAllocSpiRequest, StateDeleteRequest, StateDumpRequest, StateFlushRequest,
    StateGetSadInfoRequest, StateLookupRequest, StateModifyRequest,
};
use crate::{Handle, XfrmError};
use netlink_packet_xfrm::XfrmStateProtocol;

/// A handle for issuing XFRM state requests.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct StateHandle(Handle);

impl StateHandle {
    /// Create a state handle from a shared [`Handle`].
    pub fn new(handle: Handle) -> Self {
        StateHandle(handle)
    }

    /// Add xfrm state (equivalent to `ip xfrm state add`)
    pub fn add(&self, src_addr: IpAddr, dst_addr: IpAddr) -> Result<StateModifyRequest, XfrmError> {
        StateModifyRequest::new(self.0.clone(), false, src_addr, dst_addr)
    }

    /// Ask kernel to reserve a SPI for xfrm state (equivalent to `ip xfrm state allocspi`)
    pub fn alloc_spi(
        &self,
        src_addr: IpAddr,
        dst_addr: IpAddr,
    ) -> Result<StateAllocSpiRequest, XfrmError> {
        StateAllocSpiRequest::new(self.0.clone(), src_addr, dst_addr)
    }

    /// Delete xfrm state (equivalent to `ip xfrm state delete`)
    ///
    /// The state is identified by the source and destination addresses,
    /// a concrete transform protocol, and the SPI.
    pub fn delete(
        &self,
        src_addr: IpAddr,
        dst_addr: IpAddr,
        protocol: impl Into<XfrmStateProtocol>,
        spi: u32,
    ) -> Result<StateDeleteRequest, XfrmError> {
        StateDeleteRequest::new(self.0.clone(), src_addr, dst_addr, protocol.into(), spi)
    }

    /// Flush xfrm states (equivalent to `ip xfrm state flush`)
    pub fn flush(&self) -> StateFlushRequest {
        StateFlushRequest::new(self.0.clone())
    }

    /// Look up one xfrm state (equivalent to `ip xfrm state get`)
    ///
    /// The state is identified by the source and destination addresses,
    /// a concrete transform protocol, and the SPI.
    pub fn lookup(
        &self,
        src_addr: IpAddr,
        dst_addr: IpAddr,
        protocol: impl Into<XfrmStateProtocol>,
        spi: u32,
    ) -> Result<StateLookupRequest, XfrmError> {
        StateLookupRequest::new(self.0.clone(), src_addr, dst_addr, protocol.into(), spi)
    }

    /// Dump all xfrm states (equivalent to `ip xfrm state list`)
    pub fn dump(&self) -> StateDumpRequest {
        StateDumpRequest::new(self.0.clone())
    }

    /// Get xfrm sad statistics (equivalent to `ip xfrm state count`)
    pub fn get_sadinfo(&self) -> StateGetSadInfoRequest {
        StateGetSadInfoRequest::new(self.0.clone())
    }

    /// Update xfrm state (equivalent to `ip xfrm state update`)
    pub fn update(
        &self,
        src_addr: IpAddr,
        dst_addr: IpAddr,
    ) -> Result<StateModifyRequest, XfrmError> {
        StateModifyRequest::new(self.0.clone(), true, src_addr, dst_addr)
    }
}
