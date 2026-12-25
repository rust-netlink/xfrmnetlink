// SPDX-License-Identifier: MIT

use std::net::IpAddr;

use super::{
    StateAllocSpiRequest, StateDeleteRequest, StateDumpRequest,
    StateFlushRequest, StateGetSadInfoRequest, StateLookupRequest,
    StateModifyRequest,
};
use crate::Handle;

#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct StateHandle(Handle);

impl StateHandle {
    pub fn new(handle: Handle) -> Self {
        StateHandle(handle)
    }

    /// Add xfrm state (equivalent to `ip xfrm state add`)
    pub fn add(&self, src_addr: IpAddr, dst_addr: IpAddr) -> StateModifyRequest {
        StateModifyRequest::new(self.0.clone(), false, src_addr, dst_addr)
    }

    /// Ask kernel to reserve a SPI for xfrm state (equivalent to `ip xfrm state allocspi`)
    pub fn alloc_spi(&self, src_addr: IpAddr, dst_addr: IpAddr) -> StateAllocSpiRequest {
        StateAllocSpiRequest::new(self.0.clone(), src_addr, dst_addr)
    }

    /// Delete xfrm state (equivalent to `ip xfrm state delete`)
    pub fn delete(&self, src_addr: IpAddr, dst_addr: IpAddr) -> StateDeleteRequest {
        StateDeleteRequest::new(self.0.clone(), src_addr, dst_addr)
    }

    /// Flush xfrm states (equivalent to `ip xfrm state flush`)
    pub fn flush(&self) -> StateFlushRequest {
        StateFlushRequest::new(self.0.clone())
    }

    /// Look up one xfrm state (equivalent to `ip xfrm state get`)
    pub fn lookup(&self, src_addr: IpAddr, dst_addr: IpAddr) -> StateLookupRequest {
        StateLookupRequest::new(self.0.clone(), src_addr, dst_addr)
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
    pub fn update(&self, src_addr: IpAddr, dst_addr: IpAddr) -> StateModifyRequest {
        StateModifyRequest::new(self.0.clone(), true, src_addr, dst_addr)
    }
}
