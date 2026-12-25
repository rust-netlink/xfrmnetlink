// SPDX-License-Identifier: MIT

use futures::stream::StreamExt;
use std::net::IpAddr;

use crate::{security_context, try_nl, Error, Handle, IntoBits};
use netlink_packet_core::{NetlinkMessage, NLM_F_ACK, NLM_F_REQUEST};
use netlink_packet_xfrm::{
    XfrmAddress, XfrmAlg, XfrmAlgAead, XfrmAlgAuth, XfrmAttribute, XfrmEncapTmpl, XfrmEncapType,
    XfrmIpProtocol, XfrmMark, XfrmMessage, XfrmMode, XfrmOffloadFlags, XfrmReplay, XfrmReplayEsn,
    XfrmSaExtraFlags, XfrmStateFlags, XfrmStateModifyMessage, XfrmStateProtocol,
    XfrmUserOffloadDev,
};

/// A request to add or update xfrm state. This is equivalent to the `ip xfrm state add|update` commands.
#[non_exhaustive]
pub struct StateModifyRequest {
    handle: Handle,
    message: XfrmStateModifyMessage,
    update: bool,
}

impl StateModifyRequest {
    pub(crate) fn new(handle: Handle, update: bool, src_addr: IpAddr, dst_addr: IpAddr) -> Self {
        let mut message = XfrmStateModifyMessage::default();

        message.user_sa_info = message
            .user_sa_info
            .with_source(src_addr)
            .with_destination(dst_addr);

        StateModifyRequest {
            handle,
            message,
            update,
        }
    }

    pub fn protocol(mut self, protocol: impl Into<XfrmStateProtocol>) -> Self {
        self.message.user_sa_info.id.protocol = protocol.into();
        self
    }
    pub fn spi(mut self, spi: u32) -> Self {
        self.message.user_sa_info.id.spi = spi;
        self
    }

    pub fn authentication(mut self, alg_name: &str, key: &[u8]) -> Result<Self, Error> {
        let alg_auth =
            XfrmAlg::new(alg_name, key).map_err(|_| Error::AlgName(alg_name.to_string()))?;

        self.message
            .attributes
            .push(XfrmAttribute::AuthenticationAlg(alg_auth));
        Ok(self)
    }

    pub fn authentication_trunc(
        mut self,
        alg_name: &str,
        key: &[u8],
        trunc_len: u32,
    ) -> Result<Self, Error> {
        let alg_auth = XfrmAlgAuth::new(alg_name, key, trunc_len)
            .map_err(|_| Error::AlgName(alg_name.to_string()))?;

        self.message
            .attributes
            .push(XfrmAttribute::AuthenticationAlgTrunc(alg_auth));
        Ok(self)
    }

    pub fn compression(mut self, alg_name: &str) -> Result<Self, Error> {
        let alg_comp =
            XfrmAlg::new(alg_name, &[]).map_err(|_| Error::AlgName(alg_name.to_string()))?;

        self.message
            .attributes
            .push(XfrmAttribute::CompressionAlg(alg_comp));
        Ok(self)
    }

    pub fn encryption(mut self, alg_name: &str, key: &[u8]) -> Result<Self, Error> {
        let alg_enc =
            XfrmAlg::new(alg_name, key).map_err(|_| Error::AlgName(alg_name.to_string()))?;

        self.message
            .attributes
            .push(XfrmAttribute::EncryptionAlg(alg_enc));
        Ok(self)
    }

    // icv_len should be in bits
    pub fn encryption_aead(
        mut self,
        alg_name: &str,
        key: &[u8],
        icv_len: u32,
    ) -> Result<Self, Error> {
        let alg_enc = XfrmAlgAead::new(alg_name, key, icv_len)
            .map_err(|_| Error::AlgName(alg_name.to_string()))?;

        self.message
            .attributes
            .push(XfrmAttribute::EncryptionAlgAead(alg_enc));
        Ok(self)
    }

    pub fn mode(mut self, mode: impl Into<XfrmMode>) -> Self {
        self.message.user_sa_info.mode = mode.into();
        self
    }
    pub fn reqid(mut self, reqid: u32) -> Self {
        self.message.user_sa_info.reqid = reqid;
        self
    }
    // iproute2 may be handling this incorrectly, either by
    // treating it as big-endian or by displaying it as hex instead of dec,
    // or some combination of the two. More investigation needed.
    pub fn seq(mut self, seq: u32) -> Self {
        self.message.user_sa_info.seq = seq;
        self
    }
    pub fn flags(mut self, flags: impl IntoBits<u8>) -> Self {
        self.message.user_sa_info.flags = XfrmStateFlags::from_bits_retain(flags.into_bits());
        self
    }
    pub fn extra_flags(mut self, flags: impl IntoBits<u32>) -> Self {
        self.message.attributes.push(XfrmAttribute::SaExtraFlags(
            XfrmSaExtraFlags::from_bits_retain(flags.into_bits()),
        ));
        self
    }
    pub fn security_context(mut self, secctx: &[u8]) -> Self {
        self.message
            .attributes
            .push(XfrmAttribute::SecurityContext(security_context(secctx)));
        self
    }
    pub fn ifid(mut self, ifid: u32) -> Self {
        self.message.attributes.push(XfrmAttribute::IfId(ifid));
        self
    }
    pub fn mark(mut self, mark: u32, mask: u32) -> Self {
        self.message
            .attributes
            .push(XfrmAttribute::Mark(XfrmMark::new(mark, mask)));
        self
    }
    pub fn output_mark(mut self, mark: u32, mask: u32) -> Self {
        if mark > 0 {
            self.message.attributes.push(XfrmAttribute::SetMark(mark));
        }
        if mask > 0 {
            self.message
                .attributes
                .push(XfrmAttribute::SetMarkMask(mask));
        }
        self
    }
    // Traffic Flow Confidentiality padding
    pub fn tfc_pad_length(mut self, len: u32) -> Self {
        self.message.attributes.push(XfrmAttribute::TfcPadding(len));
        self
    }

    pub fn replay_window(
        mut self,
        size: u32,
        seq: u32,
        seq_hi: u32,
        offload_seq: u32,
        offload_seq_hi: u32,
    ) -> Self {
        if (size > u32::BITS)
            || self
                .message
                .user_sa_info
                .flags
                .contains(XfrmStateFlags::Esn)
        {
            let mut replay_esn = XfrmReplayEsn::default();
            replay_esn.bmp_len = size.div_ceil(u32::BITS);
            replay_esn.oseq = offload_seq;
            replay_esn.seq = seq;
            replay_esn.oseq_hi = offload_seq_hi;
            replay_esn.seq_hi = seq_hi;
            replay_esn.replay_window = size;
            replay_esn.bmp = Vec::default();
            self.message
                .attributes
                .push(XfrmAttribute::ReplayEsnValue(replay_esn));
        } else {
            if seq != 0 || offload_seq != 0 {
                let replay = XfrmReplay::new(offload_seq, seq, 0);
                self.message
                    .attributes
                    .push(XfrmAttribute::ReplayValue(replay));
            }
            self.message.user_sa_info.replay_window = size as u8;
        }
        self
    }

    pub fn time_limit(mut self, soft: u64, hard: u64) -> Self {
        self.message
            .user_sa_info
            .lifetime_cfg
            .soft_add_expires_seconds = soft;
        self.message
            .user_sa_info
            .lifetime_cfg
            .hard_add_expires_seconds = hard;
        self
    }
    pub fn time_use_limit(mut self, soft: u64, hard: u64) -> Self {
        self.message
            .user_sa_info
            .lifetime_cfg
            .soft_use_expires_seconds = soft;
        self.message
            .user_sa_info
            .lifetime_cfg
            .hard_use_expires_seconds = hard;
        self
    }
    pub fn byte_limit(mut self, soft: u64, hard: u64) -> Self {
        self.message.user_sa_info.lifetime_cfg.soft_byte_limit = soft;
        self.message.user_sa_info.lifetime_cfg.hard_byte_limit = hard;
        self
    }
    pub fn packet_limit(mut self, soft: u64, hard: u64) -> Self {
        self.message.user_sa_info.lifetime_cfg.soft_packet_limit = soft;
        self.message.user_sa_info.lifetime_cfg.hard_packet_limit = hard;
        self
    }
    pub fn selector_addresses(
        mut self,
        src_addr: IpAddr,
        src_prefix_len: u8,
        dst_addr: IpAddr,
        dst_prefix_len: u8,
    ) -> Self {
        self.message.user_sa_info.selector = self
            .message
            .user_sa_info
            .selector
            .with_source_prefix(src_addr, src_prefix_len)
            .with_destination_prefix(dst_addr, dst_prefix_len);
        self
    }
    pub fn selector_protocol(mut self, proto: impl Into<XfrmIpProtocol>) -> Self {
        self.message.user_sa_info.selector.protocol = proto.into();
        self
    }
    pub fn selector_protocol_src_port(mut self, port: u16) -> Self {
        self.message.user_sa_info.selector.sport = port;
        self.message.user_sa_info.selector.sport_mask = u16::MAX;
        self
    }
    pub fn selector_protocol_dst_port(mut self, port: u16) -> Self {
        self.message.user_sa_info.selector.dport = port;
        self.message.user_sa_info.selector.dport_mask = u16::MAX;
        self
    }
    pub fn selector_protocol_type(mut self, proto_type: u8) -> Self {
        self.message.user_sa_info.selector.sport = proto_type as u16;
        self.message.user_sa_info.selector.sport_mask = u16::MAX;
        self
    }
    pub fn selector_protocol_code(mut self, proto_code: u8) -> Self {
        self.message.user_sa_info.selector.dport = proto_code as u16;
        self.message.user_sa_info.selector.dport_mask = u16::MAX;
        self
    }
    pub fn selector_protocol_gre_key(mut self, gre_key: u32) -> Self {
        self.message.user_sa_info.selector.sport = (gre_key >> 16) as u16;
        self.message.user_sa_info.selector.sport_mask = u16::MAX;
        self.message.user_sa_info.selector.dport = (gre_key & 0xffff) as u16;
        self.message.user_sa_info.selector.dport_mask = u16::MAX;
        self
    }
    pub fn selector_dev_id(mut self, id: u32) -> Self {
        self.message.user_sa_info.selector.ifindex = id as i32;
        self
    }

    pub fn encapsulation(
        mut self,
        encap_type: impl Into<XfrmEncapType>,
        src_port: u16,
        dst_port: u16,
        outside_addr: IpAddr,
    ) -> Self {
        let encap_tmpl = XfrmEncapTmpl::new(encap_type.into(), src_port, dst_port, outside_addr);

        self.message
            .attributes
            .push(XfrmAttribute::EncapsulationTemplate(encap_tmpl));
        self
    }

    // only used for routing protocols (xfrm proto route2 & hao)
    pub fn care_of_address(mut self, co_addr: IpAddr) -> Self {
        self.message
            .attributes
            .push(XfrmAttribute::CareOfAddress(XfrmAddress::from(co_addr)));
        self
    }

    // flags can be XfrmOffloadFlags::Ipv6 or XfrmOffloadFlags::Inbound
    pub fn offload_device(mut self, id: u32, flags: impl IntoBits<u8>) -> Self {
        self.message
            .attributes
            .push(XfrmAttribute::OffloadDevice(XfrmUserOffloadDev::new(
                id as i32,
                XfrmOffloadFlags::from_bits_retain(flags.into_bits()),
            )));
        self
    }

    /// Execute the request.
    pub async fn execute(self) -> Result<(), Error> {
        let StateModifyRequest {
            mut handle,
            message,
            update,
        } = self;

        let mut req = if update {
            NetlinkMessage::from(XfrmMessage::UpdateSa(message))
        } else {
            NetlinkMessage::from(XfrmMessage::NewSa(message))
        };
        req.header.flags = NLM_F_REQUEST | NLM_F_ACK;

        let mut response = handle.request(req)?;

        while let Some(message) = response.next().await {
            try_nl!(message?);
        }
        Ok(())
    }

    /// Execute the request without waiting for an ACK response.
    pub fn execute_noack(self) -> Result<(), Error> {
        let StateModifyRequest {
            mut handle,
            message,
            update,
        } = self;

        let mut req = if update {
            NetlinkMessage::from(XfrmMessage::UpdateSa(message))
        } else {
            NetlinkMessage::from(XfrmMessage::NewSa(message))
        };
        req.header.flags = NLM_F_REQUEST;

        let mut _response = handle.request(req)?;

        Ok(())
    }

    /// Return a mutable reference to the request message.
    pub fn message_mut(&mut self) -> &mut XfrmStateModifyMessage {
        &mut self.message
    }
}
