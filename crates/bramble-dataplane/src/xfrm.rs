//! Linux kernel XFRM (`NETLINK_XFRM`) SA and Security Policy management.
//!
//! Pure-Rust netlink encoder/decoder for `XFRM_MSG_UPDSA`, `XFRM_MSG_DELSA`,
//! `XFRM_MSG_UPDPOLICY`, `XFRM_MSG_DELPOLICY`, `XFRM_MSG_FLUSHSA`,
//! `XFRM_MSG_FLUSHPOLICY`, and `XFRM_MSG_GETSA` (dump).

use std::net::{IpAddr, Ipv4Addr};

use crate::DataplaneError;

pub const XFRM_MSG_NEWSA: u16 = 16;
pub const XFRM_MSG_DELSA: u16 = 17;
pub const XFRM_MSG_GETSA: u16 = 18;
pub const XFRM_MSG_NEWPOLICY: u16 = 19;
pub const XFRM_MSG_DELPOLICY: u16 = 20;
pub const XFRM_MSG_GETPOLICY: u16 = 21;
pub const XFRM_MSG_UPDPOLICY: u16 = 25;
pub const XFRM_MSG_UPDSA: u16 = 26;
pub const XFRM_MSG_FLUSHSA: u16 = 28;
pub const XFRM_MSG_FLUSHPOLICY: u16 = 29;

pub const XFRM_MODE_TUNNEL: u8 = 1;
pub const XFRM_POLICY_IN: u8 = 0;
pub const XFRM_POLICY_OUT: u8 = 1;
pub const XFRM_POLICY_FWD: u8 = 2;
pub const XFRM_POLICY_ALLOW: u8 = 0;

pub const IPPROTO_ESP: u8 = 50;
pub const UDP_ENCAP_ESPINUDP: u16 = 2;

const XFRMA_ALG_CRYPT: u16 = 2;
const XFRMA_ENCAP: u16 = 4;
const XFRMA_TMPL: u16 = 5;
const XFRMA_ALG_AEAD: u16 = 18;
const XFRMA_ALG_AUTH_TRUNC: u16 = 20;
const XFRMA_MARK: u16 = 21;

const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_DUMP: u16 = 0x0300;
#[cfg(target_os = "linux")]
const NLMSG_ERROR: u16 = 2;
#[cfg(target_os = "linux")]
const NLMSG_DONE: u16 = 3;

/// ESP encryption algorithm specification for kernel XFRM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XfrmCipher {
    AesCbc {
        key: Vec<u8>,
    },
    AesGcm16 {
        /// Key bytes + 4-byte salt (e.g. 32 + 4 = 36 bytes for AES-256-GCM).
        key_with_salt: Vec<u8>,
    },
}

/// ESP integrity algorithm specification for kernel XFRM (non-AEAD).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XfrmAuth {
    pub kernel_name: &'static str,
    pub key: Vec<u8>,
    pub trunc_bits: u32,
}

/// Parameters to install/update an ESP tunnel-mode XFRM SA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XfrmSaSpec {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub spi: u32,
    pub reqid: u32,
    pub cipher: XfrmCipher,
    pub auth: Option<XfrmAuth>,
    pub encap_ports: Option<(u16, u16)>,
    pub mark: Option<u32>,
    pub lifetime_secs: u64,
}

/// Parameters to install/update an XFRM tunnel-mode policy (IN / OUT / FWD).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XfrmPolicySpec {
    pub dir: u8,
    pub local_net: IpAddr,
    pub local_prefix: u8,
    pub remote_net: IpAddr,
    pub remote_prefix: u8,
    pub tunnel_src: IpAddr,
    pub tunnel_dst: IpAddr,
    pub reqid: u32,
    pub priority: u32,
    pub mark: Option<u32>,
}

/// Parsed live kernel XFRM SA entry from `XFRM_MSG_GETSA` dump.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelXfrmSa {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub spi: u32,
    pub reqid: u32,
    pub bytes: u64,
    pub packets: u64,
}

/// Parsed live kernel XFRM Policy entry from `XFRM_MSG_GETPOLICY` dump.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelXfrmPolicy {
    pub dir: u8,
    pub src: IpAddr,
    pub src_prefix: u8,
    pub dst: IpAddr,
    pub dst_prefix: u8,
    pub priority: u32,
}

fn ip_to_xfrm_addr(ip: IpAddr) -> ([u8; 16], u16) {
    match ip {
        IpAddr::V4(v4) => {
            let mut buf = [0u8; 16];
            buf[..4].copy_from_slice(&v4.octets());
            (buf, 2) // AF_INET
        }
        IpAddr::V6(v6) => (v6.octets(), 10), // AF_INET6
    }
}

fn xfrm_addr_to_ip(buf: &[u8], family: u16) -> IpAddr {
    if family == 10 && buf.len() >= 16 {
        let mut o = [0u8; 16];
        o.copy_from_slice(&buf[..16]);
        IpAddr::V6(o.into())
    } else {
        let mut o = [0u8; 4];
        if buf.len() >= 4 {
            o.copy_from_slice(&buf[..4]);
        }
        IpAddr::V4(Ipv4Addr::from(o))
    }
}

fn push_nl_header(buf: &mut Vec<u8>, msg_type: u16, flags: u16, seq: u32) {
    buf.extend_from_slice(&0u32.to_ne_bytes()); // length patched at end
    buf.extend_from_slice(&msg_type.to_ne_bytes());
    buf.extend_from_slice(&flags.to_ne_bytes());
    buf.extend_from_slice(&seq.to_ne_bytes());
    buf.extend_from_slice(&0u32.to_ne_bytes()); // pid
}

fn finish_nl_msg(buf: &mut [u8]) {
    let len = buf.len() as u32;
    buf[0..4].copy_from_slice(&len.to_ne_bytes());
}

fn push_nlattr(buf: &mut Vec<u8>, attr_type: u16, payload: &[u8]) {
    let len = (4 + payload.len()) as u16;
    buf.extend_from_slice(&len.to_ne_bytes());
    buf.extend_from_slice(&attr_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    let pad = (4 - (payload.len() % 4)) % 4;
    buf.resize(buf.len() + pad, 0);
}

fn push_selector(
    buf: &mut Vec<u8>,
    saddr: [u8; 16],
    prefixlen_s: u8,
    daddr: [u8; 16],
    prefixlen_d: u8,
    family: u16,
) {
    buf.extend_from_slice(&daddr); // 16
    buf.extend_from_slice(&saddr); // 16
    buf.extend_from_slice(&0u16.to_be_bytes()); // dport
    buf.extend_from_slice(&0u16.to_be_bytes()); // dport_mask
    buf.extend_from_slice(&0u16.to_be_bytes()); // sport
    buf.extend_from_slice(&0u16.to_be_bytes()); // sport_mask
    buf.extend_from_slice(&family.to_ne_bytes()); // family
    buf.push(prefixlen_d);
    buf.push(prefixlen_s);
    buf.push(0); // proto (any)
    buf.extend_from_slice(&[0u8; 3]); // pad
    buf.extend_from_slice(&0i32.to_ne_bytes()); // ifindex
    buf.extend_from_slice(&0u32.to_ne_bytes()); // user
}

fn push_lifetime_cfg(buf: &mut Vec<u8>, hard_secs: u64) {
    let inf = u64::MAX;
    buf.extend_from_slice(&inf.to_ne_bytes()); // soft_byte_limit (XFRM_INF = no limit)
    buf.extend_from_slice(&inf.to_ne_bytes()); // hard_byte_limit (XFRM_INF = no limit)
    buf.extend_from_slice(&inf.to_ne_bytes()); // soft_packet_limit (XFRM_INF = no limit)
    buf.extend_from_slice(&inf.to_ne_bytes()); // hard_packet_limit (XFRM_INF = no limit)
    // In Linux XFRM (`xfrm_state.c` / `xfrm_policy.c`), `*_expires_seconds` use 0 for "no expiry":
    // passing `XFRM_INF` (`u64::MAX`) casts to `-1` in signed `long tmo = hard + add_time - now`,
    // which causes the kernel timer to expire and delete the SA/policy immediately!
    let soft_secs = if hard_secs == 0 {
        0
    } else {
        (hard_secs * 4) / 5
    };
    buf.extend_from_slice(&soft_secs.to_ne_bytes()); // soft_add_expires_seconds
    buf.extend_from_slice(&hard_secs.to_ne_bytes()); // hard_add_expires_seconds
    buf.extend_from_slice(&0u64.to_ne_bytes()); // soft_use_expires_seconds (0 = no expiry)
    buf.extend_from_slice(&0u64.to_ne_bytes()); // hard_use_expires_seconds (0 = no expiry)
}

/// Encode an `XFRM_MSG_NEWSA` netlink message (creates a new kernel SA).
pub fn encode_newsa_msg(sa: &XfrmSaSpec, seq: u32) -> Vec<u8> {
    let mut msg = encode_updsa_msg(sa, seq);
    msg[4..6].copy_from_slice(&XFRM_MSG_NEWSA.to_ne_bytes());
    msg
}

/// Encode an `XFRM_MSG_UPDSA` netlink message.
pub fn encode_updsa_msg(sa: &XfrmSaSpec, seq: u32) -> Vec<u8> {
    let (saddr, family) = ip_to_xfrm_addr(sa.src);
    let (daddr, _) = ip_to_xfrm_addr(sa.dst);

    let mut msg = Vec::with_capacity(512);
    push_nl_header(&mut msg, XFRM_MSG_UPDSA, NLM_F_REQUEST | NLM_F_ACK, seq);

    // xfrm_usersa_info (224 bytes)
    push_selector(&mut msg, [0; 16], 0, [0; 16], 0, family); // 56
    msg.extend_from_slice(&daddr); // id.daddr (16)
    msg.extend_from_slice(&sa.spi.to_be_bytes()); // id.spi (4)
    msg.push(IPPROTO_ESP); // id.proto
    msg.extend_from_slice(&[0u8; 3]); // id pad -> 24
    msg.extend_from_slice(&saddr); // saddr (16)
    push_lifetime_cfg(&mut msg, sa.lifetime_secs); // 64
    msg.extend_from_slice(&[0u8; 32]); // curlft
    msg.extend_from_slice(&[0u8; 12]); // stats
    msg.extend_from_slice(&seq.to_ne_bytes()); // seq
    msg.extend_from_slice(&sa.reqid.to_ne_bytes()); // reqid
    msg.extend_from_slice(&family.to_ne_bytes()); // family
    msg.push(XFRM_MODE_TUNNEL); // mode
    msg.push(32); // replay_window
    msg.push(0); // flags
    msg.extend_from_slice(&[0u8; 7]); // trailing pad -> 224

    match &sa.cipher {
        XfrmCipher::AesCbc { key } => {
            let mut payload = Vec::with_capacity(68 + key.len());
            let mut name = [0u8; 64];
            let raw = b"cbc(aes)";
            name[..raw.len()].copy_from_slice(raw);
            payload.extend_from_slice(&name);
            payload.extend_from_slice(&((key.len() * 8) as u32).to_ne_bytes());
            payload.extend_from_slice(key);
            push_nlattr(&mut msg, XFRMA_ALG_CRYPT, &payload);

            if let Some(auth) = &sa.auth {
                let mut ap = Vec::with_capacity(72 + auth.key.len());
                let mut aname = [0u8; 64];
                let araw = auth.kernel_name.as_bytes();
                let copy_len = araw.len().min(63);
                aname[..copy_len].copy_from_slice(&araw[..copy_len]);
                ap.extend_from_slice(&aname);
                ap.extend_from_slice(&((auth.key.len() * 8) as u32).to_ne_bytes());
                ap.extend_from_slice(&auth.trunc_bits.to_ne_bytes());
                ap.extend_from_slice(&auth.key);
                push_nlattr(&mut msg, XFRMA_ALG_AUTH_TRUNC, &ap);
            }
        }
        XfrmCipher::AesGcm16 { key_with_salt } => {
            let mut payload = Vec::with_capacity(72 + key_with_salt.len());
            let mut name = [0u8; 64];
            let raw = b"rfc4106(gcm(aes))";
            name[..raw.len()].copy_from_slice(raw);
            payload.extend_from_slice(&name);
            payload.extend_from_slice(&((key_with_salt.len() * 8) as u32).to_ne_bytes());
            payload.extend_from_slice(&128u32.to_ne_bytes()); // 16-byte ICV
            payload.extend_from_slice(key_with_salt);
            push_nlattr(&mut msg, XFRMA_ALG_AEAD, &payload);
        }
    }

    if let Some((sport, dport)) = sa.encap_ports {
        let mut encap = Vec::with_capacity(24);
        encap.extend_from_slice(&UDP_ENCAP_ESPINUDP.to_ne_bytes());
        encap.extend_from_slice(&sport.to_be_bytes());
        encap.extend_from_slice(&dport.to_be_bytes());
        encap.extend_from_slice(&[0u8; 2]); // pad
        encap.extend_from_slice(&[0u8; 16]); // encap_oa
        push_nlattr(&mut msg, XFRMA_ENCAP, &encap);
    }

    if let Some(mark_val) = sa.mark {
        let mut mark = [0u8; 8];
        mark[0..4].copy_from_slice(&mark_val.to_ne_bytes());
        mark[4..8].copy_from_slice(&u32::MAX.to_ne_bytes());
        push_nlattr(&mut msg, XFRMA_MARK, &mark);
    }

    finish_nl_msg(&mut msg);
    msg
}

/// Encode an `XFRM_MSG_DELSA` netlink message.
pub fn encode_delsa_msg(dst: IpAddr, spi: u32, seq: u32) -> Vec<u8> {
    let (daddr, family) = ip_to_xfrm_addr(dst);
    let mut msg = Vec::with_capacity(48);
    push_nl_header(&mut msg, XFRM_MSG_DELSA, NLM_F_REQUEST | NLM_F_ACK, seq);
    msg.extend_from_slice(&daddr);
    msg.extend_from_slice(&spi.to_be_bytes());
    msg.extend_from_slice(&family.to_ne_bytes());
    msg.push(IPPROTO_ESP);
    msg.push(0);
    finish_nl_msg(&mut msg);
    msg
}

/// Encode an `XFRM_MSG_UPDPOLICY` netlink message.
pub fn encode_updpolicy_msg(pol: &XfrmPolicySpec, seq: u32) -> Vec<u8> {
    let (local_a, family) = ip_to_xfrm_addr(pol.local_net);
    let (remote_a, _) = ip_to_xfrm_addr(pol.remote_net);
    let (saddr, daddr, plen_s, plen_d) = if pol.dir == XFRM_POLICY_OUT {
        (local_a, remote_a, pol.local_prefix, pol.remote_prefix)
    } else {
        (remote_a, local_a, pol.remote_prefix, pol.local_prefix)
    };
    let (tun_s, _) = ip_to_xfrm_addr(pol.tunnel_src);
    let (tun_d, _) = ip_to_xfrm_addr(pol.tunnel_dst);

    let mut msg = Vec::with_capacity(280);
    push_nl_header(&mut msg, XFRM_MSG_UPDPOLICY, NLM_F_REQUEST | NLM_F_ACK, seq);

    // xfrm_userpolicy_info (168 bytes)
    push_selector(&mut msg, saddr, plen_s, daddr, plen_d, family); // 56
    push_lifetime_cfg(&mut msg, 0); // 64
    msg.extend_from_slice(&[0u8; 32]); // curlft
    msg.extend_from_slice(&pol.priority.to_ne_bytes()); // priority
    msg.extend_from_slice(&0u32.to_ne_bytes()); // index
    msg.push(pol.dir);
    msg.push(XFRM_POLICY_ALLOW);
    msg.push(0); // flags
    msg.push(0); // share
    msg.extend_from_slice(&[0u8; 4]); // trailing pad -> 168

    // XFRMA_TMPL (64 bytes)
    let mut tmpl = Vec::with_capacity(64);
    tmpl.extend_from_slice(&tun_d); // id.daddr (16)
    tmpl.extend_from_slice(&0u32.to_be_bytes()); // id.spi (4)
    tmpl.push(IPPROTO_ESP);
    tmpl.extend_from_slice(&[0u8; 3]); // id pad -> 24
    tmpl.extend_from_slice(&family.to_ne_bytes()); // family
    tmpl.extend_from_slice(&[0u8; 2]); // pad -> 28
    tmpl.extend_from_slice(&tun_s); // saddr -> 44
    tmpl.extend_from_slice(&pol.reqid.to_ne_bytes()); // reqid -> 48
    tmpl.push(XFRM_MODE_TUNNEL); // mode
    tmpl.push(0); // share
    tmpl.push(0); // optional
    tmpl.push(0); // pad -> 52
    tmpl.extend_from_slice(&u32::MAX.to_ne_bytes()); // aalgos
    tmpl.extend_from_slice(&u32::MAX.to_ne_bytes()); // ealgos
    tmpl.extend_from_slice(&u32::MAX.to_ne_bytes()); // calgos -> 64
    push_nlattr(&mut msg, XFRMA_TMPL, &tmpl);

    if let Some(mark_val) = pol.mark {
        let mut mark = [0u8; 8];
        mark[0..4].copy_from_slice(&mark_val.to_ne_bytes());
        mark[4..8].copy_from_slice(&u32::MAX.to_ne_bytes());
        push_nlattr(&mut msg, XFRMA_MARK, &mark);
    }

    finish_nl_msg(&mut msg);
    msg
}

/// Encode an `XFRM_MSG_DELPOLICY` netlink message.
pub fn encode_delpolicy_msg(
    dir: u8,
    local_net: IpAddr,
    local_prefix: u8,
    remote_net: IpAddr,
    remote_prefix: u8,
    seq: u32,
) -> Vec<u8> {
    let (local_a, family) = ip_to_xfrm_addr(local_net);
    let (remote_a, _) = ip_to_xfrm_addr(remote_net);
    let (saddr, daddr, plen_s, plen_d) = if dir == XFRM_POLICY_OUT {
        (local_a, remote_a, local_prefix, remote_prefix)
    } else {
        (remote_a, local_a, remote_prefix, local_prefix)
    };
    let mut msg = Vec::with_capacity(88);
    push_nl_header(&mut msg, XFRM_MSG_DELPOLICY, NLM_F_REQUEST | NLM_F_ACK, seq);
    push_selector(&mut msg, saddr, plen_s, daddr, plen_d, family); // 56
    msg.extend_from_slice(&0u32.to_ne_bytes()); // index
    msg.push(dir);
    msg.extend_from_slice(&[0u8; 3]); // pad
    finish_nl_msg(&mut msg);
    msg
}

/// Encode `XFRM_MSG_GETSA` dump request.
pub fn encode_getsa_dump_msg(seq: u32) -> Vec<u8> {
    let mut msg = Vec::with_capacity(20);
    push_nl_header(&mut msg, XFRM_MSG_GETSA, NLM_F_REQUEST | NLM_F_DUMP, seq);
    finish_nl_msg(&mut msg);
    msg
}

/// Encode `XFRM_MSG_GETPOLICY` dump request.
pub fn encode_getpolicy_dump_msg(seq: u32) -> Vec<u8> {
    let mut msg = Vec::with_capacity(20);
    push_nl_header(&mut msg, XFRM_MSG_GETPOLICY, NLM_F_REQUEST | NLM_F_DUMP, seq);
    finish_nl_msg(&mut msg);
    msg
}

/// Parse an `xfrm_userpolicy_info` payload (starting right after the 16-byte `nlmsghdr`).
pub fn parse_userpolicy_info(payload: &[u8]) -> Option<KernelXfrmPolicy> {
    if payload.len() < 168 {
        return None;
    }
    let daddr = &payload[0..16];
    let saddr = &payload[16..32];
    let family = u16::from_ne_bytes(payload[40..42].try_into().ok()?);
    let dst_prefix = payload[42];
    let src_prefix = payload[43];
    let priority = u32::from_ne_bytes(payload[152..156].try_into().ok()?);
    let dir = payload[160];
    Some(KernelXfrmPolicy {
        dir,
        src: xfrm_addr_to_ip(saddr, family),
        src_prefix,
        dst: xfrm_addr_to_ip(daddr, family),
        dst_prefix,
        priority,
    })
}

/// Parse an `xfrm_usersa_info` payload (starting right after the 16-byte `nlmsghdr`).
pub fn parse_usersa_info(payload: &[u8]) -> Option<KernelXfrmSa> {
    if payload.len() < 224 {
        return None;
    }
    let daddr = &payload[56..72];
    let spi = u32::from_be_bytes(payload[72..76].try_into().ok()?);
    let saddr = &payload[80..96];
    let bytes = u64::from_ne_bytes(payload[160..168].try_into().ok()?);
    let packets = u64::from_ne_bytes(payload[168..176].try_into().ok()?);
    let reqid = u32::from_ne_bytes(payload[208..212].try_into().ok()?);
    let family = u16::from_ne_bytes(payload[212..214].try_into().ok()?);
    Some(KernelXfrmSa {
        src: xfrm_addr_to_ip(saddr, family),
        dst: xfrm_addr_to_ip(daddr, family),
        spi,
        reqid,
        bytes,
        packets,
    })
}

/// Install or update an XFRM SA in the Linux kernel.
///
/// Linux `XFRM_MSG_UPDSA` returns `ESRCH` when no SA with that SPI exists yet,
/// so we send `XFRM_MSG_NEWSA` first and fall back to `XFRM_MSG_UPDSA` if it already exists.
pub fn upsert_sa(sa: &XfrmSaSpec) -> Result<(), DataplaneError> {
    let msg = encode_newsa_msg(sa, 1);
    match send_xfrm_ack(&msg) {
        Ok(()) => Ok(()),
        Err(DataplaneError::Netlink(ref s)) if s.contains("File exists") => {
            let upd = encode_updsa_msg(sa, 1);
            send_xfrm_ack(&upd)
        }
        Err(e) => Err(e),
    }
}

/// Delete an XFRM SA from the Linux kernel.
pub fn delete_sa(dst: IpAddr, spi: u32) -> Result<(), DataplaneError> {
    let msg = encode_delsa_msg(dst, spi, 2);
    send_xfrm_ack(&msg)
}

/// Install or update an XFRM policy in the Linux kernel.
pub fn upsert_policy(pol: &XfrmPolicySpec) -> Result<(), DataplaneError> {
    let msg = encode_updpolicy_msg(pol, 3);
    send_xfrm_ack(&msg)
}

/// Delete an XFRM policy from the Linux kernel.
pub fn delete_policy(
    dir: u8,
    local_net: IpAddr,
    local_prefix: u8,
    remote_net: IpAddr,
    remote_prefix: u8,
) -> Result<(), DataplaneError> {
    let msg = encode_delpolicy_msg(dir, local_net, local_prefix, remote_net, remote_prefix, 4);
    send_xfrm_ack(&msg)
}

/// Flush all kernel XFRM SAs and Policies (for clean teardown/reconcile).
pub fn flush_all() -> Result<(), DataplaneError> {
    for msg_type in [XFRM_MSG_FLUSHSA, XFRM_MSG_FLUSHPOLICY] {
        let mut msg = Vec::with_capacity(20);
        push_nl_header(&mut msg, msg_type, NLM_F_REQUEST | NLM_F_ACK, 5);
        if msg_type == XFRM_MSG_FLUSHSA {
            msg.push(0); // proto = 0 (all)
            msg.extend_from_slice(&[0u8; 3]);
        }
        finish_nl_msg(&mut msg);
        send_xfrm_ack(&msg)?;
    }
    Ok(())
}

/// Dump all live kernel XFRM SAs.
pub fn dump_sas() -> Result<Vec<KernelXfrmSa>, DataplaneError> {
    #[cfg(target_os = "linux")]
    {
        linux::dump_sas_linux()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(Vec::new())
    }
}

/// Dump all live kernel XFRM policies.
pub fn dump_policies() -> Result<Vec<KernelXfrmPolicy>, DataplaneError> {
    #[cfg(target_os = "linux")]
    {
        linux::dump_policies_linux()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(Vec::new())
    }
}

fn send_xfrm_ack(msg: &[u8]) -> Result<(), DataplaneError> {
    #[cfg(target_os = "linux")]
    {
        linux::send_xfrm_ack_linux(msg)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = msg;
        Err(DataplaneError::UnsupportedPlatform)
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::os::fd::RawFd;

    const NETLINK_XFRM: i32 = 6;

    struct NlFd(RawFd);
    impl Drop for NlFd {
        fn drop(&mut self) {
            unsafe { libc::close(self.0) };
        }
    }

    fn open_xfrm_socket() -> Result<NlFd, DataplaneError> {
        let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, NETLINK_XFRM) };
        if fd < 0 {
            return Err(DataplaneError::Netlink(format!(
                "open NETLINK_XFRM socket: {}",
                std::io::Error::last_os_error()
            )));
        }
        let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        sa.nl_family = libc::AF_NETLINK as u16;
        let rc = unsafe {
            libc::bind(
                fd,
                (&sa as *const libc::sockaddr_nl).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(DataplaneError::Netlink(format!("bind NETLINK_XFRM: {err}")));
        }
        Ok(NlFd(fd))
    }

    pub fn send_xfrm_ack_linux(msg: &[u8]) -> Result<(), DataplaneError> {
        let sock = open_xfrm_socket()?;
        let sent = unsafe { libc::send(sock.0, msg.as_ptr().cast(), msg.len(), 0) };
        if sent < 0 {
            return Err(DataplaneError::Netlink(format!(
                "send XFRM netlink: {}",
                std::io::Error::last_os_error()
            )));
        }
        let mut buf = [0u8; 4096];
        let n = unsafe { libc::recv(sock.0, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            return Err(DataplaneError::Netlink(format!(
                "recv XFRM netlink ack: {}",
                std::io::Error::last_os_error()
            )));
        }
        if n < 20 {
            return Err(DataplaneError::Netlink(format!(
                "short XFRM netlink ack ({n} bytes)"
            )));
        }
        let ntype = u16::from_ne_bytes([buf[4], buf[5]]);
        if ntype != NLMSG_ERROR {
            return Err(DataplaneError::Netlink(format!(
                "unexpected XFRM netlink reply type {ntype} ({n} bytes)"
            )));
        }
        let err_code = i32::from_ne_bytes([buf[16], buf[17], buf[18], buf[19]]);
        if err_code != 0 {
            return Err(DataplaneError::Netlink(format!(
                "XFRM netlink error: {}",
                std::io::Error::from_raw_os_error(-err_code)
            )));
        }
        Ok(())
    }

    pub fn dump_sas_linux() -> Result<Vec<KernelXfrmSa>, DataplaneError> {
        let sock = open_xfrm_socket()?;
        let req = encode_getsa_dump_msg(1);
        let sent = unsafe { libc::send(sock.0, req.as_ptr().cast(), req.len(), 0) };
        if sent < 0 {
            return Err(DataplaneError::Netlink(format!(
                "send XFRM_MSG_GETSA: {}",
                std::io::Error::last_os_error()
            )));
        }
        let mut out = Vec::new();
        let mut buf = [0u8; 16384];
        loop {
            let n = unsafe { libc::recv(sock.0, buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                return Err(DataplaneError::Netlink(format!(
                    "recv XFRM_MSG_GETSA: {}",
                    std::io::Error::last_os_error()
                )));
            }
            if n == 0 {
                break;
            }
            let mut off = 0usize;
            let total = n as usize;
            while off + 16 <= total {
                let len = u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
                    as usize;
                let ntype = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
                if len < 16 || off + len > total {
                    break;
                }
                if ntype == NLMSG_ERROR && len >= 20 {
                    let err_code = i32::from_ne_bytes([
                        buf[off + 16],
                        buf[off + 17],
                        buf[off + 18],
                        buf[off + 19],
                    ]);
                    if err_code != 0 {
                        return Err(DataplaneError::Netlink(format!(
                            "XFRM_MSG_GETSA error: {}",
                            std::io::Error::from_raw_os_error(-err_code)
                        )));
                    }
                    return Ok(out);
                }
                if ntype == NLMSG_DONE {
                    return Ok(out);
                }
                if ntype == XFRM_MSG_NEWSA
                    && let Some(sa) = parse_usersa_info(&buf[off + 16..off + len])
                {
                    out.push(sa);
                }
                off += (len + 3) & !3;
            }
        }
        Ok(out)
    }

    pub fn dump_policies_linux() -> Result<Vec<KernelXfrmPolicy>, DataplaneError> {
        let sock = open_xfrm_socket()?;
        let req = encode_getpolicy_dump_msg(2);
        let sent = unsafe { libc::send(sock.0, req.as_ptr().cast(), req.len(), 0) };
        if sent < 0 {
            return Err(DataplaneError::Netlink(format!(
                "send XFRM_MSG_GETPOLICY: {}",
                std::io::Error::last_os_error()
            )));
        }
        let mut out = Vec::new();
        let mut buf = [0u8; 16384];
        loop {
            let n = unsafe { libc::recv(sock.0, buf.as_mut_ptr().cast(), buf.len(), 0) };
            if n < 0 {
                return Err(DataplaneError::Netlink(format!(
                    "recv XFRM_MSG_GETPOLICY: {}",
                    std::io::Error::last_os_error()
                )));
            }
            if n == 0 {
                break;
            }
            let mut off = 0usize;
            let total = n as usize;
            while off + 16 <= total {
                let len = u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
                    as usize;
                let ntype = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
                if len < 16 || off + len > total {
                    break;
                }
                if ntype == NLMSG_ERROR && len >= 20 {
                    let err_code = i32::from_ne_bytes([
                        buf[off + 16],
                        buf[off + 17],
                        buf[off + 18],
                        buf[off + 19],
                    ]);
                    if err_code != 0 {
                        return Err(DataplaneError::Netlink(format!(
                            "XFRM_MSG_GETPOLICY error: {}",
                            std::io::Error::from_raw_os_error(-err_code)
                        )));
                    }
                    return Ok(out);
                }
                if ntype == NLMSG_DONE {
                    return Ok(out);
                }
                if ntype == XFRM_MSG_NEWPOLICY
                    && let Some(pol) = parse_userpolicy_info(&buf[off + 16..off + len])
                {
                    out.push(pol);
                }
                off += (len + 3) & !3;
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_xfrm_sa_and_policy_with_exact_uapi_sizes() {
        let sa = XfrmSaSpec {
            src: "192.0.2.1".parse().unwrap(),
            dst: "198.51.100.2".parse().unwrap(),
            spi: 0x11223344,
            reqid: 1,
            cipher: XfrmCipher::AesCbc {
                key: vec![0xaa; 32],
            },
            auth: Some(XfrmAuth {
                kernel_name: "hmac(sha256)",
                key: vec![0xbb; 32],
                trunc_bits: 128,
            }),
            encap_ports: Some((4500, 4500)),
            mark: None,
            lifetime_secs: 3600,
        };
        let msg = encode_updsa_msg(&sa, 1);
        // 16 (nlmsghdr) + 224 (xfrm_usersa_info) + 104 (crypt) + 108 (auth_trunc) + 28 (encap) = 480
        assert_eq!(msg.len(), 480);
        let parsed = parse_usersa_info(&msg[16..]).expect("parse usersa");
        assert_eq!(parsed.src, sa.src);
        assert_eq!(parsed.dst, sa.dst);
        assert_eq!(parsed.spi, 0x11223344);
        assert_eq!(parsed.reqid, 1);
        // SA lifetime_cfg starts at 16 + 56 + 24 + 16 = 112: verify time expiry fields use 0 for disabled.
        assert_eq!(u64::from_ne_bytes(msg[144..152].try_into().unwrap()), 2880);
        assert_eq!(u64::from_ne_bytes(msg[152..160].try_into().unwrap()), 3600);
        assert_eq!(u64::from_ne_bytes(msg[160..168].try_into().unwrap()), 0);
        assert_eq!(u64::from_ne_bytes(msg[168..176].try_into().unwrap()), 0);

        let pol = XfrmPolicySpec {
            dir: XFRM_POLICY_OUT,
            local_net: "10.10.1.0".parse().unwrap(),
            local_prefix: 24,
            remote_net: "10.20.1.0".parse().unwrap(),
            remote_prefix: 24,
            tunnel_src: "192.0.2.1".parse().unwrap(),
            tunnel_dst: "198.51.100.2".parse().unwrap(),
            reqid: 1,
            priority: 1000,
            mark: Some(100),
        };
        let pmsg = encode_updpolicy_msg(&pol, 2);
        // 16 (nlmsghdr) + 168 (xfrm_userpolicy_info) + 4 (nlattr) + 64 (xfrm_user_tmpl) + 12 (XFRMA_MARK) = 264
        assert_eq!(pmsg.len(), 264);
        assert_eq!(u16::from_ne_bytes([pmsg[254], pmsg[255]]), XFRMA_MARK);
        assert_eq!(u32::from_ne_bytes(pmsg[256..260].try_into().unwrap()), 100);
        assert_eq!(u32::from_ne_bytes(pmsg[260..264].try_into().unwrap()), u32::MAX);
        // Policy lifetime_cfg starts at 16 + 56 = 72: all time expiry fields must be 0 (never expire).
        assert_eq!(u64::from_ne_bytes(pmsg[104..112].try_into().unwrap()), 0);
        assert_eq!(u64::from_ne_bytes(pmsg[112..120].try_into().unwrap()), 0);
        assert_eq!(u64::from_ne_bytes(pmsg[120..128].try_into().unwrap()), 0);
        assert_eq!(u64::from_ne_bytes(pmsg[128..136].try_into().unwrap()), 0);
    }
}
