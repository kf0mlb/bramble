//! Pure-Rust IPsec IKEv2 (RFC 7296) / IKEv1 (RFC 2409) daemon and kernel XFRM orchestration.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use bramble_config::Config;
use bramble_config::schema::{IkeVersion, IpsecConnectionType, IpsecPeerConfig, SyslogLevel};
use bramble_dataplane::xfrm::{
    self, XFRM_POLICY_FWD, XFRM_POLICY_IN, XFRM_POLICY_OUT, XfrmAuth, XfrmCipher, XfrmPolicySpec,
    XfrmSaSpec,
};

use crate::ipsec_crypto::{
    DhKeypair, EncAlg, HashAlg, Ikev2Keys, compute_ikev2_psk_auth,
    decrypt_sk_payload, derive_child_sa_keys_pfs, derive_ikev2_keys, derive_rekeyed_ikev2_keys,
    encrypt_sk_payload, random_bytes,
};
use crate::syslog::LogRingBuffer;

// IKEv2 exchange types (RFC 7296)
pub const EXCH_IKE_SA_INIT: u8 = 34;
pub const EXCH_IKE_AUTH: u8 = 35;
pub const EXCH_CREATE_CHILD_SA: u8 = 36;
pub const EXCH_INFORMATIONAL: u8 = 37;
// IKEv1 exchange types (RFC 2408)
pub const EXCH_IKEV1_MAIN: u8 = 2;
pub const EXCH_IKEV1_QUICK: u8 = 32;

// IKEv2 flags
pub const FLAG_INITIATOR: u8 = 0x08;
pub const FLAG_RESPONSE: u8 = 0x20;

// Payload types
pub const PL_NONE: u8 = 0;
pub const PL_SA: u8 = 33;
pub const PL_KE: u8 = 34;
pub const PL_IDI: u8 = 35;
pub const PL_IDR: u8 = 36;
pub const PL_AUTH: u8 = 39;
pub const PL_NONCE: u8 = 40;
pub const PL_NOTIFY: u8 = 41;
pub const PL_DELETE: u8 = 42;
pub const PL_TSI: u8 = 44;
pub const PL_TSR: u8 = 45;
pub const PL_SK: u8 = 46;

/// Live status for a single configured IPsec peer/tunnel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpsecTunnelStatus {
    pub peer: String,
    pub local_address: String,
    pub ike_version: String,
    pub state: String,
    pub local_prefix: String,
    pub remote_prefix: String,
    pub spi_in: Option<u32>,
    pub spi_out: Option<u32>,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub uptime_secs: u64,
}

/// Thread-safe snapshot handle for `show vpn ipsec sa` and `show vpn ipsec status`.
#[derive(Debug, Clone, Default)]
pub struct IpsecStatus {
    entries: Arc<RwLock<Vec<IpsecTunnelStatus>>>,
}

impl IpsecStatus {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_entries(&self, next: Vec<IpsecTunnelStatus>) {
        if let Ok(mut guard) = self.entries.write() {
            *guard = next;
        }
    }

    pub fn snapshot(&self) -> Vec<IpsecTunnelStatus> {
        self.entries.read().map(|g| g.clone()).unwrap_or_default()
    }
}

/// Decoded 28-byte IKE header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IkeHeader {
    pub spi_i: [u8; 8],
    pub spi_r: [u8; 8],
    pub next_payload: u8,
    pub version: u8,
    pub exchange_type: u8,
    pub flags: u8,
    pub message_id: u32,
    pub length: u32,
}

impl IkeHeader {
    pub fn encode(&self) -> [u8; 28] {
        let mut b = [0u8; 28];
        b[0..8].copy_from_slice(&self.spi_i);
        b[8..16].copy_from_slice(&self.spi_r);
        b[16] = self.next_payload;
        b[17] = self.version;
        b[18] = self.exchange_type;
        b[19] = self.flags;
        b[20..24].copy_from_slice(&self.message_id.to_be_bytes());
        b[24..28].copy_from_slice(&self.length.to_be_bytes());
        b
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < 28 {
            return None;
        }
        Some(Self {
            spi_i: raw[0..8].try_into().ok()?,
            spi_r: raw[8..16].try_into().ok()?,
            next_payload: raw[16],
            version: raw[17],
            exchange_type: raw[18],
            flags: raw[19],
            message_id: u32::from_be_bytes(raw[20..24].try_into().ok()?),
            length: u32::from_be_bytes(raw[24..28].try_into().ok()?),
        })
    }
}

/// Encode a chain of `(payload_type, body)` pairs into wire bytes (returns `(first_type, bytes)`).
pub fn encode_payload_chain(payloads: &[(u8, Vec<u8>)]) -> (u8, Vec<u8>) {
    let Some((first_type, _)) = payloads.first() else {
        return (PL_NONE, Vec::new());
    };
    let mut out = Vec::new();
    for (idx, (ptype, body)) in payloads.iter().enumerate() {
        let _ = ptype;
        let next = payloads.get(idx + 1).map(|(t, _)| *t).unwrap_or(PL_NONE);
        let len = (4 + body.len()) as u16;
        out.push(next);
        out.push(0); // critical = 0
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(body);
    }
    (*first_type, out)
}

/// Parse a chain of generic IKE payloads starting with `first_type`.
pub fn parse_payload_chain(mut first_type: u8, data: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while first_type != PL_NONE && off + 4 <= data.len() {
        let next = data[off];
        let len = u16::from_be_bytes([data[off + 2], data[off + 3]]) as usize;
        if len < 4 || off + len > data.len() {
            break;
        }
        out.push((first_type, data[off + 4..off + len].to_vec()));
        first_type = next;
        off += len;
    }
    out
}

/// The only Diffie-Hellman group this implementation performs: 19, ECP-256.
///
/// The key exchange in [`Ikev2Keys`] is P-256 throughout. Every SA proposal and every resolved
/// peer takes its group from here so the transform advertised on the wire and the key actually
/// computed cannot disagree.
pub const IMPLEMENTED_DH_GROUP: u16 = 19;

/// Notify message type: REKEY_SA (RFC 7296 §3.10.1).
pub const NOTIFY_REKEY_SA: u16 = 16393;

/// Build an IKEv2 SA payload body with a single proposal for either IKE (proto=1) or ESP (proto=3).
pub fn build_ikev2_sa_body(
    proto_id: u8,
    spi: &[u8],
    enc: EncAlg,
    hash: HashAlg,
    dh_group: Option<u16>,
) -> Vec<u8> {
    build_ikev2_sa_body_multi(proto_id, spi, &[(enc, hash, dh_group)])
}

/// Build an IKEv2 SA payload body encoding one or more ordered proposals (RFC 7296 §3.3).
pub fn build_ikev2_sa_body_multi(
    proto_id: u8,
    spi: &[u8],
    proposals: &[(EncAlg, HashAlg, Option<u16>)],
) -> Vec<u8> {
    let mut out = Vec::new();
    for (pidx, &(enc, hash, dh_group)) in proposals.iter().enumerate() {
        let is_last_prop = pidx + 1 == proposals.len();
        let mut transforms = Vec::new();
        let enc_id: u16 = match enc {
            EncAlg::Aes128Cbc | EncAlg::Aes256Cbc => 12,
            EncAlg::Aes256Gcm16 => 20,
        };
        let key_bits: u16 = match enc {
            EncAlg::Aes128Cbc => 128,
            EncAlg::Aes256Cbc | EncAlg::Aes256Gcm16 => 256,
        };
        transforms.push((1u8, enc_id, Some(key_bits)));
        if !enc.is_aead() {
            let integ_id: u16 = match hash {
                HashAlg::Sha1 => 2,
                HashAlg::Sha256 => 12,
                HashAlg::Sha512 => 14,
            };
            transforms.push((3u8, integ_id, None));
        }
        if proto_id == 1 {
            let prf_id: u16 = match hash {
                HashAlg::Sha1 => 2,
                HashAlg::Sha256 => 5,
                HashAlg::Sha512 => 7,
            };
            transforms.push((2u8, prf_id, None));
        }
        if let Some(dg) = dh_group {
            transforms.push((4u8, dg, None));
        }
        if proto_id == 3 {
            transforms.push((5u8, 0, None));
        }

        let mut tbytes = Vec::new();
        for (idx, (ttype, tid, attr_bits)) in transforms.iter().enumerate() {
            let is_last = idx + 1 == transforms.len();
            let len: u16 = if attr_bits.is_some() { 12 } else { 8 };
            tbytes.push(if is_last { 0 } else { 3 });
            tbytes.push(0);
            tbytes.extend_from_slice(&len.to_be_bytes());
            tbytes.push(*ttype);
            tbytes.push(0);
            tbytes.extend_from_slice(&tid.to_be_bytes());
            if let Some(bits) = attr_bits {
                tbytes.extend_from_slice(&0x800eu16.to_be_bytes());
                tbytes.extend_from_slice(&bits.to_be_bytes());
            }
        }

        let prop_len = (8 + spi.len() + tbytes.len()) as u16;
        out.push(if is_last_prop { 0 } else { 2 });
        out.push(0);
        out.extend_from_slice(&prop_len.to_be_bytes());
        out.push((pidx + 1) as u8);
        out.push(proto_id);
        out.push(spi.len() as u8);
        out.push(transforms.len() as u8);
        out.extend_from_slice(spi);
        out.extend_from_slice(&tbytes);
    }
    out
}

/// Matched proposal extracted from a peer's SA payload (RFC 7296 §3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedProposal {
    pub proposal_num: u8,
    pub proto_id: u8,
    pub spi: Vec<u8>,
    pub enc: EncAlg,
    pub hash: HashAlg,
    pub dh_group: Option<u16>,
}

/// Parse all proposals in an SA payload body and return the first proposal that matches one of
/// `acceptable` `(EncAlg, HashAlg, Option<u16>)`.
pub fn select_matching_proposal(
    sa_body: &[u8],
    acceptable: &[(EncAlg, HashAlg, Option<u16>)],
) -> Option<MatchedProposal> {
    let mut off = 0usize;
    while off + 8 <= sa_body.len() {
        let last_or_more = sa_body[off];
        let prop_len = usize::from(u16::from_be_bytes([sa_body[off + 2], sa_body[off + 3]]));
        if prop_len < 8 || off + prop_len > sa_body.len() {
            break;
        }
        let prop_num = sa_body[off + 4];
        let proto_id = sa_body[off + 5];
        let spi_len = usize::from(sa_body[off + 6]);
        let num_transforms = usize::from(sa_body[off + 7]);
        let spi_off = off + 8;
        if spi_off + spi_len > off + prop_len {
            break;
        }
        let spi = sa_body[spi_off..spi_off + spi_len].to_vec();

        let mut encs = Vec::new();
        let mut hashes = Vec::new();
        let mut dhs = Vec::new();
        let mut toff = spi_off + spi_len;
        for _ in 0..num_transforms {
            if toff + 8 > off + prop_len {
                break;
            }
            let tlen = usize::from(u16::from_be_bytes([sa_body[toff + 2], sa_body[toff + 3]]));
            if tlen < 8 || toff + tlen > off + prop_len {
                break;
            }
            let ttype = sa_body[toff + 4];
            let tid = u16::from_be_bytes([sa_body[toff + 6], sa_body[toff + 7]]);
            let key_bits = if tlen >= 12 && sa_body[toff + 8..toff + 10] == [0x80, 0x0e] {
                Some(u16::from_be_bytes([sa_body[toff + 10], sa_body[toff + 11]]))
            } else {
                None
            };
            match ttype {
                1 => match (tid, key_bits) {
                    (12, Some(128)) => encs.push(EncAlg::Aes128Cbc),
                    (12, Some(256)) | (12, None) => encs.push(EncAlg::Aes256Cbc),
                    (20, _) => encs.push(EncAlg::Aes256Gcm16),
                    _ => {}
                },
                2 | 3 => match tid {
                    2 => hashes.push(HashAlg::Sha1),
                    5 | 12 => hashes.push(HashAlg::Sha256),
                    7 | 14 => hashes.push(HashAlg::Sha512),
                    _ => {}
                },
                4 => dhs.push(tid),
                _ => {}
            }
            toff += tlen;
        }

        for &(cand_enc, cand_hash, cand_dh) in acceptable {
            let enc_ok = encs.contains(&cand_enc);
            let hash_ok = cand_enc.is_aead() || hashes.contains(&cand_hash);
            let dh_ok = match cand_dh {
                Some(dg) => dhs.contains(&dg),
                None => true,
            };
            if enc_ok && hash_ok && dh_ok {
                return Some(MatchedProposal {
                    proposal_num: prop_num,
                    proto_id,
                    spi,
                    enc: cand_enc,
                    hash: cand_hash,
                    dh_group: cand_dh,
                });
            }
        }

        if last_or_more == 0 {
            break;
        }
        off += prop_len;
    }
    None
}

/// Build an IKEv2 `REKEY_SA` Notify payload body (RFC 7296 §3.10.1).
fn build_rekey_notify_body(proto_id: u8, spi: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + spi.len());
    out.push(proto_id);
    out.push(spi.len() as u8);
    out.extend_from_slice(&NOTIFY_REKEY_SA.to_be_bytes());
    out.extend_from_slice(spi);
    out
}

/// Encrypt and frame an IKEv2 packet containing a `PL_SK` payload.
#[allow(clippy::too_many_arguments)]
fn build_sk_packet(
    spi_i: [u8; 8],
    spi_r: [u8; 8],
    exchange_type: u8,
    flags: u8,
    message_id: u32,
    enc: EncAlg,
    hash: HashAlg,
    sk_e: &[u8],
    sk_a: &[u8],
    payloads: &[(u8, Vec<u8>)],
) -> Option<Vec<u8>> {
    let (inner_first, inner_bytes) = encode_payload_chain(payloads);
    let icv_len = if enc.is_aead() { 16 } else { hash.icv_len() };
    let iv_len = if enc.is_aead() { 8 } else { 16 };
    let pad = if enc.is_aead() {
        3 - (inner_bytes.len() % 4)
    } else {
        15 - (inner_bytes.len() % 16)
    };
    let sk_len = 4 + iv_len + inner_bytes.len() + pad + 1 + icv_len;
    let hdr = IkeHeader {
        spi_i,
        spi_r,
        next_payload: PL_SK,
        version: 0x20,
        exchange_type,
        flags,
        message_id,
        length: (28 + sk_len) as u32,
    };
    let mut aad = Vec::with_capacity(32);
    aad.extend_from_slice(&hdr.encode());
    aad.push(inner_first);
    aad.push(0);
    aad.extend_from_slice(&(sk_len as u16).to_be_bytes());
    let sk_body = encrypt_sk_payload(enc, hash, sk_e, sk_a, &aad, &inner_bytes).ok()?;
    let mut pkt = Vec::with_capacity(aad.len() + sk_body.len());
    pkt.extend_from_slice(&aad);
    pkt.extend_from_slice(&sk_body);
    Some(pkt)
}

/// Build IKEv2 Traffic Selector payload body (`TSi` or `TSr`) for a single CIDR.
/// Encode one traffic selector (RFC 7296 sec 3.13.1), without the surrounding TS payload
/// header. Returns `None` when `cidr` does not parse.
fn encode_one_ts(cidr: &str) -> Option<Vec<u8>> {
    let (ip_s, pfx_s) = cidr.split_once('/')?;
    let ip: IpAddr = ip_s.parse().ok()?;
    let pfx: u8 = pfx_s.parse().ok()?;
    let (ts_type, start, end, ts_len) = match ip {
        IpAddr::V4(v4) => {
            let addr = u32::from(v4);
            let mask = if pfx == 0 {
                0
            } else {
                !0u32 << (32 - u32::from(pfx))
            };
            let lo = addr & mask;
            let hi = lo | !mask;
            (7u8, lo.to_be_bytes().to_vec(), hi.to_be_bytes().to_vec(), 16u16)
        }
        IpAddr::V6(v6) => {
            let addr = u128::from(v6);
            let mask = if pfx == 0 {
                0
            } else {
                !0u128 << (128 - u32::from(pfx))
            };
            let lo = addr & mask;
            let hi = lo | !mask;
            (
                8u8,
                lo.to_be_bytes().to_vec(),
                hi.to_be_bytes().to_vec(),
                40u16,
            )
        }
    };
    let mut out = Vec::with_capacity(ts_len as usize);
    out.push(ts_type);
    out.push(0); // IP protocol = any
    out.extend_from_slice(&ts_len.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // start port
    out.extend_from_slice(&u16::MAX.to_be_bytes()); // end port
    out.extend_from_slice(&start);
    out.extend_from_slice(&end);
    Some(out)
}

/// Build a TS payload body carrying one selector.
pub fn build_ts_body(cidr: &str) -> Option<Vec<u8>> {
    let ts = encode_one_ts(cidr)?;
    let mut out = Vec::with_capacity(4 + ts.len());
    out.push(1);
    out.extend_from_slice(&[0u8; 3]);
    out.extend_from_slice(&ts);
    Some(out)
}

/// Build a TS payload body carrying every configured selector for one side of the peer.
///
/// A peer with `tunnel 1` and `tunnel 2` used to propose only the first: the TS payload was
/// built from a single prefix, so the second tunnel was accepted, rendered and listed by
/// `show vpn ipsec` while never being negotiated or installed. RFC 7296 sec 3.13 lets one
/// CHILD_SA carry several selectors, which is what a multi-subnet site-to-site needs.
pub fn build_ts_body_multi(cidrs: &[String]) -> Vec<u8> {
    let encoded: Vec<Vec<u8>> = cidrs.iter().filter_map(|c| encode_one_ts(c)).collect();
    let mut out = Vec::with_capacity(4 + encoded.iter().map(Vec::len).sum::<usize>());
    out.push(encoded.len().min(255) as u8);
    out.extend_from_slice(&[0u8; 3]);
    for ts in encoded.iter().take(255) {
        out.extend_from_slice(ts);
    }
    out
}

/// Build an IKEv2 ID payload body (`ID_IPV4_ADDR` or `ID_FQDN`).
pub fn build_id_body(id_str: &str) -> Vec<u8> {
    let mut out = Vec::new();
    if let Ok(IpAddr::V4(v4)) = id_str.parse::<IpAddr>() {
        out.push(1); // ID_IPV4_ADDR
        out.extend_from_slice(&[0u8; 3]);
        out.extend_from_slice(&v4.octets());
    } else if let Ok(IpAddr::V6(v6)) = id_str.parse::<IpAddr>() {
        out.push(5); // ID_IPV6_ADDR
        out.extend_from_slice(&[0u8; 3]);
        out.extend_from_slice(&v6.octets());
    } else {
        out.push(2); // ID_FQDN
        out.extend_from_slice(&[0u8; 3]);
        out.extend_from_slice(id_str.as_bytes());
    }
    out
}

fn parse_cidr(cidr: &str) -> Option<(IpAddr, u8)> {
    let (ip_s, pfx_s) = cidr.split_once('/')?;
    Some((ip_s.parse().ok()?, pfx_s.parse().ok()?))
}

#[derive(Clone)]
struct ResolvedPeer {
    name: String,
    remote_ip: IpAddr,
    local_ip: IpAddr,
    ike_version: IkeVersion,
    enc: EncAlg,
    hash: HashAlg,
    dh_group: u16,
    ike_lifetime: u64,
    ike_proposals: Vec<(EncAlg, HashAlg, Option<u16>)>,
    esp_enc: EncAlg,
    esp_hash: HashAlg,
    esp_lifetime: u64,
    esp_pfs_group: Option<u16>,
    esp_proposals: Vec<(EncAlg, HashAlg, Option<u16>)>,
    psk: Vec<u8>,
    local_id: String,
    /// Configured `authentication remote-id`, if any. When set, the peer's ID payload must match
    /// it exactly in addition to proving knowledge of the PSK.
    remote_id: Option<String>,
    initiate: bool,
    reqid: u32,
    vti_mark: Option<u32>,
    tunnels: Vec<(u16, String, String)>,
}

struct ActiveSa {
    spi_i: [u8; 8],
    spi_r: [u8; 8],
    keys: Ikev2Keys,
    msg_id_out: u32,
    established_at: Instant,
    child_established_at: Instant,
    spi_in: u32,
    spi_out: u32,
    /// When the peer communicates over NAT-T (UDP 4500), record its remote UDP port so
    /// rekeys and DPD continue over UDP 4500 with the RFC 3948 Non-ESP marker.
    nat_t_port: Option<u16>,
    local_prefix: String,
    remote_prefix: String,
    /// Every configured tunnel for this peer, in rule order. The CHILD_SA proposes all of
    /// them as traffic selectors and installs an XFRM policy pair for each.
    tunnels: Vec<(String, String)>,
    /// Our own IKE_SA_INIT message, verbatim.
    init_pkt: Vec<u8>,
    /// The peer's IKE_SA_INIT message, verbatim.
    peer_init_pkt: Vec<u8>,
    ni: Vec<u8>,
    nr: Vec<u8>,
    dh: Option<DhKeypair>,
    is_initiator: bool,
    negotiated_enc: EncAlg,
    negotiated_hash: HashAlg,
    negotiated_esp_enc: EncAlg,
    negotiated_esp_hash: HashAlg,
    // In-flight CREATE_CHILD_SA (ESP rekey) state
    child_rekey_dh: Option<DhKeypair>,
    child_rekey_ni: Vec<u8>,
    child_rekey_spi_in: u32,
    child_rekey_msg_id: Option<u32>,
    // In-flight CREATE_CHILD_SA (IKE SA rekey) state
    ike_rekey_dh: Option<DhKeypair>,
    ike_rekey_ni: Vec<u8>,
    ike_rekey_spi_i: [u8; 8],
    ike_rekey_msg_id: Option<u32>,
}

impl ActiveSa {
    /// Local selectors for the TS payload. Falls back to the scalar pair so an SA built
    /// before any tunnel resolved still proposes something coherent.
    fn locals(&self) -> Vec<String> {
        if self.tunnels.is_empty() {
            vec![self.local_prefix.clone()]
        } else {
            self.tunnels.iter().map(|(l, _)| l.clone()).collect()
        }
    }

    fn remotes(&self) -> Vec<String> {
        if self.tunnels.is_empty() {
            vec![self.remote_prefix.clone()]
        } else {
            self.tunnels.iter().map(|(_, r)| r.clone()).collect()
        }
    }

    /// Every (local, remote) pair the kernel needs an XFRM policy for.
    fn tunnel_pairs(&self) -> Vec<(String, String)> {
        if self.tunnels.is_empty() {
            vec![(self.local_prefix.clone(), self.remote_prefix.clone())]
        } else {
            self.tunnels.clone()
        }
    }
}

/// Verify the peer's IKE_AUTH payload and identity.
///
/// IKEv2 does not mix the pre-shared key into SKEYSEED -- that is derived from the nonces and the
/// Diffie-Hellman secret alone (RFC 7296 2.14). Decrypting an SK payload therefore proves only
/// that the sender completed the DH exchange, which anyone who can reach the port can do. The PSK
/// is proven *solely* by the AUTH payload, so skipping this check means accepting a tunnel from
/// an unauthenticated peer.
///
/// Returns `Ok(())` when the peer proved knowledge of the PSK and, if `remote_id` is configured,
/// presented that exact identity.
fn verify_peer_auth(
    peer: &ResolvedPeer,
    sa: &ActiveSa,
    inner_pls: &[(u8, Vec<u8>)],
) -> Result<(), String> {
    let expected_id_payload = if sa.is_initiator { PL_IDR } else { PL_IDI };
    let peer_id_body = inner_pls
        .iter()
        .find(|(t, _)| *t == expected_id_payload)
        .map(|(_, b)| b.clone())
        .ok_or_else(|| "peer sent no identity payload".to_string())?;

    let auth_body = inner_pls
        .iter()
        .find(|(t, _)| *t == PL_AUTH)
        .map(|(_, b)| b.clone())
        .ok_or_else(|| "peer sent no AUTH payload".to_string())?;
    if auth_body.len() < 5 {
        return Err("peer AUTH payload is truncated".to_string());
    }
    if auth_body[0] != 2 {
        return Err(format!(
            "peer used AUTH method {}; only pre-shared key (2) is supported",
            auth_body[0]
        ));
    }
    let peer_sig = &auth_body[4..];

    // RFC 7296 2.15. The initiator signs RealMessage1 | Nr | prf(SK_pi, IDi'); the responder
    // signs RealMessage2 | Ni | prf(SK_pr, IDr'). We are verifying the opposite role to our own,
    // so we take the peer's SA_INIT message, our own nonce, and the peer's SK_p.
    let (peer_nonce, sk_p) = if sa.is_initiator {
        (&sa.ni, &sa.keys.sk_pr)
    } else {
        (&sa.nr, &sa.keys.sk_pi)
    };
    let expected = compute_ikev2_psk_auth(
        sa.negotiated_hash,
        &peer.psk,
        &sa.peer_init_pkt,
        peer_nonce,
        &peer_id_body,
        sk_p,
    );

    if !constant_time_eq(&expected, peer_sig) {
        return Err("peer AUTH payload does not match the configured pre-shared secret".to_string());
    }

    if let Some(expected_id) = &peer.remote_id {
        let want = build_id_body(expected_id);
        if !constant_time_eq(&want, &peer_id_body) {
            return Err(format!(
                "peer identity does not match the configured remote-id `{expected_id}`"
            ));
        }
    }

    Ok(())
}

/// Compare two byte slices without an early return on the first difference.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn resolve_peers(config: &Config) -> Vec<ResolvedPeer> {
    let mut out = Vec::new();
    for (name, pcfg) in &config.vpn.ipsec.site_to_site.peer {
        if pcfg.disable {
            continue;
        }
        let Ok(remote_ip) = pcfg.peer_ip_or_resolve(name) else {
            continue;
        };
        let local_ip = pcfg
            .local_address
            .as_deref()
            .and_then(|s| s.parse::<IpAddr>().ok())
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        let ike_grp = pcfg
            .ike_group
            .as_deref()
            .and_then(|g| config.vpn.ipsec.ike_group.get(g));
        let ike_version = ike_grp.map(|g| g.key_exchange).unwrap_or(IkeVersion::Ikev2);
        let ike_lifetime = ike_grp.map(|g| u64::from(g.lifetime)).unwrap_or(28800);
        let mut ike_proposals: Vec<(EncAlg, HashAlg, Option<u16>)> = ike_grp
            .map(|g| {
                g.proposal
                    .values()
                    .map(|p| {
                        let dg = match p.dh_group {
                            19 | 20 | 31 => p.dh_group,
                            _ => IMPLEMENTED_DH_GROUP,
                        };
                        (
                            EncAlg::from_name(&p.encryption),
                            HashAlg::from_name(&p.hash),
                            Some(dg),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        if ike_proposals.is_empty() {
            ike_proposals.push((EncAlg::Aes256Cbc, HashAlg::Sha256, Some(IMPLEMENTED_DH_GROUP)));
        }
        let (enc, hash, dh_opt) = ike_proposals[0];
        let dh_group = dh_opt.unwrap_or(IMPLEMENTED_DH_GROUP);

        let esp_grp = pcfg
            .default_esp_group
            .as_deref()
            .and_then(|g| config.vpn.ipsec.esp_group.get(g));
        let esp_pfs_group = esp_grp.and_then(|g| match g.pfs.as_str() {
            "dh-group19" | "enable" => Some(19),
            "dh-group20" => Some(20),
            "dh-group31" => Some(31),
            _ => None,
        });
        let mut esp_proposals: Vec<(EncAlg, HashAlg, Option<u16>)> = esp_grp
            .map(|g| {
                g.proposal
                    .values()
                    .map(|p| {
                        (
                            EncAlg::from_name(&p.encryption),
                            HashAlg::from_name(&p.hash),
                            esp_pfs_group,
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        if esp_proposals.is_empty() {
            esp_proposals.push((EncAlg::Aes256Cbc, HashAlg::Sha256, esp_pfs_group));
        }
        let (esp_enc, esp_hash, _) = esp_proposals[0];
        let esp_lifetime = esp_grp.map(|g| u64::from(g.lifetime)).unwrap_or(3600);

        let psk = pcfg
            .authentication
            .pre_shared_secret
            .as_deref()
            .unwrap_or("")
            .as_bytes()
            .to_vec();
        let local_id = pcfg
            .authentication
            .id
            .clone()
            .unwrap_or_else(|| local_ip.to_string());
        let remote_id = pcfg.authentication.remote_id.clone();
        let vti_mark = pcfg
            .vti_bind
            .as_deref()
            .and_then(|vti_name| config.interfaces.tunnel.get(vti_name))
            .filter(|t| t.encapsulation == bramble_config::schema::TunnelEncap::Vti)
            .and_then(|t| t.key);
        let mut tunnels = Vec::new();
        for (&tid, tun) in &pcfg.tunnel {
            if tun.disable {
                continue;
            }
            if let (Some(lp), Some(rp)) = (&tun.local_prefix, &tun.remote_prefix) {
                tunnels.push((tid, lp.clone(), rp.clone()));
            }
        }
        if vti_mark.is_some() && tunnels.is_empty() {
            tunnels.push((0, "0.0.0.0/0".to_string(), "0.0.0.0/0".to_string()));
        }
        out.push(ResolvedPeer {
            name: name.clone(),
            remote_ip,
            local_ip,
            ike_version,
            enc,
            hash,
            dh_group,
            ike_lifetime,
            ike_proposals,
            esp_enc,
            esp_hash,
            esp_lifetime,
            esp_pfs_group,
            esp_proposals,
            psk,
            local_id,
            remote_id,
            initiate: pcfg.connection_type == IpsecConnectionType::Initiate,
            reqid: (out.len() as u32) + 1,
            vti_mark,
            tunnels,
        });
    }
    out
}

trait PeerAddrExt {
    fn peer_ip_or_resolve(&self, name: &str) -> Result<IpAddr, ()>;
}
impl PeerAddrExt for IpsecPeerConfig {
    fn peer_ip_or_resolve(&self, name: &str) -> Result<IpAddr, ()> {
        if let Ok(ip) = name.parse::<IpAddr>() {
            return Ok(ip);
        }
        use std::net::ToSocketAddrs;
        (name, 500)
            .to_socket_addrs()
            .map_err(|_| ())?
            .next()
            .map(|sa| sa.ip())
            .ok_or(())
    }
}

#[allow(clippy::too_many_arguments)]
fn install_tunnel_xfrm_with_pfs(
    peer: &ResolvedPeer,
    esp_enc: EncAlg,
    esp_hash: HashAlg,
    ike_hash: HashAlg,
    tunnels: &[(String, String)],
    spi_in: u32,
    spi_out: u32,
    keys: &Ikev2Keys,
    g_ir_pfs: Option<&[u8]>,
    ni: &[u8],
    nr: &[u8],
    is_initiator: bool,
    encap_ports: Option<(u16, u16)>,
    logger: &LogRingBuffer,
) {
    let (ei, ai, er, ar) =
        derive_child_sa_keys_pfs(ike_hash, esp_enc, esp_hash, &keys.sk_d, g_ir_pfs, ni, nr);
    let (out_ek, out_ak, in_ek, in_ak) = if is_initiator {
        (ei, ai, er, ar)
    } else {
        (er, ar, ei, ai)
    };
    let auth_name = match esp_hash {
        HashAlg::Sha1 => ("hmac(sha1)", 96),
        HashAlg::Sha256 => ("hmac(sha256)", 128),
        HashAlg::Sha512 => ("hmac(sha512)", 256),
    };
    let make_cipher = |k: Vec<u8>| match esp_enc {
        EncAlg::Aes256Gcm16 => XfrmCipher::AesGcm16 { key_with_salt: k },
        _ => XfrmCipher::AesCbc { key: k },
    };
    let make_auth = |k: Vec<u8>| {
        if esp_enc.is_aead() {
            None
        } else {
            Some(XfrmAuth {
                kernel_name: auth_name.0,
                key: k,
                trunc_bits: auth_name.1,
            })
        }
    };

    let reqid = peer.reqid;
    let out_sa = XfrmSaSpec {
        src: peer.local_ip,
        dst: peer.remote_ip,
        spi: spi_out,
        reqid,
        cipher: make_cipher(out_ek),
        auth: make_auth(out_ak),
        encap_ports,
        mark: peer.vti_mark,
        lifetime_secs: peer.esp_lifetime,
    };
    let in_sa = XfrmSaSpec {
        src: peer.remote_ip,
        dst: peer.local_ip,
        spi: spi_in,
        reqid,
        cipher: make_cipher(in_ek),
        auth: make_auth(in_ak),
        encap_ports: encap_ports.map(|(sport, dport)| (dport, sport)),
        mark: peer.vti_mark,
        lifetime_secs: peer.esp_lifetime,
    };

    if let Err(e) = xfrm::upsert_sa(&out_sa).and_then(|_| xfrm::upsert_sa(&in_sa)) {
        logger.log(
            SyslogLevel::Warning,
            "ipsec",
            format!("XFRM SA install failed for {}: {e}", peer.name),
        );
        return;
    }

    // One SA pair carries every tunnel of this peer; each tunnel needs its own policy triple.
    // Installing only the first pair is what left `tunnel 2` and beyond inert.
    let mut policies_ok = 0usize;
    for (local_pfx, remote_pfx) in tunnels {
        let (Some((lnet, lplen)), Some((rnet, rplen))) =
            (parse_cidr(local_pfx), parse_cidr(remote_pfx))
        else {
            logger.log(
                SyslogLevel::Warning,
                "ipsec",
                format!(
                    "{}: skipping tunnel {local_pfx} <-> {remote_pfx}: unparsable prefix",
                    peer.name
                ),
            );
            continue;
        };
        for dir in [XFRM_POLICY_OUT, XFRM_POLICY_IN, XFRM_POLICY_FWD] {
            let (ts, td) = if dir == XFRM_POLICY_OUT {
                (peer.local_ip, peer.remote_ip)
            } else {
                (peer.remote_ip, peer.local_ip)
            };
            let pol = XfrmPolicySpec {
                dir,
                local_net: lnet,
                local_prefix: lplen,
                remote_net: rnet,
                remote_prefix: rplen,
                tunnel_src: ts,
                tunnel_dst: td,
                reqid,
                priority: 1000,
                mark: peer.vti_mark,
            };
            if let Err(e) = xfrm::upsert_policy(&pol) {
                logger.log(
                    SyslogLevel::Warning,
                    "ipsec",
                    format!("XFRM policy install failed for {}: {e}", peer.name),
                );
            } else {
                policies_ok += 1;
            }
        }
    }
    logger.log(
        SyslogLevel::Info,
        "ipsec",
        format!(
            "installed XFRM SAs for {} ({} <-> {}, spi_in={:08x}, spi_out={:08x}) and {} polic(y/ies)",
            peer.name, peer.local_ip, peer.remote_ip, spi_in, spi_out, policies_ok
        ),
    );
}

/// Run the background IPsec IKEv2/IKEv1 daemon.
pub async fn run_ipsec_daemon(config: Config, status: IpsecStatus, logger: LogRingBuffer) {
    let peers = resolve_peers(&config);
    if peers.is_empty() {
        let _ = xfrm::flush_all();
        status.set_entries(Vec::new());
        return;
    }

    let sock500 = match UdpSocket::bind("0.0.0.0:500") {
        Ok(s) => s,
        Err(e) => {
            logger.log(
                SyslogLevel::Warning,
                "ipsec",
                format!("failed to bind UDP 500: {e}"),
            );
            return;
        }
    };
    let _ = sock500.set_nonblocking(true);
    let sock4500 = UdpSocket::bind("0.0.0.0:4500").ok();
    if let Some(ref s) = sock4500 {
        let _ = s.set_nonblocking(true);
        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd;
            // Enable kernel ESP-in-UDP (RFC 3948) decapsulation on UDP 4500 so ESP packets
            // are routed to XFRM while IKE packets (prefixed with 4-byte 0x00000000) reach us.
            const UDP_ENCAP: libc::c_int = 100;
            const UDP_ENCAP_ESPINUDP: libc::c_int = 2;
            let encap_type: libc::c_int = UDP_ENCAP_ESPINUDP;
            unsafe {
                libc::setsockopt(
                    s.as_raw_fd(),
                    libc::IPPROTO_UDP,
                    UDP_ENCAP,
                    (&encap_type as *const libc::c_int).cast(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        }
    }

    // Send an IKE packet, prepending the 4-byte Non-ESP marker (0x00000000) on UDP 4500 (RFC 3948 §2.2).
    let send_ike = |sock: &UdpSocket, is_natt: bool, pkt: &[u8], dst: SocketAddr| {
        if is_natt {
            let mut framed = Vec::with_capacity(4 + pkt.len());
            framed.extend_from_slice(&[0u8; 4]);
            framed.extend_from_slice(pkt);
            let _ = sock.send_to(&framed, dst);
        } else {
            let _ = sock.send_to(pkt, dst);
        }
    };

    logger.log(
        SyslogLevel::Info,
        "ipsec",
        format!("started IPsec IKE daemon for {} peer(s)", peers.len()),
    );

    let mut active: HashMap<String, ActiveSa> = HashMap::new();
    let mut last_init = Instant::now() - Duration::from_secs(30);
    let mut buf = [0u8; 4096];

    loop {
        // Initiate IKE_SA_INIT for peers configured with `connection-type initiate`.
        if last_init.elapsed() >= Duration::from_secs(10) {
            last_init = Instant::now();
            for p in &peers {
                if !p.initiate {
                    continue;
                }
                if let Some(sa) = active.get(&p.name) {
                    let is_up = sa.spi_in != 0 && sa.spi_out != 0;
                    if is_up || sa.established_at.elapsed() < Duration::from_secs(10) {
                        continue;
                    }
                }
                let Ok(dh) = DhKeypair::generate(p.dh_group) else {
                    continue;
                };
                let mut spi_i = [0u8; 8];
                let mut ni = vec![0u8; 32];
                if random_bytes(&mut spi_i).is_err() || random_bytes(&mut ni).is_err() {
                    continue;
                }
                let sa_body = build_ikev2_sa_body_multi(1, &[], &p.ike_proposals);
                let mut ke_body = Vec::with_capacity(4 + dh.pub_bytes.len());
                ke_body.extend_from_slice(&p.dh_group.to_be_bytes());
                ke_body.extend_from_slice(&0u16.to_be_bytes());
                ke_body.extend_from_slice(&dh.pub_bytes);

                let (first_pl, pl_bytes) =
                    encode_payload_chain(&[(PL_SA, sa_body), (PL_KE, ke_body), (PL_NONCE, ni.clone())]);
                let hdr = IkeHeader {
                    spi_i,
                    spi_r: [0u8; 8],
                    next_payload: first_pl,
                    version: 0x20,
                    exchange_type: EXCH_IKE_SA_INIT,
                    flags: FLAG_INITIATOR,
                    message_id: 0,
                    length: (28 + pl_bytes.len()) as u32,
                };
                let mut pkt = Vec::with_capacity(28 + pl_bytes.len());
                pkt.extend_from_slice(&hdr.encode());
                pkt.extend_from_slice(&pl_bytes);
                let _ = sock500.send_to(&pkt, SocketAddr::new(p.remote_ip, 500));

                let sa_tunnels: Vec<(String, String)> = p
                    .tunnels
                    .iter()
                    .map(|(_, l, r)| (l.clone(), r.clone()))
                    .collect();
                let (lp, rp) = sa_tunnels.first().cloned().unwrap_or_default();
                active.insert(
                    p.name.clone(),
                    ActiveSa {
                        spi_i,
                        spi_r: [0u8; 8],
                        keys: Ikev2Keys {
                            sk_d: Vec::new(),
                            sk_ai: Vec::new(),
                            sk_ar: Vec::new(),
                            sk_ei: Vec::new(),
                            sk_er: Vec::new(),
                            sk_pi: Vec::new(),
                            sk_pr: Vec::new(),
                        },
                        msg_id_out: 1,
                        established_at: Instant::now(),
                        child_established_at: Instant::now(),
                        spi_in: 0,
                        spi_out: 0,
                        nat_t_port: None,
                        local_prefix: lp,
                        remote_prefix: rp,
                        tunnels: sa_tunnels,
                        init_pkt: pkt,
                        peer_init_pkt: Vec::new(),
                        ni,
                        nr: Vec::new(),
                        dh: Some(dh),
                        is_initiator: true,
                        negotiated_enc: p.enc,
                        negotiated_hash: p.hash,
                        negotiated_esp_enc: p.esp_enc,
                        negotiated_esp_hash: p.esp_hash,
                        child_rekey_dh: None,
                        child_rekey_ni: Vec::new(),
                        child_rekey_spi_in: 0,
                        child_rekey_msg_id: None,
                        ike_rekey_dh: None,
                        ike_rekey_ni: Vec::new(),
                        ike_rekey_spi_i: [0u8; 8],
                        ike_rekey_msg_id: None,
                    },
                );
            }

            // RFC 7296 §1.3.2 / §1.3.3: soft-rekey CHILD_SA and IKE_SA at 80% of lifetime.
            for p in &peers {
                let Some(sa) = active.get_mut(&p.name) else {
                    continue;
                };
                if sa.spi_in == 0 || sa.spi_out == 0 {
                    continue;
                }
                let child_soft = Duration::from_secs((p.esp_lifetime * 4 / 5).max(30));
                if sa.child_rekey_msg_id.is_none() && sa.child_established_at.elapsed() >= child_soft {
                    let mut new_spi_b = [0u8; 4];
                    let mut ni_new = vec![0u8; 32];
                    if random_bytes(&mut new_spi_b).is_ok() && random_bytes(&mut ni_new).is_ok() {
                        let new_spi = u32::from_be_bytes(new_spi_b);
                        let esp_sa = build_ikev2_sa_body_multi(3, &new_spi_b, &p.esp_proposals);
                        let notify = build_rekey_notify_body(3, &sa.spi_in.to_be_bytes());
                        let tsi = build_ts_body_multi(&sa.locals());
                        let tsr = build_ts_body_multi(&sa.remotes());
                        let mut pls = vec![
                            (PL_NOTIFY, notify),
                            (PL_SA, esp_sa),
                            (PL_NONCE, ni_new.clone()),
                        ];
                        let dh_pfs = p.esp_pfs_group.and_then(|dg| DhKeypair::generate(dg).ok());
                        if let Some(ref dh) = dh_pfs {
                            let mut ke_body = Vec::with_capacity(4 + dh.pub_bytes.len());
                            ke_body.extend_from_slice(&dh.group.to_be_bytes());
                            ke_body.extend_from_slice(&0u16.to_be_bytes());
                            ke_body.extend_from_slice(&dh.pub_bytes);
                            pls.push((PL_KE, ke_body));
                        }
                        pls.push((PL_TSI, tsi));
                        pls.push((PL_TSR, tsr));

                        let flags = if sa.is_initiator { FLAG_INITIATOR } else { 0 };
                        let (sk_e, sk_a) = if sa.is_initiator {
                            (&sa.keys.sk_ei, &sa.keys.sk_ai)
                        } else {
                            (&sa.keys.sk_er, &sa.keys.sk_ar)
                        };
                        if let Some(pkt) = build_sk_packet(
                            sa.spi_i,
                            sa.spi_r,
                            EXCH_CREATE_CHILD_SA,
                            flags,
                            sa.msg_id_out,
                            sa.negotiated_enc,
                            sa.negotiated_hash,
                            sk_e,
                            sk_a,
                            &pls,
                        ) {
                            if let (Some(natt_port), Some(s4500)) = (sa.nat_t_port, sock4500.as_ref()) {
                                send_ike(s4500, true, &pkt, SocketAddr::new(p.remote_ip, natt_port));
                            } else {
                                send_ike(&sock500, false, &pkt, SocketAddr::new(p.remote_ip, 500));
                            }
                            sa.child_rekey_msg_id = Some(sa.msg_id_out);
                            sa.child_rekey_spi_in = new_spi;
                            sa.child_rekey_ni = ni_new;
                            sa.child_rekey_dh = dh_pfs;
                            sa.msg_id_out += 1;
                            logger.log(
                                SyslogLevel::Info,
                                "ipsec",
                                format!(
                                    "initiating CREATE_CHILD_SA ESP rekey for {} (pfs={:?})",
                                    p.name, p.esp_pfs_group
                                ),
                            );
                        }
                    }
                }

                let ike_soft = Duration::from_secs((p.ike_lifetime * 4 / 5).max(60));
                if sa.ike_rekey_msg_id.is_none() && sa.established_at.elapsed() >= ike_soft {
                    let mut new_spi_i = [0u8; 8];
                    let mut ni_new = vec![0u8; 32];
                    if let Ok(dh) = DhKeypair::generate(p.dh_group)
                        && random_bytes(&mut new_spi_i).is_ok()
                        && random_bytes(&mut ni_new).is_ok()
                    {
                        let ike_sa = build_ikev2_sa_body_multi(1, &new_spi_i, &p.ike_proposals);
                        let mut ke_body = Vec::with_capacity(4 + dh.pub_bytes.len());
                        ke_body.extend_from_slice(&dh.group.to_be_bytes());
                        ke_body.extend_from_slice(&0u16.to_be_bytes());
                        ke_body.extend_from_slice(&dh.pub_bytes);
                        let pls = vec![(PL_SA, ike_sa), (PL_NONCE, ni_new.clone()), (PL_KE, ke_body)];
                        let flags = if sa.is_initiator { FLAG_INITIATOR } else { 0 };
                        let (sk_e, sk_a) = if sa.is_initiator {
                            (&sa.keys.sk_ei, &sa.keys.sk_ai)
                        } else {
                            (&sa.keys.sk_er, &sa.keys.sk_ar)
                        };
                        if let Some(pkt) = build_sk_packet(
                            sa.spi_i,
                            sa.spi_r,
                            EXCH_CREATE_CHILD_SA,
                            flags,
                            sa.msg_id_out,
                            sa.negotiated_enc,
                            sa.negotiated_hash,
                            sk_e,
                            sk_a,
                            &pls,
                        ) {
                            if let (Some(natt_port), Some(s4500)) = (sa.nat_t_port, sock4500.as_ref()) {
                                send_ike(s4500, true, &pkt, SocketAddr::new(p.remote_ip, natt_port));
                            } else {
                                send_ike(&sock500, false, &pkt, SocketAddr::new(p.remote_ip, 500));
                            }
                            sa.ike_rekey_msg_id = Some(sa.msg_id_out);
                            sa.ike_rekey_spi_i = new_spi_i;
                            sa.ike_rekey_ni = ni_new;
                            sa.ike_rekey_dh = Some(dh);
                            sa.msg_id_out += 1;
                            logger.log(
                                SyslogLevel::Info,
                                "ipsec",
                                format!("initiating CREATE_CHILD_SA IKE_SA rekey for {}", p.name),
                            );
                        }
                    }
                }
            }
        }

        // Poll UDP 500 and UDP 4500 for incoming IKE packets.
        for (is_natt, sock) in std::iter::once((false, &sock500))
            .chain(sock4500.iter().map(|s| (true, s)))
        {
            while let Ok((n, src)) = sock.recv_from(&mut buf) {
                let raw = if is_natt && n >= 4 && buf[..4] == [0, 0, 0, 0] {
                    &buf[4..n]
                } else {
                    &buf[..n]
                };
                let Some(hdr) = IkeHeader::decode(raw) else {
                    continue;
                };
                let Some(peer) = peers.iter().find(|p| p.remote_ip == src.ip()) else {
                    continue;
                };
                let body = &raw[28..raw.len().min(hdr.length as usize)];
                let encap = if is_natt {
                    Some((4500u16, src.port()))
                } else {
                    None
                };

                if hdr.exchange_type == EXCH_IKE_SA_INIT && (hdr.flags & FLAG_RESPONSE) == 0 {
                    // Responder: handle IKE_SA_INIT request
                    let pls = parse_payload_chain(hdr.next_payload, body);
                    let peer_sa = pls
                        .iter()
                        .find(|(t, _)| *t == PL_SA)
                        .and_then(|(_, b)| select_matching_proposal(b, &peer.ike_proposals));
                    let Some(matched_ike) = peer_sa else {
                        logger.log(
                            SyslogLevel::Warning,
                            "ipsec",
                            format!("no matching IKE_SA_INIT proposal from {}", peer.name),
                        );
                        continue;
                    };
                    let peer_ke = pls
                        .iter()
                        .find(|(t, _)| *t == PL_KE)
                        .and_then(|(_, b)| b.get(4..))
                        .map(|s| s.to_vec());
                    let peer_ni = pls
                        .iter()
                        .find(|(t, _)| *t == PL_NONCE)
                        .map(|(_, b)| b.clone());
                    let (Some(peer_ke), Some(ni)) = (peer_ke, peer_ni) else {
                        continue;
                    };
                    let resp_dh = matched_ike.dh_group.unwrap_or(peer.dh_group);
                    let Ok(dh) = DhKeypair::generate(resp_dh) else {
                        continue;
                    };
                    let pub_bytes = dh.pub_bytes.clone();
                    let Ok(g_ir) = dh.agree(&peer_ke) else {
                        continue;
                    };
                    let mut spi_r = [0u8; 8];
                    let mut nr = vec![0u8; 32];
                    if random_bytes(&mut spi_r).is_err() || random_bytes(&mut nr).is_err() {
                        continue;
                    }
                    let keys = derive_ikev2_keys(
                        matched_ike.hash,
                        matched_ike.enc,
                        &ni,
                        &nr,
                        &g_ir,
                        hdr.spi_i,
                        spi_r,
                    );
                    let sa_body = build_ikev2_sa_body(
                        1,
                        &[],
                        matched_ike.enc,
                        matched_ike.hash,
                        matched_ike.dh_group,
                    );
                    let mut ke_body = Vec::with_capacity(4 + pub_bytes.len());
                    ke_body.extend_from_slice(&resp_dh.to_be_bytes());
                    ke_body.extend_from_slice(&0u16.to_be_bytes());
                    ke_body.extend_from_slice(&pub_bytes);

                    let (first_pl, pl_bytes) = encode_payload_chain(&[
                        (PL_SA, sa_body),
                        (PL_KE, ke_body),
                        (PL_NONCE, nr.clone()),
                    ]);
                    let resp_hdr = IkeHeader {
                        spi_i: hdr.spi_i,
                        spi_r,
                        next_payload: first_pl,
                        version: 0x20,
                        exchange_type: EXCH_IKE_SA_INIT,
                        flags: FLAG_RESPONSE,
                        message_id: hdr.message_id,
                        length: (28 + pl_bytes.len()) as u32,
                    };
                    let mut resp = Vec::with_capacity(28 + pl_bytes.len());
                    resp.extend_from_slice(&resp_hdr.encode());
                    resp.extend_from_slice(&pl_bytes);
                    send_ike(sock, is_natt, &resp, src);

                    let sa_tunnels: Vec<(String, String)> = peer
                        .tunnels
                        .iter()
                        .map(|(_, l, r)| (l.clone(), r.clone()))
                        .collect();
                    let (lp, rp) = sa_tunnels.first().cloned().unwrap_or_default();
                    active.insert(
                        peer.name.clone(),
                        ActiveSa {
                            spi_i: hdr.spi_i,
                            spi_r,
                            keys,
                            msg_id_out: 1,
                            established_at: Instant::now(),
                            child_established_at: Instant::now(),
                            spi_in: 0,
                            spi_out: 0,
                            nat_t_port: if is_natt { Some(src.port()) } else { None },
                            local_prefix: lp,
                            remote_prefix: rp,
                            tunnels: sa_tunnels,
                            init_pkt: resp,
                            peer_init_pkt: raw.to_vec(),
                            ni,
                            nr,
                            dh: None,
                            is_initiator: false,
                            negotiated_enc: matched_ike.enc,
                            negotiated_hash: matched_ike.hash,
                            negotiated_esp_enc: peer.esp_enc,
                            negotiated_esp_hash: peer.esp_hash,
                            child_rekey_dh: None,
                            child_rekey_ni: Vec::new(),
                            child_rekey_spi_in: 0,
                            child_rekey_msg_id: None,
                            ike_rekey_dh: None,
                            ike_rekey_ni: Vec::new(),
                            ike_rekey_spi_i: [0u8; 8],
                            ike_rekey_msg_id: None,
                        },
                    );
                } else if hdr.exchange_type == EXCH_IKE_SA_INIT && (hdr.flags & FLAG_RESPONSE) != 0 {
                    // Initiator: handle IKE_SA_INIT response and send IKE_AUTH
                    let Some(sa) = active.get_mut(&peer.name) else {
                        continue;
                    };
                    let pls = parse_payload_chain(hdr.next_payload, body);
                    if let Some((_, b)) = pls.iter().find(|(t, _)| *t == PL_SA)
                        && let Some(m) = select_matching_proposal(b, &peer.ike_proposals)
                    {
                        sa.negotiated_enc = m.enc;
                        sa.negotiated_hash = m.hash;
                    }
                    let peer_ke = pls
                        .iter()
                        .find(|(t, _)| *t == PL_KE)
                        .and_then(|(_, b)| b.get(4..))
                        .map(|s| s.to_vec());
                    let peer_nr = pls
                        .iter()
                        .find(|(t, _)| *t == PL_NONCE)
                        .map(|(_, b)| b.clone());
                    let (Some(peer_ke), Some(nr), Some(dh)) = (peer_ke, peer_nr, sa.dh.take()) else {
                        continue;
                    };
                    let Ok(g_ir) = dh.agree(&peer_ke) else {
                        continue;
                    };
                    sa.spi_r = hdr.spi_r;
                    sa.nr = nr.clone();
                    sa.peer_init_pkt = raw.to_vec();
                    sa.keys = derive_ikev2_keys(
                        sa.negotiated_hash,
                        sa.negotiated_enc,
                        &sa.ni,
                        &nr,
                        &g_ir,
                        sa.spi_i,
                        sa.spi_r,
                    );

                    let mut spi_in_b = [0u8; 4];
                    let _ = random_bytes(&mut spi_in_b);
                    let spi_in = u32::from_be_bytes(spi_in_b);
                    sa.spi_in = spi_in;

                    let id_body = build_id_body(&peer.local_id);
                    let auth_sig = compute_ikev2_psk_auth(
                        sa.negotiated_hash,
                        &peer.psk,
                        &sa.init_pkt,
                        &nr,
                        &id_body,
                        &sa.keys.sk_pi,
                    );
                    let mut auth_body = Vec::with_capacity(4 + auth_sig.len());
                    auth_body.push(2);
                    auth_body.extend_from_slice(&[0u8; 3]);
                    auth_body.extend_from_slice(&auth_sig);

                    let esp_sa = build_ikev2_sa_body_multi(3, &spi_in_b, &peer.esp_proposals);
                    let tsi = build_ts_body_multi(&sa.locals());
                    let tsr = build_ts_body_multi(&sa.remotes());
                    if let Some(pkt) = build_sk_packet(
                        sa.spi_i,
                        sa.spi_r,
                        EXCH_IKE_AUTH,
                        FLAG_INITIATOR,
                        sa.msg_id_out,
                        sa.negotiated_enc,
                        sa.negotiated_hash,
                        &sa.keys.sk_ei,
                        &sa.keys.sk_ai,
                        &[
                            (PL_IDI, id_body),
                            (PL_AUTH, auth_body),
                            (PL_SA, esp_sa),
                            (PL_TSI, tsi),
                            (PL_TSR, tsr),
                        ],
                    ) {
                        send_ike(sock, is_natt, &pkt, src);
                        sa.msg_id_out += 1;
                    }
                } else if hdr.exchange_type == EXCH_IKE_AUTH {
                    // Read-only until the peer is authenticated, so the failure path is free to
                    // drop the half-open SA from `active`.
                    let Some(sa) = active.get(&peer.name) else {
                        continue;
                    };
                    if body.len() < 4 {
                        continue;
                    }
                    let inner_first = body[0];
                    let sk_body = &body[4..];
                    let mut aad = Vec::with_capacity(32);
                    aad.extend_from_slice(&raw[..32]);
                    let (sk_e, sk_a) = if (hdr.flags & FLAG_RESPONSE) != 0 {
                        (&sa.keys.sk_er, &sa.keys.sk_ar)
                    } else {
                        (&sa.keys.sk_ei, &sa.keys.sk_ai)
                    };
                    let Ok(pt) = decrypt_sk_payload(
                        sa.negotiated_enc,
                        sa.negotiated_hash,
                        sk_e,
                        sk_a,
                        &aad,
                        sk_body,
                    ) else {
                        continue;
                    };
                    let inner_pls = parse_payload_chain(inner_first, &pt);

                    // Authenticate the peer before anything derived from this exchange reaches
                    // the kernel.
                    let auth_result = verify_peer_auth(peer, sa, &inner_pls);
                    if let Err(why) = auth_result {
                        logger.log(
                            SyslogLevel::Warning,
                            "ipsec",
                            format!("rejected IKE_AUTH from {} ({}): {why}", peer.name, src),
                        );
                        active.remove(&peer.name);
                        continue;
                    }

                    let Some(sa) = active.get_mut(&peer.name) else {
                        continue;
                    };

                    // RFC 7296 §1.2: the initial IKE_AUTH CHILD_SA does not perform a separate
                    // Diffie-Hellman exchange (PFS DH applies to CREATE_CHILD_SA rekeys), so match
                    // encryption + integrity regardless of whether the peer included a DH transform.
                    let ike_auth_esp: Vec<(EncAlg, HashAlg, Option<u16>)> = peer
                        .esp_proposals
                        .iter()
                        .map(|&(e, h, _)| (e, h, None))
                        .collect();
                    let matched_esp = inner_pls
                        .iter()
                        .find(|(t, _)| *t == PL_SA)
                        .and_then(|(_, b)| select_matching_proposal(b, &ike_auth_esp));
                    let Some(matched_esp) = matched_esp else {
                        logger.log(
                            SyslogLevel::Warning,
                            "ipsec",
                            format!("no matching ESP proposal in IKE_AUTH from {}", peer.name),
                        );
                        continue;
                    };
                    let peer_spi = matched_esp
                        .spi
                        .get(..4)
                        .and_then(|s| s.try_into().ok())
                        .map(u32::from_be_bytes)
                        .unwrap_or(0);
                    if peer_spi == 0 {
                        continue;
                    }
                    sa.negotiated_esp_enc = matched_esp.enc;
                    sa.negotiated_esp_hash = matched_esp.hash;
                    sa.spi_out = peer_spi;
                    if sa.spi_in == 0 {
                        let mut b = [0u8; 4];
                        let _ = random_bytes(&mut b);
                        sa.spi_in = u32::from_be_bytes(b);
                    }
                    install_tunnel_xfrm_with_pfs(
                        peer,
                        sa.negotiated_esp_enc,
                        sa.negotiated_esp_hash,
                        sa.negotiated_hash,
                        &sa.tunnel_pairs(),
                        sa.spi_in,
                        sa.spi_out,
                        &sa.keys,
                        None,
                        &sa.ni,
                        &sa.nr,
                        sa.is_initiator,
                        encap,
                        &logger,
                    );
                    sa.established_at = Instant::now();
                    sa.child_established_at = Instant::now();
                    if is_natt {
                        sa.nat_t_port = Some(src.port());
                    }

                    // If we are the responder, send our IKE_AUTH response so the initiator
                    // receives our IDr, AUTH, selected ESP SA, and Traffic Selectors.
                    if (hdr.flags & FLAG_RESPONSE) == 0 {
                        let id_body = build_id_body(&peer.local_id);
                        let auth_sig = compute_ikev2_psk_auth(
                            sa.negotiated_hash,
                            &peer.psk,
                            &sa.init_pkt,
                            &sa.ni,
                            &id_body,
                            &sa.keys.sk_pr,
                        );
                        let mut auth_body = Vec::with_capacity(4 + auth_sig.len());
                        auth_body.push(2);
                        auth_body.extend_from_slice(&[0u8; 3]);
                        auth_body.extend_from_slice(&auth_sig);
                        let esp_sa = build_ikev2_sa_body(
                            3,
                            &sa.spi_in.to_be_bytes(),
                            sa.negotiated_esp_enc,
                            sa.negotiated_esp_hash,
                            matched_esp.dh_group,
                        );
                        let tsi = build_ts_body_multi(&sa.locals());
                        let tsr = build_ts_body_multi(&sa.remotes());
                        if let Some(pkt) = build_sk_packet(
                            sa.spi_i,
                            sa.spi_r,
                            EXCH_IKE_AUTH,
                            FLAG_RESPONSE,
                            hdr.message_id,
                            sa.negotiated_enc,
                            sa.negotiated_hash,
                            &sa.keys.sk_er,
                            &sa.keys.sk_ar,
                            &[
                                (PL_IDR, id_body),
                                (PL_AUTH, auth_body),
                                (PL_SA, esp_sa),
                                (PL_TSI, tsi),
                                (PL_TSR, tsr),
                            ],
                        ) {
                            send_ike(sock, is_natt, &pkt, src);
                        }
                    }

                    logger.log(
                        SyslogLevel::Notice,
                        "ipsec",
                        format!(
                            "IPsec IKEv2 SA established with {} ({} <-> {})",
                            peer.name, sa.local_prefix, sa.remote_prefix
                        ),
                    );
                } else if hdr.exchange_type == EXCH_CREATE_CHILD_SA {
                    let Some(sa) = active.get_mut(&peer.name) else {
                        continue;
                    };
                    if body.len() < 4 || hdr.next_payload != PL_SK {
                        continue;
                    }
                    let inner_first = body[0];
                    let sk_body = &body[4..];
                    let mut aad = Vec::with_capacity(32);
                    aad.extend_from_slice(&raw[..32]);
                    let (sk_e, sk_a) = if (hdr.flags & FLAG_INITIATOR) != 0 {
                        (&sa.keys.sk_ei, &sa.keys.sk_ai)
                    } else {
                        (&sa.keys.sk_er, &sa.keys.sk_ar)
                    };
                    let Ok(pt) = decrypt_sk_payload(
                        sa.negotiated_enc,
                        sa.negotiated_hash,
                        sk_e,
                        sk_a,
                        &aad,
                        sk_body,
                    ) else {
                        continue;
                    };
                    let inner_pls = parse_payload_chain(inner_first, &pt);
                    let peer_nonce = inner_pls
                        .iter()
                        .find(|(t, _)| *t == PL_NONCE)
                        .map(|(_, b)| b.clone());
                    let peer_ke = inner_pls
                        .iter()
                        .find(|(t, _)| *t == PL_KE)
                        .and_then(|(_, b)| b.get(4..))
                        .map(|s| s.to_vec());
                    let Some(sa_bytes) = inner_pls.iter().find(|(t, _)| *t == PL_SA).map(|(_, b)| b) else {
                        continue;
                    };

                    if (hdr.flags & FLAG_RESPONSE) == 0 {
                        // Responder: handle incoming CREATE_CHILD_SA request (ESP rekey or IKE_SA rekey).
                        let Some(ni_new) = peer_nonce else {
                            continue;
                        };
                        let mut nr_new = vec![0u8; 32];
                        if random_bytes(&mut nr_new).is_err() {
                            continue;
                        }
                        if let Some(matched_esp) =
                            select_matching_proposal(sa_bytes, &peer.esp_proposals)
                            && matched_esp.proto_id == 3
                        {
                            let old_in = sa.spi_in;
                            let old_out = sa.spi_out;
                            let peer_spi = matched_esp
                                .spi
                                .get(..4)
                                .and_then(|s| s.try_into().ok())
                                .map(u32::from_be_bytes)
                                .unwrap_or(0);
                            if peer_spi == 0 {
                                continue;
                            }
                            let mut new_spi_b = [0u8; 4];
                            if random_bytes(&mut new_spi_b).is_err() {
                                continue;
                            }
                            let new_spi_in = u32::from_be_bytes(new_spi_b);
                            let (g_ir_pfs, ke_resp) = if let Some(ref pke) = peer_ke {
                                let pfs_dg = matched_esp
                                    .dh_group
                                    .or(peer.esp_pfs_group)
                                    .unwrap_or(IMPLEMENTED_DH_GROUP);
                                let Ok(dh) = DhKeypair::generate(pfs_dg) else {
                                    continue;
                                };
                                let pub_bytes = dh.pub_bytes.clone();
                                let Ok(shared) = dh.agree(pke) else {
                                    continue;
                                };
                                let mut ke_body = Vec::with_capacity(4 + pub_bytes.len());
                                ke_body.extend_from_slice(&pfs_dg.to_be_bytes());
                                ke_body.extend_from_slice(&0u16.to_be_bytes());
                                ke_body.extend_from_slice(&pub_bytes);
                                (Some(shared), Some((pfs_dg, ke_body)))
                            } else {
                                (None, None)
                            };

                            sa.negotiated_esp_enc = matched_esp.enc;
                            sa.negotiated_esp_hash = matched_esp.hash;
                            sa.spi_in = new_spi_in;
                            sa.spi_out = peer_spi;
                            sa.child_established_at = Instant::now();
                            install_tunnel_xfrm_with_pfs(
                                peer,
                                sa.negotiated_esp_enc,
                                sa.negotiated_esp_hash,
                                sa.negotiated_hash,
                                &sa.tunnel_pairs(),
                                sa.spi_in,
                                sa.spi_out,
                                &sa.keys,
                                g_ir_pfs.as_deref(),
                                &ni_new,
                                &nr_new,
                                false,
                                encap,
                                &logger,
                            );
                            if old_in != 0 {
                                let _ = xfrm::delete_sa(peer.local_ip, old_in);
                            }
                            if old_out != 0 {
                                let _ = xfrm::delete_sa(peer.remote_ip, old_out);
                            }

                            let esp_sa = build_ikev2_sa_body(
                                3,
                                &new_spi_b,
                                matched_esp.enc,
                                matched_esp.hash,
                                ke_resp.as_ref().map(|(dg, _)| *dg),
                            );
                            let tsi = build_ts_body_multi(&sa.locals());
                            let tsr = build_ts_body_multi(&sa.remotes());
                            let mut resp_pls = vec![(PL_SA, esp_sa), (PL_NONCE, nr_new)];
                            if let Some((_, ke)) = ke_resp {
                                resp_pls.push((PL_KE, ke));
                            }
                            resp_pls.push((PL_TSI, tsi));
                            resp_pls.push((PL_TSR, tsr));

                            let resp_flags = if (hdr.flags & FLAG_INITIATOR) != 0 {
                                FLAG_RESPONSE
                            } else {
                                FLAG_INITIATOR | FLAG_RESPONSE
                            };
                            let (r_ske, r_ska) = if (hdr.flags & FLAG_INITIATOR) != 0 {
                                (&sa.keys.sk_er, &sa.keys.sk_ar)
                            } else {
                                (&sa.keys.sk_ei, &sa.keys.sk_ai)
                            };
                            if let Some(pkt) = build_sk_packet(
                                sa.spi_i,
                                sa.spi_r,
                                EXCH_CREATE_CHILD_SA,
                                resp_flags,
                                hdr.message_id,
                                sa.negotiated_enc,
                                sa.negotiated_hash,
                                r_ske,
                                r_ska,
                                &resp_pls,
                            ) {
                                send_ike(sock, is_natt, &pkt, src);
                            }
                            logger.log(
                                SyslogLevel::Notice,
                                "ipsec",
                                format!("rekeyed CHILD_SA (responder) for {} (pfs={})", peer.name, g_ir_pfs.is_some()),
                            );
                        } else if let Some(matched_ike) =
                            select_matching_proposal(sa_bytes, &peer.ike_proposals)
                            && matched_ike.proto_id == 1
                        {
                            let Ok(peer_spi_i): Result<[u8; 8], _> = matched_ike.spi.as_slice().try_into() else {
                                continue;
                            };
                            let Some(ref pke) = peer_ke else {
                                continue;
                            };
                            let ike_dg = matched_ike.dh_group.unwrap_or(peer.dh_group);
                            let Ok(dh) = DhKeypair::generate(ike_dg) else {
                                continue;
                            };
                            let pub_bytes = dh.pub_bytes.clone();
                            let Ok(g_ir_new) = dh.agree(pke) else {
                                continue;
                            };
                            let mut new_spi_r = [0u8; 8];
                            if random_bytes(&mut new_spi_r).is_err() {
                                continue;
                            }
                            let ike_sa = build_ikev2_sa_body(
                                1,
                                &new_spi_r,
                                matched_ike.enc,
                                matched_ike.hash,
                                matched_ike.dh_group,
                            );
                            let mut ke_body = Vec::with_capacity(4 + pub_bytes.len());
                            ke_body.extend_from_slice(&ike_dg.to_be_bytes());
                            ke_body.extend_from_slice(&0u16.to_be_bytes());
                            ke_body.extend_from_slice(&pub_bytes);

                            let resp_flags = if (hdr.flags & FLAG_INITIATOR) != 0 {
                                FLAG_RESPONSE
                            } else {
                                FLAG_INITIATOR | FLAG_RESPONSE
                            };
                            let (r_ske, r_ska) = if (hdr.flags & FLAG_INITIATOR) != 0 {
                                (&sa.keys.sk_er, &sa.keys.sk_ar)
                            } else {
                                (&sa.keys.sk_ei, &sa.keys.sk_ai)
                            };
                            if let Some(pkt) = build_sk_packet(
                                sa.spi_i,
                                sa.spi_r,
                                EXCH_CREATE_CHILD_SA,
                                resp_flags,
                                hdr.message_id,
                                sa.negotiated_enc,
                                sa.negotiated_hash,
                                r_ske,
                                r_ska,
                                &[(PL_SA, ike_sa), (PL_NONCE, nr_new.clone()), (PL_KE, ke_body)],
                            ) {
                                send_ike(sock, is_natt, &pkt, src);
                            }
                            let new_keys = derive_rekeyed_ikev2_keys(
                                sa.negotiated_hash,
                                matched_ike.hash,
                                matched_ike.enc,
                                &sa.keys.sk_d,
                                &g_ir_new,
                                &ni_new,
                                &nr_new,
                                peer_spi_i,
                                new_spi_r,
                            );
                            sa.spi_i = peer_spi_i;
                            sa.spi_r = new_spi_r;
                            sa.keys = new_keys;
                            sa.negotiated_enc = matched_ike.enc;
                            sa.negotiated_hash = matched_ike.hash;
                            sa.is_initiator = false;
                            sa.msg_id_out = 0;
                            sa.established_at = Instant::now();
                            logger.log(
                                SyslogLevel::Notice,
                                "ipsec",
                                format!("rekeyed IKE_SA (responder) for {}", peer.name),
                            );
                        }
                    } else if let Some(nr_new) = peer_nonce {
                        // Initiator: handle CREATE_CHILD_SA response.
                        if sa.child_rekey_msg_id == Some(hdr.message_id)
                            && let Some(matched_esp) =
                                select_matching_proposal(sa_bytes, &peer.esp_proposals)
                            && matched_esp.proto_id == 3
                        {
                            let peer_spi_out = matched_esp
                                .spi
                                .get(..4)
                                .and_then(|s| s.try_into().ok())
                                .map(u32::from_be_bytes)
                                .unwrap_or(0);
                            if peer_spi_out != 0 {
                                let g_ir_pfs = match (sa.child_rekey_dh.take(), peer_ke.as_deref()) {
                                    (Some(dh), Some(pke)) => dh.agree(pke).ok(),
                                    _ => None,
                                };
                                let old_in = sa.spi_in;
                                let old_out = sa.spi_out;
                                sa.negotiated_esp_enc = matched_esp.enc;
                                sa.negotiated_esp_hash = matched_esp.hash;
                                sa.spi_in = sa.child_rekey_spi_in;
                                sa.spi_out = peer_spi_out;
                                sa.child_established_at = Instant::now();
                                sa.child_rekey_msg_id = None;
                                install_tunnel_xfrm_with_pfs(
                                    peer,
                                    sa.negotiated_esp_enc,
                                    sa.negotiated_esp_hash,
                                    sa.negotiated_hash,
                                    &sa.tunnel_pairs(),
                                    sa.spi_in,
                                    sa.spi_out,
                                    &sa.keys,
                                    g_ir_pfs.as_deref(),
                                    &sa.child_rekey_ni,
                                    &nr_new,
                                    true,
                                    encap,
                                    &logger,
                                );
                                if old_in != 0 {
                                    let _ = xfrm::delete_sa(peer.local_ip, old_in);
                                }
                                if old_out != 0 {
                                    let _ = xfrm::delete_sa(peer.remote_ip, old_out);
                                }
                                logger.log(
                                    SyslogLevel::Notice,
                                    "ipsec",
                                    format!("rekeyed CHILD_SA (initiator) for {} (pfs={})", peer.name, g_ir_pfs.is_some()),
                                );
                            }
                        } else if sa.ike_rekey_msg_id == Some(hdr.message_id)
                            && let Some(matched_ike) =
                                select_matching_proposal(sa_bytes, &peer.ike_proposals)
                            && matched_ike.proto_id == 1
                            && let (Some(dh), Some(pke)) = (sa.ike_rekey_dh.take(), peer_ke.as_deref())
                            && let Ok(g_ir_new) = dh.agree(pke)
                            && let Ok(new_spi_r) = matched_ike.spi.as_slice().try_into()
                        {
                            let new_keys = derive_rekeyed_ikev2_keys(
                                sa.negotiated_hash,
                                matched_ike.hash,
                                matched_ike.enc,
                                &sa.keys.sk_d,
                                &g_ir_new,
                                &sa.ike_rekey_ni,
                                &nr_new,
                                sa.ike_rekey_spi_i,
                                new_spi_r,
                            );
                            sa.spi_i = sa.ike_rekey_spi_i;
                            sa.spi_r = new_spi_r;
                            sa.keys = new_keys;
                            sa.negotiated_enc = matched_ike.enc;
                            sa.negotiated_hash = matched_ike.hash;
                            sa.is_initiator = true;
                            sa.msg_id_out = 0;
                            sa.ike_rekey_msg_id = None;
                            sa.established_at = Instant::now();
                            logger.log(
                                SyslogLevel::Notice,
                                "ipsec",
                                format!("rekeyed IKE_SA (initiator) for {}", peer.name),
                            );
                        }
                    }
                } else if hdr.exchange_type == EXCH_INFORMATIONAL && (hdr.flags & FLAG_RESPONSE) == 0 {
                    // Reply to DPD / INFORMATIONAL liveness checks (encrypted SK when SA exists).
                    if hdr.next_payload == PL_SK
                        && let Some(sa) = active.get(&peer.name)
                    {
                        let resp_flags = if (hdr.flags & FLAG_INITIATOR) != 0 {
                            FLAG_RESPONSE
                        } else {
                            FLAG_INITIATOR | FLAG_RESPONSE
                        };
                        let (r_ske, r_ska) = if (hdr.flags & FLAG_INITIATOR) != 0 {
                            (&sa.keys.sk_er, &sa.keys.sk_ar)
                        } else {
                            (&sa.keys.sk_ei, &sa.keys.sk_ai)
                        };
                        if let Some(pkt) = build_sk_packet(
                            sa.spi_i,
                            sa.spi_r,
                            EXCH_INFORMATIONAL,
                            resp_flags,
                            hdr.message_id,
                            sa.negotiated_enc,
                            sa.negotiated_hash,
                            r_ske,
                            r_ska,
                            &[],
                        ) {
                            send_ike(sock, is_natt, &pkt, src);
                        }
                    } else {
                        let resp_hdr = IkeHeader {
                            spi_i: hdr.spi_i,
                            spi_r: hdr.spi_r,
                            next_payload: PL_NONE,
                            version: 0x20,
                            exchange_type: EXCH_INFORMATIONAL,
                            flags: FLAG_RESPONSE,
                            message_id: hdr.message_id,
                            length: 28,
                        };
                        send_ike(sock, is_natt, &resp_hdr.encode(), src);
                    }
                }
            }
        }

        // Refresh live status snapshot
        let sas = xfrm::dump_sas().unwrap_or_default();
        let mut rows = Vec::new();
        for p in &peers {
            let sa_opt = active.get(&p.name);
            let (state, spi_in, spi_out, uptime_secs, lp, rp) = match sa_opt {
                Some(sa) if sa.spi_in != 0 && sa.spi_out != 0 => (
                    "up".to_string(),
                    Some(sa.spi_in),
                    Some(sa.spi_out),
                    sa.established_at.elapsed().as_secs(),
                    sa.local_prefix.clone(),
                    sa.remote_prefix.clone(),
                ),
                Some(sa) => (
                    "connecting".to_string(),
                    None,
                    None,
                    0,
                    sa.local_prefix.clone(),
                    sa.remote_prefix.clone(),
                ),
                None => {
                    let (l, r) = p
                        .tunnels
                        .first()
                        .map(|(_, l, r)| (l.clone(), r.clone()))
                        .unwrap_or_default();
                    ("down".to_string(), None, None, 0, l, r)
                }
            };
            let bytes_in = spi_in
                .and_then(|s| sas.iter().find(|k| k.spi == s).map(|k| k.bytes))
                .unwrap_or(0);
            let bytes_out = spi_out
                .and_then(|s| sas.iter().find(|k| k.spi == s).map(|k| k.bytes))
                .unwrap_or(0);
            rows.push(IpsecTunnelStatus {
                peer: p.name.clone(),
                local_address: p.local_ip.to_string(),
                ike_version: p.ike_version.as_str().to_string(),
                state,
                local_prefix: lp,
                remote_prefix: rp,
                spi_in,
                spi_out,
                bytes_in,
                bytes_out,
                uptime_secs,
            });
        }
        status.set_entries(rows);

        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Format `show vpn ipsec sa` or `show vpn ipsec status` output.
pub fn format_ipsec_status(config: &Config, status: &IpsecStatus) -> String {
    if config.vpn.ipsec.site_to_site.peer.is_empty() {
        return "No IPsec site-to-site peers configured.\n".to_string();
    }
    let rows = status.snapshot();
    if rows.is_empty() {
        return "IPsec daemon has no active peers.\n".to_string();
    }
    let mut out = String::new();
    writeln!(
        out,
        "{:<16} {:<6} {:<11} {:<18} {:<18} {:<10} {:<10} {:>10} {:>10} {:>8}",
        "Peer", "IKE", "State", "Local Subnet", "Remote Subnet", "SPI In", "SPI Out", "Bytes In", "Bytes Out", "Uptime"
    )
    .ok();
    for r in rows {
        let sin = r
            .spi_in
            .map(|s| format!("{s:08x}"))
            .unwrap_or_else(|| "-".into());
        let sout = r
            .spi_out
            .map(|s| format!("{s:08x}"))
            .unwrap_or_else(|| "-".into());
        writeln!(
            out,
            "{:<16} {:<6} {:<11} {:<18} {:<18} {:<10} {:<10} {:>10} {:>10} {:>7}s",
            r.peer,
            r.ike_version,
            r.state,
            r.local_prefix,
            r.remote_prefix,
            sin,
            sout,
            r.bytes_in,
            r.bytes_out,
            r.uptime_secs
        )
        .ok();
    }
    match xfrm::dump_sas() {
        Ok(ksas) => {
            writeln!(out, "\nKernel XFRM SAs ({}):", ksas.len()).ok();
            for sa in ksas {
                writeln!(
                    out,
                    "  {} -> {}  spi={:08x} reqid={} pkts={} bytes={}",
                    sa.src, sa.dst, sa.spi, sa.reqid, sa.packets, sa.bytes
                )
                .ok();
            }
        }
        Err(e) => {
            writeln!(out, "\nKernel XFRM SAs: error: {e}").ok();
        }
    }
    match xfrm::dump_policies() {
        Ok(kpols) => {
            writeln!(out, "\nKernel XFRM Policies ({}):", kpols.len()).ok();
            for p in kpols {
                let dir = match p.dir {
                    XFRM_POLICY_IN => "IN ",
                    XFRM_POLICY_OUT => "OUT",
                    XFRM_POLICY_FWD => "FWD",
                    _ => "???",
                };
                writeln!(
                    out,
                    "  {}  {}/{} -> {}/{}  prio={}",
                    dir, p.src, p.src_prefix, p.dst, p.dst_prefix, p.priority
                )
                .ok();
            }
        }
        Err(e) => {
            writeln!(out, "\nKernel XFRM Policies: error: {e}").ok();
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ipsec_crypto::DhP256Keypair;

    #[test]
    fn ikev2_header_payload_and_sk_encryption_roundtrip() {
        let spi_i = [1, 2, 3, 4, 5, 6, 7, 8];
        let spi_r = [9, 10, 11, 12, 13, 14, 15, 16];
        let hdr = IkeHeader {
            spi_i,
            spi_r,
            next_payload: PL_SA,
            version: 0x20,
            exchange_type: EXCH_IKE_SA_INIT,
            flags: FLAG_INITIATOR,
            message_id: 0,
            length: 64,
        };
        assert_eq!(IkeHeader::decode(&hdr.encode()), Some(hdr));

        let dh_i = DhP256Keypair::generate().unwrap();
        let dh_r = DhP256Keypair::generate().unwrap();
        let pub_i = dh_i.pub_bytes.clone();
        let pub_r = dh_r.pub_bytes.clone();
        let shared_i = dh_i.agree(&pub_r).unwrap();
        let shared_r = dh_r.agree(&pub_i).unwrap();
        assert_eq!(shared_i, shared_r);

        let keys = derive_ikev2_keys(
            HashAlg::Sha256,
            EncAlg::Aes256Cbc,
            b"nonce-i-12345678",
            b"nonce-r-87654321",
            &shared_i,
            spi_i,
            spi_r,
        );
        let id = build_id_body("192.0.2.1");
        let auth = compute_ikev2_psk_auth(
            HashAlg::Sha256,
            b"supersecret",
            b"init-pkt",
            b"nonce-r-87654321",
            &id,
            &keys.sk_pi,
        );
        assert_eq!(auth.len(), 32);

        let (first, body) = encode_payload_chain(&[(PL_IDI, id.clone()), (PL_AUTH, auth.clone())]);
        assert_eq!(first, PL_IDI);
        let aad = [0xaa; 32];
        let sk = encrypt_sk_payload(
            EncAlg::Aes256Cbc,
            HashAlg::Sha256,
            &keys.sk_ei,
            &keys.sk_ai,
            &aad,
            &body,
        )
        .unwrap();
        let dec = decrypt_sk_payload(
            EncAlg::Aes256Cbc,
            HashAlg::Sha256,
            &keys.sk_ei,
            &keys.sk_ai,
            &aad,
            &sk,
        )
        .unwrap();
        let parsed = parse_payload_chain(first, &dec);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0], (PL_IDI, id));
        assert_eq!(parsed[1], (PL_AUTH, auth));
    }

    /// A peer entry with every field a responder needs and nothing else configured.
    fn test_peer(psk: &[u8], remote_id: Option<&str>) -> ResolvedPeer {
        ResolvedPeer {
            name: "203.0.113.7".into(),
            remote_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
            local_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
            ike_version: IkeVersion::Ikev2,
            enc: EncAlg::Aes256Cbc,
            hash: HashAlg::Sha256,
            dh_group: IMPLEMENTED_DH_GROUP,
            ike_lifetime: 28800,
            ike_proposals: vec![(EncAlg::Aes256Cbc, HashAlg::Sha256, Some(IMPLEMENTED_DH_GROUP))],
            esp_enc: EncAlg::Aes256Cbc,
            esp_hash: HashAlg::Sha256,
            esp_lifetime: 3600,
            esp_pfs_group: None,
            esp_proposals: vec![(EncAlg::Aes256Cbc, HashAlg::Sha256, None)],
            psk: psk.to_vec(),
            local_id: "198.51.100.1".into(),
            remote_id: remote_id.map(str::to_owned),
            initiate: false,
            reqid: 1,
            vti_mark: None,
            tunnels: Vec::new(),
        }
    }

    /// A half-open responder SA, as it stands when the peer's IKE_AUTH arrives.
    fn responder_sa() -> ActiveSa {
        let dh_i = DhP256Keypair::generate().unwrap();
        let dh_r = DhP256Keypair::generate().unwrap();
        let shared = dh_r.agree(&dh_i.pub_bytes).unwrap();
        let ni = b"nonce-i-12345678".to_vec();
        let nr = b"nonce-r-87654321".to_vec();
        let spi_i = [1u8; 8];
        let spi_r = [2u8; 8];
        let keys = derive_ikev2_keys(
            HashAlg::Sha256,
            EncAlg::Aes256Cbc,
            &ni,
            &nr,
            &shared,
            spi_i,
            spi_r,
        );
        ActiveSa {
            spi_i,
            spi_r,
            keys,
            msg_id_out: 0,
            established_at: Instant::now(),
            child_established_at: Instant::now(),
            spi_in: 0x1000,
            spi_out: 0x2000,
            nat_t_port: None,
            local_prefix: "10.0.0.0/24".into(),
            remote_prefix: "10.0.1.0/24".into(),
            tunnels: vec![
                ("10.0.0.0/24".into(), "10.0.1.0/24".into()),
                ("10.0.2.0/24".into(), "10.0.3.0/24".into()),
            ],
            init_pkt: b"our-sa-init".to_vec(),
            peer_init_pkt: b"their-sa-init".to_vec(),
            ni,
            nr,
            // `agree` consumes the keypair, so a responder that has completed the exchange has
            // no keypair left to hold -- the same `None` the real responder path stores.
            dh: None,
            is_initiator: false,
            negotiated_enc: EncAlg::Aes256Cbc,
            negotiated_hash: HashAlg::Sha256,
            negotiated_esp_enc: EncAlg::Aes256Cbc,
            negotiated_esp_hash: HashAlg::Sha256,
            child_rekey_dh: None,
            child_rekey_ni: Vec::new(),
            child_rekey_spi_in: 0,
            child_rekey_msg_id: None,
            ike_rekey_dh: None,
            ike_rekey_ni: Vec::new(),
            ike_rekey_spi_i: [0u8; 8],
            ike_rekey_msg_id: None,
        }
    }

    /// Build the payload list an initiator sends in IKE_AUTH, signing with `psk`.
    fn initiator_auth_payloads(sa: &ActiveSa, psk: &[u8], id: &str) -> Vec<(u8, Vec<u8>)> {
        let id_body = build_id_body(id);
        let sig = compute_ikev2_psk_auth(
            HashAlg::Sha256,
            psk,
            &sa.peer_init_pkt,
            &sa.nr,
            &id_body,
            &sa.keys.sk_pi,
        );
        let mut auth_body = Vec::with_capacity(4 + sig.len());
        auth_body.push(2); // Shared Key Message Integrity Code
        auth_body.extend_from_slice(&[0u8; 3]);
        auth_body.extend_from_slice(&sig);
        vec![(PL_IDI, id_body), (PL_AUTH, auth_body)]
    }

    #[test]
    fn peer_auth_accepts_a_correctly_signed_psk() {
        let sa = responder_sa();
        let peer = test_peer(b"correct horse battery staple", None);
        let pls = initiator_auth_payloads(&sa, &peer.psk, "203.0.113.7");
        assert_eq!(verify_peer_auth(&peer, &sa, &pls), Ok(()));
    }

    #[test]
    fn peer_auth_rejects_a_peer_that_does_not_know_the_psk() {
        // The whole point of the check: decrypting the SK payload only proves the sender
        // completed the Diffie-Hellman exchange, which anyone reachable on 500/udp can do.
        let sa = responder_sa();
        let peer = test_peer(b"correct horse battery staple", None);
        let pls = initiator_auth_payloads(&sa, b"wrong-secret", "203.0.113.7");
        assert!(verify_peer_auth(&peer, &sa, &pls).is_err());
    }

    #[test]
    fn peer_auth_rejects_an_identity_that_is_not_the_configured_remote_id() {
        let sa = responder_sa();
        let peer = test_peer(b"correct horse battery staple", Some("203.0.113.7"));
        let pls = initiator_auth_payloads(&sa, &peer.psk, "203.0.113.250");
        let err = verify_peer_auth(&peer, &sa, &pls).unwrap_err();
        assert!(err.contains("remote-id"), "unexpected error: {err}");
    }

    /// Every tunnel of a peer has to reach the wire. The TS payload used to be built from a
    /// single prefix, so `tunnel 2` and beyond were accepted, rendered, listed by
    /// `show vpn ipsec` -- and never negotiated or installed.
    #[test]
    fn every_configured_tunnel_reaches_the_traffic_selectors() {
        let sa = responder_sa();
        assert_eq!(sa.locals(), vec!["10.0.0.0/24", "10.0.2.0/24"]);
        assert_eq!(sa.remotes(), vec!["10.0.1.0/24", "10.0.3.0/24"]);
        assert_eq!(sa.tunnel_pairs().len(), 2);

        let tsi = build_ts_body_multi(&sa.locals());
        assert_eq!(tsi[0], 2, "the TS payload must declare two selectors");
        // 4-byte payload header, then one 16-byte IPv4 selector per tunnel.
        assert_eq!(tsi.len(), 4 + 2 * 16);
        // Second selector starts at 10.0.2.0 and ends at 10.0.2.255.
        assert_eq!(&tsi[28..32], &[10, 0, 2, 0]);
        assert_eq!(&tsi[32..36], &[10, 0, 2, 255]);

        // One selector still encodes exactly as the single-prefix builder did, so an existing
        // peer sees no change on the wire.
        let one = vec!["10.0.0.0/24".to_string()];
        assert_eq!(
            build_ts_body_multi(&one),
            build_ts_body("10.0.0.0/24").expect("valid cidr")
        );
    }

    /// An SA built before any tunnel resolved still has to propose something coherent rather
    /// than an empty selector list, which a peer would reject outright.
    #[test]
    fn an_sa_with_no_tunnels_falls_back_to_its_scalar_pair() {
        let mut sa = responder_sa();
        sa.tunnels.clear();
        assert_eq!(sa.locals(), vec!["10.0.0.0/24"]);
        assert_eq!(sa.remotes(), vec!["10.0.1.0/24"]);
        assert_eq!(
            sa.tunnel_pairs(),
            vec![("10.0.0.0/24".to_string(), "10.0.1.0/24".to_string())]
        );
    }

    #[test]
    fn peer_auth_accepts_the_configured_remote_id() {
        let sa = responder_sa();
        let peer = test_peer(b"correct horse battery staple", Some("203.0.113.7"));
        let pls = initiator_auth_payloads(&sa, &peer.psk, "203.0.113.7");
        assert_eq!(verify_peer_auth(&peer, &sa, &pls), Ok(()));
    }

    #[test]
    fn peer_auth_rejects_a_message_with_no_auth_payload() {
        let sa = responder_sa();
        let peer = test_peer(b"correct horse battery staple", None);
        let pls = vec![(PL_IDI, build_id_body("203.0.113.7"))];
        assert!(verify_peer_auth(&peer, &sa, &pls).is_err());
    }

    #[test]
    fn constant_time_eq_agrees_with_slice_equality() {
        assert!(constant_time_eq(b"abcd", b"abcd"));
        assert!(!constant_time_eq(b"abcd", b"abce"));
        assert!(!constant_time_eq(b"abcd", b"abc"));
        assert!(constant_time_eq(b"", b""));
    }

    #[test]
    fn ike_sa_proposal_carries_the_group_the_key_exchange_performs() {
        // The SA body used to hardcode group 19 while the configured `dh-group` went unread.
        // Both now come from the same constant, so a future group has one place to change.
        let body = build_ikev2_sa_body(
            1,
            &[],
            EncAlg::Aes256Cbc,
            HashAlg::Sha256,
            Some(IMPLEMENTED_DH_GROUP),
        );
        // Transform type 4 (D-H), one reserved byte, then the group id as a big-endian u16.
        let needle = [
            4u8,
            0,
            (IMPLEMENTED_DH_GROUP >> 8) as u8,
            IMPLEMENTED_DH_GROUP as u8,
        ];
        assert!(
            body.windows(needle.len()).any(|w| w == needle),
            "SA body does not propose group {IMPLEMENTED_DH_GROUP}"
        );
    }

    #[test]
    fn multi_proposal_negotiation_picks_first_matching_proposal() {
        let spi = [0x11, 0x22, 0x33, 0x44];
        let sa_body = build_ikev2_sa_body_multi(
            3,
            &spi,
            &[
                (EncAlg::Aes128Cbc, HashAlg::Sha1, Some(19)),
                (EncAlg::Aes256Gcm16, HashAlg::Sha256, Some(19)),
            ],
        );
        let matched = select_matching_proposal(
            &sa_body,
            &[(EncAlg::Aes256Gcm16, HashAlg::Sha256, Some(19))],
        )
        .expect("second proposal should match");
        assert_eq!(matched.proposal_num, 2);
        assert_eq!(matched.enc, EncAlg::Aes256Gcm16);
        assert_eq!(matched.dh_group, Some(19));
        assert_eq!(matched.spi, spi);
    }

    #[test]
    fn create_child_sa_pfs_and_ike_rekey_keymat_differ_from_non_pfs() {
        let dh_a = DhP256Keypair::generate().unwrap();
        let dh_b = DhP256Keypair::generate().unwrap();
        let g_ir = dh_a.agree(&dh_b.pub_bytes).unwrap();
        let sk_d = vec![0x42u8; 32];
        let ni = b"new-nonce-i-1234";
        let nr = b"new-nonce-r-5678";

        let no_pfs = derive_child_sa_keys_pfs(
            HashAlg::Sha256,
            EncAlg::Aes256Cbc,
            HashAlg::Sha256,
            &sk_d,
            None,
            ni,
            nr,
        );
        let with_pfs = derive_child_sa_keys_pfs(
            HashAlg::Sha256,
            EncAlg::Aes256Cbc,
            HashAlg::Sha256,
            &sk_d,
            Some(&g_ir),
            ni,
            nr,
        );
        assert_ne!(no_pfs, with_pfs);

        // Verify mismatched IKE/ESP hashes derive the ESP hash's auth key length (SHA-1 = 20B).
        let (ei_m, ai_m, er_m, ar_m) = derive_child_sa_keys_pfs(
            HashAlg::Sha256,
            EncAlg::Aes256Cbc,
            HashAlg::Sha1,
            &sk_d,
            None,
            ni,
            nr,
        );
        assert_eq!(ei_m.len(), 32);
        assert_eq!(ai_m.len(), 20);
        assert_eq!(er_m.len(), 32);
        assert_eq!(ar_m.len(), 20);

        let rekeyed = derive_rekeyed_ikev2_keys(
            HashAlg::Sha256,
            HashAlg::Sha256,
            EncAlg::Aes256Cbc,
            &sk_d,
            &g_ir,
            ni,
            nr,
            [9u8; 8],
            [8u8; 8],
        );
        assert_eq!(rekeyed.sk_d.len(), 32);
        assert_ne!(rekeyed.sk_d, sk_d);
    }

    #[test]
    fn dh20_ecp384_and_dh31_x25519_key_agreement_succeed() {
        for (group, expected_pub_len, expected_secret_len) in [(19u16, 64usize, 32usize), (20, 96, 48), (31, 32, 32)] {
            let a = DhKeypair::generate(group).unwrap();
            let b = DhKeypair::generate(group).unwrap();
            assert_eq!(a.pub_bytes.len(), expected_pub_len);
            assert_eq!(b.pub_bytes.len(), expected_pub_len);
            let a_pub = a.pub_bytes.clone();
            let b_pub = b.pub_bytes.clone();
            let sa = a.agree(&b_pub).unwrap();
            let sb = b.agree(&a_pub).unwrap();
            assert_eq!(sa, sb);
            assert_eq!(sa.len(), expected_secret_len);
        }
        assert!(DhKeypair::generate(14).is_err());
    }
}
