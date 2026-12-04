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
    DhP256Keypair, EncAlg, HashAlg, Ikev2Keys, compute_ikev2_psk_auth, decrypt_sk_payload,
    derive_child_sa_keys, derive_ikev2_keys, encrypt_sk_payload, random_bytes,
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

/// Build an IKEv2 SA payload body for either IKE (proto=1) or ESP (proto=3).
pub fn build_ikev2_sa_body(
    proto_id: u8,
    spi: &[u8],
    enc: EncAlg,
    hash: HashAlg,
    dh_group: Option<u16>,
) -> Vec<u8> {
    let mut transforms = Vec::new();
    let enc_id: u16 = match enc {
        EncAlg::Aes128Cbc | EncAlg::Aes256Cbc => 12, // ENCR_AES_CBC
        EncAlg::Aes256Gcm16 => 20,                   // ENCR_AES_GCM_16
    };
    let key_bits: u16 = match enc {
        EncAlg::Aes128Cbc => 128,
        EncAlg::Aes256Cbc | EncAlg::Aes256Gcm16 => 256,
    };
    // Transform Type 1 (ENCR) with Key Length attribute (TV 0x800e)
    transforms.push((1u8, enc_id, Some(key_bits)));
    if !enc.is_aead() {
        let integ_id: u16 = match hash {
            HashAlg::Sha1 => 2,    // AUTH_HMAC_SHA1_96
            HashAlg::Sha256 => 12, // AUTH_HMAC_SHA2_256_128
            HashAlg::Sha512 => 14, // AUTH_HMAC_SHA2_512_256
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
        transforms.push((5u8, 0, None)); // ESN = No ESN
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
    let mut prop = Vec::with_capacity(prop_len as usize);
    prop.push(0); // last proposal
    prop.push(0);
    prop.extend_from_slice(&prop_len.to_be_bytes());
    prop.push(1); // proposal #1
    prop.push(proto_id);
    prop.push(spi.len() as u8);
    prop.push(transforms.len() as u8);
    prop.extend_from_slice(spi);
    prop.extend_from_slice(&tbytes);
    prop
}

/// Build IKEv2 Traffic Selector payload body (`TSi` or `TSr`) for a single CIDR.
pub fn build_ts_body(cidr: &str) -> Option<Vec<u8>> {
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
    let mut out = Vec::with_capacity(4 + ts_len as usize);
    out.push(1); // 1 TS
    out.extend_from_slice(&[0u8; 3]);
    out.push(ts_type);
    out.push(0); // IP protocol = any
    out.extend_from_slice(&ts_len.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // start port
    out.extend_from_slice(&u16::MAX.to_be_bytes()); // end port
    out.extend_from_slice(&start);
    out.extend_from_slice(&end);
    Some(out)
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
    /// Diffie-Hellman group proposed for the IKE SA.
    ///
    /// The key exchange itself only performs group 19 (ECP-256), and `Config::validate` refuses
    /// any other value, so this is carried through rather than hardcoded only so that the
    /// transform we put on the wire and the key exchange we actually run cannot drift apart
    /// again — proposing 14 while computing P-256 is what the old hardcoded `Some(19)` hid.
    dh_group: u16,
    esp_enc: EncAlg,
    esp_hash: HashAlg,
    esp_lifetime: u64,
    psk: Vec<u8>,
    local_id: String,
    /// Configured `authentication remote-id`, if any. When set, the peer's ID payload must match
    /// it exactly in addition to proving knowledge of the PSK.
    remote_id: Option<String>,
    initiate: bool,
    tunnels: Vec<(u16, String, String)>,
}

struct ActiveSa {
    spi_i: [u8; 8],
    spi_r: [u8; 8],
    keys: Ikev2Keys,
    msg_id_out: u32,
    established_at: Instant,
    spi_in: u32,
    spi_out: u32,
    local_prefix: String,
    remote_prefix: String,
    /// Our own IKE_SA_INIT message, verbatim. RFC 7296 calls this RealMessage1 for the initiator
    /// and RealMessage2 for the responder; it is the first half of what our AUTH payload signs.
    init_pkt: Vec<u8>,
    /// The peer's IKE_SA_INIT message, verbatim — the first half of what *their* AUTH payload
    /// signs, and so required to verify it.
    peer_init_pkt: Vec<u8>,
    ni: Vec<u8>,
    nr: Vec<u8>,
    dh: Option<DhP256Keypair>,
    is_initiator: bool,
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
        peer.hash,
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
        let ike_prop = ike_grp.and_then(|g| g.proposal.values().next());
        let enc = ike_prop
            .map(|p| EncAlg::from_name(&p.encryption))
            .unwrap_or(EncAlg::Aes256Cbc);
        let hash = ike_prop
            .map(|p| HashAlg::from_name(&p.hash))
            .unwrap_or(HashAlg::Sha256);
        // The key exchange computes ECP-256 and nothing else, so the configured group is clamped
        // rather than proposed verbatim: advertising 14 while the wire carries a P-256 key is
        // exactly the mismatch the old hardcoded `Some(19)` hid. `Config::validate` refuses any
        // group but 19, so a value needing the clamp can only come from a hand-edited file.
        let dh_group = IMPLEMENTED_DH_GROUP;

        let esp_grp = pcfg
            .default_esp_group
            .as_deref()
            .and_then(|g| config.vpn.ipsec.esp_group.get(g));
        let esp_prop = esp_grp.and_then(|g| g.proposal.values().next());
        let esp_enc = esp_prop
            .map(|p| EncAlg::from_name(&p.encryption))
            .unwrap_or(EncAlg::Aes256Cbc);
        let esp_hash = esp_prop
            .map(|p| HashAlg::from_name(&p.hash))
            .unwrap_or(HashAlg::Sha256);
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
        let mut tunnels = Vec::new();
        for (&tid, tun) in &pcfg.tunnel {
            if tun.disable {
                continue;
            }
            if let (Some(lp), Some(rp)) = (&tun.local_prefix, &tun.remote_prefix) {
                tunnels.push((tid, lp.clone(), rp.clone()));
            }
        }
        out.push(ResolvedPeer {
            name: name.clone(),
            remote_ip,
            local_ip,
            ike_version,
            enc,
            hash,
            dh_group,
            esp_enc,
            esp_hash,
            esp_lifetime,
            psk,
            local_id,
            remote_id,
            initiate: pcfg.connection_type == IpsecConnectionType::Initiate,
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

fn install_tunnel_xfrm(
    peer: &ResolvedPeer,
    local_pfx: &str,
    remote_pfx: &str,
    spi_in: u32,
    spi_out: u32,
    keys: &Ikev2Keys,
    ni: &[u8],
    nr: &[u8],
    is_initiator: bool,
    encap_ports: Option<(u16, u16)>,
    logger: &LogRingBuffer,
) {
    let Some((lnet, lplen)) = parse_cidr(local_pfx) else {
        return;
    };
    let Some((rnet, rplen)) = parse_cidr(remote_pfx) else {
        return;
    };
    let (ei, ai, er, ar) = derive_child_sa_keys(peer.hash, peer.esp_enc, &keys.sk_d, ni, nr);
    let (out_ek, out_ak, in_ek, in_ak) = if is_initiator {
        (ei, ai, er, ar)
    } else {
        (er, ar, ei, ai)
    };
    let auth_name = match peer.esp_hash {
        HashAlg::Sha1 => ("hmac(sha1)", 96),
        HashAlg::Sha256 => ("hmac(sha256)", 128),
        HashAlg::Sha512 => ("hmac(sha512)", 256),
    };
    let make_cipher = |k: Vec<u8>| match peer.esp_enc {
        EncAlg::Aes256Gcm16 => XfrmCipher::AesGcm16 { key_with_salt: k },
        _ => XfrmCipher::AesCbc { key: k },
    };
    let make_auth = |k: Vec<u8>| {
        if peer.esp_enc.is_aead() {
            None
        } else {
            Some(XfrmAuth {
                kernel_name: auth_name.0,
                key: k,
                trunc_bits: auth_name.1,
            })
        }
    };

    let reqid = 1u32;
    let out_sa = XfrmSaSpec {
        src: peer.local_ip,
        dst: peer.remote_ip,
        spi: spi_out,
        reqid,
        cipher: make_cipher(out_ek),
        auth: make_auth(out_ak),
        encap_ports,
        lifetime_secs: peer.esp_lifetime,
    };
    let in_sa = XfrmSaSpec {
        src: peer.remote_ip,
        dst: peer.local_ip,
        spi: spi_in,
        reqid,
        cipher: make_cipher(in_ek),
        auth: make_auth(in_ak),
        encap_ports,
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
        };
        if let Err(e) = xfrm::upsert_policy(&pol) {
            logger.log(
                SyslogLevel::Warning,
                "ipsec",
                format!("XFRM policy install failed for {}: {e}", peer.name),
            );
        }
    }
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
    }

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
                if !p.initiate || active.contains_key(&p.name) {
                    continue;
                }
                let Ok(dh) = DhP256Keypair::generate() else {
                    continue;
                };
                let mut spi_i = [0u8; 8];
                let mut ni = vec![0u8; 32];
                if random_bytes(&mut spi_i).is_err() || random_bytes(&mut ni).is_err() {
                    continue;
                }
                let sa_body = build_ikev2_sa_body(1, &[], p.enc, p.hash, Some(p.dh_group));
                let mut ke_body = Vec::with_capacity(4 + dh.pub_bytes.len());
                ke_body.extend_from_slice(&19u16.to_be_bytes());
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

                let (lp, rp) = p
                    .tunnels
                    .first()
                    .map(|(_, l, r)| (l.clone(), r.clone()))
                    .unwrap_or_default();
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
                        spi_in: 0,
                        spi_out: 0,
                        local_prefix: lp,
                        remote_prefix: rp,
                        init_pkt: pkt,
                        // Filled in when the peer's IKE_SA_INIT response arrives.
                        peer_init_pkt: Vec::new(),
                        ni,
                        nr: Vec::new(),
                        dh: Some(dh),
                        is_initiator: true,
                    },
                );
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
                    let Ok(dh) = DhP256Keypair::generate() else {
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
                        peer.hash,
                        peer.enc,
                        &ni,
                        &nr,
                        &g_ir,
                        hdr.spi_i,
                        spi_r,
                    );
                    let sa_body =
                        build_ikev2_sa_body(1, &[], peer.enc, peer.hash, Some(peer.dh_group));
                    let mut ke_body = Vec::with_capacity(4 + pub_bytes.len());
                    ke_body.extend_from_slice(&19u16.to_be_bytes());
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
                    let _ = sock.send_to(&resp, src);

                    let (lp, rp) = peer
                        .tunnels
                        .first()
                        .map(|(_, l, r)| (l.clone(), r.clone()))
                        .unwrap_or_default();
                    active.insert(
                        peer.name.clone(),
                        ActiveSa {
                            spi_i: hdr.spi_i,
                            spi_r,
                            keys,
                            msg_id_out: 1,
                            established_at: Instant::now(),
                            spi_in: 0,
                            spi_out: 0,
                            local_prefix: lp,
                            remote_prefix: rp,
                            init_pkt: resp,
                            // RealMessage1: the initiator's request, which their AUTH signs.
                            peer_init_pkt: raw.to_vec(),
                            ni,
                            nr,
                            dh: None,
                            is_initiator: false,
                        },
                    );
                } else if hdr.exchange_type == EXCH_IKE_SA_INIT && (hdr.flags & FLAG_RESPONSE) != 0 {
                    // Initiator: handle IKE_SA_INIT response and send IKE_AUTH
                    let Some(sa) = active.get_mut(&peer.name) else {
                        continue;
                    };
                    let pls = parse_payload_chain(hdr.next_payload, body);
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
                    // RealMessage2: the responder's SA_INIT, which their AUTH signs.
                    sa.peer_init_pkt = raw.to_vec();
                    sa.keys = derive_ikev2_keys(
                        peer.hash,
                        peer.enc,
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
                        peer.hash,
                        &peer.psk,
                        &sa.init_pkt,
                        &nr,
                        &id_body,
                        &sa.keys.sk_pi,
                    );
                    let mut auth_body = Vec::with_capacity(4 + auth_sig.len());
                    auth_body.push(2); // Shared Key Message Integrity Code
                    auth_body.extend_from_slice(&[0u8; 3]);
                    auth_body.extend_from_slice(&auth_sig);

                    let esp_sa = build_ikev2_sa_body(
                        3,
                        &spi_in_b,
                        peer.esp_enc,
                        peer.esp_hash,
                        None,
                    );
                    let tsi = build_ts_body(&sa.local_prefix).unwrap_or_default();
                    let tsr = build_ts_body(&sa.remote_prefix).unwrap_or_default();
                    let (inner_first, inner_bytes) = encode_payload_chain(&[
                        (PL_IDI, id_body),
                        (PL_AUTH, auth_body),
                        (PL_SA, esp_sa),
                        (PL_TSI, tsi),
                        (PL_TSR, tsr),
                    ]);

                    let icv_len = if peer.enc.is_aead() {
                        16
                    } else {
                        peer.hash.icv_len()
                    };
                    let iv_len = if peer.enc.is_aead() { 8 } else { 16 };
                    let pad = if peer.enc.is_aead() {
                        3 - (inner_bytes.len() % 4)
                    } else {
                        15 - (inner_bytes.len() % 16)
                    };
                    let sk_len = 4 + iv_len + inner_bytes.len() + pad + 1 + icv_len;
                    let auth_hdr = IkeHeader {
                        spi_i: sa.spi_i,
                        spi_r: sa.spi_r,
                        next_payload: PL_SK,
                        version: 0x20,
                        exchange_type: EXCH_IKE_AUTH,
                        flags: FLAG_INITIATOR,
                        message_id: sa.msg_id_out,
                        length: (28 + sk_len) as u32,
                    };
                    let mut aad = Vec::with_capacity(32);
                    aad.extend_from_slice(&auth_hdr.encode());
                    aad.push(inner_first);
                    aad.push(0);
                    aad.extend_from_slice(&(sk_len as u16).to_be_bytes());
                    if let Ok(sk_body) = encrypt_sk_payload(
                        peer.enc,
                        peer.hash,
                        &sa.keys.sk_ei,
                        &sa.keys.sk_ai,
                        &aad,
                        &inner_bytes,
                    ) {
                        let mut pkt = Vec::with_capacity(aad.len() + sk_body.len());
                        pkt.extend_from_slice(&aad);
                        pkt.extend_from_slice(&sk_body);
                        let _ = sock.send_to(&pkt, src);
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
                    let Ok(pt) =
                        decrypt_sk_payload(peer.enc, peer.hash, sk_e, sk_a, &aad, sk_body)
                    else {
                        continue;
                    };
                    let inner_pls = parse_payload_chain(inner_first, &pt);

                    // Authenticate the peer before anything derived from this exchange reaches
                    // the kernel. Decryption succeeding proves only that they completed the DH
                    // exchange; the AUTH payload is the only thing that proves the PSK.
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

                    // Extract peer ESP SPI from SA payload
                    let peer_spi = inner_pls
                        .iter()
                        .find(|(t, _)| *t == PL_SA)
                        .and_then(|(_, b)| b.get(8..12))
                        .and_then(|s| s.try_into().ok())
                        .map(u32::from_be_bytes)
                        .unwrap_or(0);
                    if peer_spi == 0 {
                        continue;
                    }
                    sa.spi_out = peer_spi;
                    if sa.spi_in == 0 {
                        let mut b = [0u8; 4];
                        let _ = random_bytes(&mut b);
                        sa.spi_in = u32::from_be_bytes(b);
                    }
                    install_tunnel_xfrm(
                        peer,
                        &sa.local_prefix,
                        &sa.remote_prefix,
                        sa.spi_in,
                        sa.spi_out,
                        &sa.keys,
                        &sa.ni,
                        &sa.nr,
                        sa.is_initiator,
                        encap,
                        &logger,
                    );
                    sa.established_at = Instant::now();
                    logger.log(
                        SyslogLevel::Notice,
                        "ipsec",
                        format!(
                            "IPsec IKEv2 SA established with {} ({} <-> {})",
                            peer.name, sa.local_prefix, sa.remote_prefix
                        ),
                    );
                } else if hdr.exchange_type == EXCH_INFORMATIONAL && (hdr.flags & FLAG_RESPONSE) == 0 {
                    // Reply to DPD / INFORMATIONAL liveness checks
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
                    let _ = sock.send_to(&resp_hdr.encode(), src);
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
        "{:<16} {:<6} {:<11} {:<18} {:<18} {:<10} {:<10} {:>8}",
        "Peer", "IKE", "State", "Local Subnet", "Remote Subnet", "SPI In", "SPI Out", "Uptime"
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
            "{:<16} {:<6} {:<11} {:<18} {:<18} {:<10} {:<10} {:>7}s",
            r.peer,
            r.ike_version,
            r.state,
            r.local_prefix,
            r.remote_prefix,
            sin,
            sout,
            r.uptime_secs
        )
        .ok();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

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
            esp_enc: EncAlg::Aes256Cbc,
            esp_hash: HashAlg::Sha256,
            esp_lifetime: 3600,
            psk: psk.to_vec(),
            local_id: "198.51.100.1".into(),
            remote_id: remote_id.map(str::to_owned),
            initiate: false,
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
            spi_in: 0x1000,
            spi_out: 0x2000,
            local_prefix: "10.0.0.0/24".into(),
            remote_prefix: "10.0.1.0/24".into(),
            init_pkt: b"our-sa-init".to_vec(),
            peer_init_pkt: b"their-sa-init".to_vec(),
            ni,
            nr,
            // `agree` consumes the keypair, so a responder that has completed the exchange has
            // no keypair left to hold -- the same `None` the real responder path stores.
            dh: None,
            is_initiator: false,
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
}
