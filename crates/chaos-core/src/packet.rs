use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::model::Protocol;

#[derive(Debug, Clone)]
pub struct ParsedPacket {
    pub is_ipv6: bool,
    pub protocol: Protocol,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub l4_offset: usize,
    pub payload_offset: usize,
    pub total_len: usize,
    pub tcp_flags: u8,
}

struct Ipv6HeaderWalk {
    next_hdr: u8,
    l4_offset: usize,
    is_fragmented: bool,
    is_non_first_frag: bool,
    has_active_routing: bool,
}

fn walk_ipv6_headers(raw: &[u8]) -> Option<Ipv6HeaderWalk> {
    if raw.len() < 40 {
        return None;
    }
    let mut next_hdr = raw[6];
    let mut offset = 40usize;
    let mut is_fragmented = false;
    let mut is_non_first_frag = false;
    let mut has_active_routing = false;

    for _ in 0..8 {
        match next_hdr {
            0 | 43 | 60 => {
                if raw.len() < offset + 2 {
                    return None;
                }
                let hdr_len = (raw[offset + 1] as usize + 1) * 8;
                if raw.len() < offset + hdr_len {
                    return None;
                }
                if next_hdr == 43 && raw[offset + 3] != 0 {
                    has_active_routing = true;
                }
                next_hdr = raw[offset];
                offset += hdr_len;
            }
            44 => {
                if raw.len() < offset + 8 {
                    return None;
                }
                let frag_field = u16::from_be_bytes([raw[offset + 2], raw[offset + 3]]);
                let frag_off = frag_field >> 3;
                let more_frags = (frag_field & 0x0001) != 0;
                next_hdr = raw[offset];
                offset += 8;
                if frag_off != 0 {
                    is_fragmented = true;
                    is_non_first_frag = true;
                    break;
                }
                if more_frags {
                    is_fragmented = true;
                }
            }
            51 => {
                if raw.len() < offset + 2 {
                    return None;
                }
                let hdr_len = (raw[offset + 1] as usize + 2) * 4;
                if raw.len() < offset + hdr_len {
                    return None;
                }
                next_hdr = raw[offset];
                offset += hdr_len;
            }
            _ => break,
        }
    }

    Some(Ipv6HeaderWalk {
        next_hdr,
        l4_offset: offset,
        is_fragmented,
        is_non_first_frag,
        has_active_routing,
    })
}

impl ParsedPacket {
    pub fn parse(raw: &[u8]) -> Option<Self> {
        if raw.len() < 20 {
            return None;
        }
        let version = raw[0] >> 4;
        match version {
            4 => Self::parse_ipv4(raw),
            6 => Self::parse_ipv6(raw),
            _ => None,
        }
    }

    fn parse_ipv4(raw: &[u8]) -> Option<Self> {
        let ihl = ((raw[0] & 0x0F) as usize) * 4;
        if ihl < 20 || raw.len() < ihl {
            return None;
        }
        let proto_num = raw[9];
        let src_ip = IpAddr::V4(Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]));
        let dst_ip = IpAddr::V4(Ipv4Addr::new(raw[16], raw[17], raw[18], raw[19]));
        let flags_frag = u16::from_be_bytes([raw[6], raw[7]]);
        let frag_offset = flags_frag & 0x1FFF;
        if frag_offset != 0 {
            return Some(Self {
                is_ipv6: false,
                protocol: Protocol::Any,
                src_ip,
                dst_ip,
                src_port: 0,
                dst_port: 0,
                l4_offset: ihl,
                payload_offset: ihl,
                total_len: raw.len(),
                tcp_flags: 0,
            });
        }
        Self::parse_l4(raw, false, proto_num, ihl, src_ip, dst_ip)
    }

    fn parse_ipv6(raw: &[u8]) -> Option<Self> {
        if raw.len() < 40 {
            return None;
        }
        let mut s = [0u8; 16];
        let mut d = [0u8; 16];
        s.copy_from_slice(&raw[8..24]);
        d.copy_from_slice(&raw[24..40]);
        let src_ip = IpAddr::V6(Ipv6Addr::from(s));
        let dst_ip = IpAddr::V6(Ipv6Addr::from(d));
        let walk = walk_ipv6_headers(raw)?;
        if walk.is_non_first_frag {
            return Some(Self {
                is_ipv6: true,
                protocol: Protocol::Any,
                src_ip,
                dst_ip,
                src_port: 0,
                dst_port: 0,
                l4_offset: walk.l4_offset,
                payload_offset: walk.l4_offset,
                total_len: raw.len(),
                tcp_flags: 0,
            });
        }
        Self::parse_l4(raw, true, walk.next_hdr, walk.l4_offset, src_ip, dst_ip)
    }

    fn parse_l4(
        raw: &[u8],
        is_ipv6: bool,
        proto_num: u8,
        l4_offset: usize,
        src_ip: IpAddr,
        dst_ip: IpAddr,
    ) -> Option<Self> {
        let (protocol, src_port, dst_port, payload_offset, tcp_flags) = match proto_num {
            6 => {
                if raw.len() < l4_offset + 20 {
                    return None;
                }
                let sp = u16::from_be_bytes([raw[l4_offset], raw[l4_offset + 1]]);
                let dp = u16::from_be_bytes([raw[l4_offset + 2], raw[l4_offset + 3]]);
                let data_off = ((raw[l4_offset + 12] >> 4) as usize) * 4;
                if data_off < 20 || raw.len() < l4_offset + data_off {
                    return None;
                }
                let flags = raw[l4_offset + 13];
                (Protocol::Tcp, sp, dp, l4_offset + data_off, flags)
            }
            17 => {
                if raw.len() < l4_offset + 8 {
                    return None;
                }
                let sp = u16::from_be_bytes([raw[l4_offset], raw[l4_offset + 1]]);
                let dp = u16::from_be_bytes([raw[l4_offset + 2], raw[l4_offset + 3]]);
                (Protocol::Udp, sp, dp, l4_offset + 8, 0)
            }
            1 | 58 => (Protocol::Icmp, 0, 0, (l4_offset + 8).min(raw.len()), 0),
            _ => (Protocol::Any, 0, 0, l4_offset, 0),
        };

        Some(Self {
            is_ipv6,
            protocol,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            l4_offset,
            payload_offset,
            total_len: raw.len(),
            tcp_flags,
        })
    }

    pub fn src_display(&self) -> String {
        if self.src_port > 0 {
            format!("{}:{}", self.src_ip, self.src_port)
        } else {
            self.src_ip.to_string()
        }
    }

    pub fn dst_display(&self) -> String {
        if self.dst_port > 0 {
            format!("{}:{}", self.dst_ip, self.dst_port)
        } else {
            self.dst_ip.to_string()
        }
    }
}

pub fn parse_hex_bytes(input: &str) -> Result<Vec<u8>, String> {
    let cleaned: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ',' && *c != ':' && *c != '-')
        .collect();
    let cleaned = cleaned.replace("0x", "").replace("0X", "");
    if cleaned.is_empty() {
        return Ok(Vec::new());
    }
    if !cleaned.len().is_multiple_of(2) {
        return Err("Hex string must have an even number of nibbles".to_string());
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    for pair in cleaned.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).map_err(|_| "Invalid UTF-8 in hex".to_string())?;
        let b = u8::from_str_radix(s, 16).map_err(|_| format!("Invalid hex byte '{s}'"))?;
        out.push(b);
    }
    Ok(out)
}

pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

pub fn replace_bytes_in_place(buf: &mut [u8], needle: &[u8], replacement: &[u8]) -> bool {
    if needle.is_empty() || needle.len() != replacement.len() || buf.len() < needle.len() {
        return false;
    }
    let mut changed = false;
    let mut i = 0;
    while i + needle.len() <= buf.len() {
        if &buf[i..i + needle.len()] == needle {
            buf[i..i + needle.len()].copy_from_slice(replacement);
            changed = true;
            i += needle.len();
        } else {
            i += 1;
        }
    }
    changed
}

fn ones_complement_sum(mut sum: u32, data: &[u8]) -> u32 {
    let (chunks, remainder) = data.as_chunks::<2>();
    for c in chunks {
        sum = sum.wrapping_add(u16::from_be_bytes([c[0], c[1]]) as u32);
    }
    if let Some(&last) = remainder.first() {
        sum = sum.wrapping_add((last as u32) << 8);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum
}

pub fn recalculate_checksums(raw: &mut [u8]) {
    if raw.len() < 20 {
        return;
    }
    let version = raw[0] >> 4;
    if version == 4 {
        let ihl = ((raw[0] & 0x0F) as usize) * 4;
        if ihl < 20 || raw.len() < ihl {
            return;
        }
        let total_len = (raw.len().min(u16::MAX as usize)) as u16;
        raw[2..4].copy_from_slice(&total_len.to_be_bytes());
        raw[10] = 0;
        raw[11] = 0;
        let ip_sum = !(ones_complement_sum(0, &raw[..ihl]) as u16);
        raw[10..12].copy_from_slice(&ip_sum.to_be_bytes());

        let flags_frag = u16::from_be_bytes([raw[6], raw[7]]);
        if (flags_frag & 0x3FFF) != 0 {
            return;
        }

        let proto = raw[9];
        let l4_len = raw.len().saturating_sub(ihl);
        let mut pseudo = [0u8; 12];
        pseudo[0..4].copy_from_slice(&raw[12..16]);
        pseudo[4..8].copy_from_slice(&raw[16..20]);
        pseudo[8] = 0;
        pseudo[9] = proto;
        pseudo[10..12].copy_from_slice(&(l4_len as u16).to_be_bytes());

        if proto == 6 && l4_len >= 20 {
            raw[ihl + 16] = 0;
            raw[ihl + 17] = 0;
            let s = ones_complement_sum(0, &pseudo);
            let s = ones_complement_sum(s, &raw[ihl..]);
            let csum = !(s as u16);
            raw[ihl + 16..ihl + 18].copy_from_slice(&csum.to_be_bytes());
        } else if proto == 17 && l4_len >= 8 {
            raw[ihl + 4..ihl + 6].copy_from_slice(&(l4_len as u16).to_be_bytes());
            raw[ihl + 6] = 0;
            raw[ihl + 7] = 0;
            let s = ones_complement_sum(0, &pseudo);
            let s = ones_complement_sum(s, &raw[ihl..]);
            let mut csum = !(s as u16);
            if csum == 0 {
                csum = 0xFFFF;
            }
            raw[ihl + 6..ihl + 8].copy_from_slice(&csum.to_be_bytes());
        }
    } else if version == 6 && raw.len() >= 40 {
        let payload_len = raw.len().saturating_sub(40).min(u16::MAX as usize) as u16;
        raw[4..6].copy_from_slice(&payload_len.to_be_bytes());
        let Some(walk) = walk_ipv6_headers(raw) else {
            return;
        };
        if walk.is_fragmented || walk.has_active_routing {
            return;
        }
        let l4 = walk.l4_offset;
        let proto = walk.next_hdr;
        let l4_len = raw.len().saturating_sub(l4);
        let mut pseudo = [0u8; 40];
        pseudo[0..16].copy_from_slice(&raw[8..24]);
        pseudo[16..32].copy_from_slice(&raw[24..40]);
        pseudo[32..36].copy_from_slice(&(l4_len as u32).to_be_bytes());
        pseudo[39] = proto;

        if proto == 6 && l4_len >= 20 {
            raw[l4 + 16] = 0;
            raw[l4 + 17] = 0;
            let s = ones_complement_sum(0, &pseudo);
            let s = ones_complement_sum(s, &raw[l4..]);
            let csum = !(s as u16);
            raw[l4 + 16..l4 + 18].copy_from_slice(&csum.to_be_bytes());
        } else if proto == 17 && l4_len >= 8 {
            raw[l4 + 4..l4 + 6].copy_from_slice(&(l4_len as u16).to_be_bytes());
            raw[l4 + 6] = 0;
            raw[l4 + 7] = 0;
            let s = ones_complement_sum(0, &pseudo);
            let s = ones_complement_sum(s, &raw[l4..]);
            let mut csum = !(s as u16);
            if csum == 0 {
                csum = 0xFFFF;
            }
            raw[l4 + 6..l4 + 8].copy_from_slice(&csum.to_be_bytes());
        }
    }
}

#[derive(Debug, Clone)]
pub struct TcpRstPair {
    pub forward: Vec<u8>,
    pub reverse: Vec<u8>,
}

pub fn build_tcp_rst_pair(raw: &[u8]) -> Option<TcpRstPair> {
    let parsed = ParsedPacket::parse(raw)?;
    if parsed.protocol != Protocol::Tcp {
        return None;
    }

    let l4 = parsed.l4_offset;
    if raw.len() < l4 + 20 {
        return None;
    }

    if !parsed.is_ipv6 {
        let flags_frag = u16::from_be_bytes([raw[6], raw[7]]);
        if (flags_frag & 0x3FFF) != 0 {
            return None;
        }
    } else if l4 != 40 || raw[6] != 6 {
        return None;
    }

    let orig_seq = u32::from_be_bytes([raw[l4 + 4], raw[l4 + 5], raw[l4 + 6], raw[l4 + 7]]);
    let orig_ack = u32::from_be_bytes([raw[l4 + 8], raw[l4 + 9], raw[l4 + 10], raw[l4 + 11]]);
    let orig_flags = raw[l4 + 13];
    let has_ack = (orig_flags & 0x10) != 0;
    let payload_len = raw.len().saturating_sub(parsed.payload_offset) as u32;
    let syn_or_fin = u32::from((orig_flags & 0x03) != 0);
    let seg_len = payload_len.wrapping_add(syn_or_fin);

    let mut forward = vec![0u8; l4 + 20];
    forward[..l4].copy_from_slice(&raw[..l4]);
    forward[l4..l4 + 20].copy_from_slice(&raw[l4..l4 + 20]);
    forward[l4 + 12] = 0x50;
    forward[l4 + 13] = if has_ack { 0x14 } else { 0x04 };
    forward[l4 + 14] = 0;
    forward[l4 + 15] = 0;
    forward[l4 + 18] = 0;
    forward[l4 + 19] = 0;
    recalculate_checksums(&mut forward);

    let mut reverse = vec![0u8; l4 + 20];
    reverse[..l4].copy_from_slice(&raw[..l4]);
    if parsed.is_ipv6 {
        reverse[7] = 64;
        reverse[8..24].copy_from_slice(&raw[24..40]);
        reverse[24..40].copy_from_slice(&raw[8..24]);
    } else {
        reverse[6] = 0;
        reverse[7] = 0;
        reverse[8] = 64;
        reverse[12..16].copy_from_slice(&raw[16..20]);
        reverse[16..20].copy_from_slice(&raw[12..16]);
    }
    reverse[l4..l4 + 2].copy_from_slice(&raw[l4 + 2..l4 + 4]);
    reverse[l4 + 2..l4 + 4].copy_from_slice(&raw[l4..l4 + 2]);
    let (rev_seq, rev_ack, rev_flags) = if has_ack {
        (orig_ack, 0u32, 0x04u8)
    } else {
        (0u32, orig_seq.wrapping_add(seg_len), 0x14u8)
    };
    reverse[l4 + 4..l4 + 8].copy_from_slice(&rev_seq.to_be_bytes());
    reverse[l4 + 8..l4 + 12].copy_from_slice(&rev_ack.to_be_bytes());
    reverse[l4 + 12] = 0x50;
    reverse[l4 + 13] = rev_flags;
    reverse[l4 + 14] = 0;
    reverse[l4 + 15] = 0;
    reverse[l4 + 18] = 0;
    reverse[l4 + 19] = 0;
    recalculate_checksums(&mut reverse);

    Some(TcpRstPair { forward, reverse })
}

pub fn build_tcp_rst(raw: &[u8]) -> Option<Vec<u8>> {
    build_tcp_rst_pair(raw).map(|pair| pair.forward)
}

pub fn build_synthetic_ipv6_packet(
    proto: Protocol,
    src_ip: [u8; 16],
    src_port: u16,
    dst_ip: [u8; 16],
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let l4_hdr_len = match proto {
        Protocol::Tcp => 20,
        _ => 8,
    };
    let l4_len = l4_hdr_len + payload.len();
    let mut buf = vec![0u8; 40 + l4_len];
    buf[0] = 0x60;
    buf[4..6].copy_from_slice(&(l4_len as u16).to_be_bytes());
    buf[6] = match proto {
        Protocol::Tcp => 6,
        Protocol::Udp => 17,
        _ => 17,
    };
    buf[7] = 64;
    buf[8..24].copy_from_slice(&src_ip);
    buf[24..40].copy_from_slice(&dst_ip);

    buf[40..42].copy_from_slice(&src_port.to_be_bytes());
    buf[42..44].copy_from_slice(&dst_port.to_be_bytes());
    if proto == Protocol::Tcp {
        buf[52] = 0x50;
        buf[53] = 0x18;
        buf[54..56].copy_from_slice(&65535u16.to_be_bytes());
    } else {
        buf[44..46].copy_from_slice(&(l4_len as u16).to_be_bytes());
    }
    buf[40 + l4_hdr_len..].copy_from_slice(payload);
    recalculate_checksums(&mut buf);
    buf
}

pub fn build_synthetic_ipv4_packet(
    proto: Protocol,
    src_ip: [u8; 4],
    src_port: u16,
    dst_ip: [u8; 4],
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let l4_hdr_len = match proto {
        Protocol::Tcp => 20,
        _ => 8,
    };
    let total_len = 20 + l4_hdr_len + payload.len();
    let mut buf = vec![0u8; total_len];
    buf[0] = 0x45;
    buf[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    buf[8] = 64;
    buf[9] = match proto {
        Protocol::Tcp => 6,
        Protocol::Udp => 17,
        _ => 17,
    };
    buf[12..16].copy_from_slice(&src_ip);
    buf[16..20].copy_from_slice(&dst_ip);

    buf[20..22].copy_from_slice(&src_port.to_be_bytes());
    buf[22..24].copy_from_slice(&dst_port.to_be_bytes());
    if proto == Protocol::Tcp {
        buf[32] = 0x50;
        buf[33] = 0x18;
        buf[34..36].copy_from_slice(&65535u16.to_be_bytes());
    } else {
        let udp_len = (8 + payload.len()) as u16;
        buf[24..26].copy_from_slice(&udp_len.to_be_bytes());
    }
    buf[20 + l4_hdr_len..].copy_from_slice(payload);
    recalculate_checksums(&mut buf);
    buf
}
