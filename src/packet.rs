// SPDX-License-Identifier: MPL-2.0
#![forbid(unsafe_code)]

use crate::network;
use astnet::transport;

pub const ETHERTYPE: u16 = 0x88b5;
pub const BROADCAST: [u8; 6] = [255; 6];
pub const HELLO: u8 = 1;
pub const REPLY: u8 = 2;
pub const CONFIRM: u8 = 3;
pub const HELLO_LEN: usize = 48;
pub const REPLY_LEN: usize = 128;
pub const CONFIRM_LEN: usize = 80;
const HEADER: usize = 18;

fn payload_len(kind: u8) -> Option<usize> {
    match kind {
        HELLO => Some(HELLO_LEN),
        REPLY => Some(REPLY_LEN),
        CONFIRM => Some(CONFIRM_LEN),
        network::ECHO_REQUEST | network::ECHO_REPLY => Some(network::LEN),
        _ => None,
    }
}

fn valid_len(kind: u8, len: usize) -> bool {
    match kind {
        transport::DATA => {
            (transport::HEADER + 1..=transport::HEADER + transport::MAX_DATA).contains(&len)
        }
        transport::ACK => len == transport::HEADER || len == transport::HEADER + 4,
        _ => payload_len(kind) == Some(len),
    }
}

pub fn encode(dst: [u8; 6], src: [u8; 6], kind: u8, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    assert!(valid_len(kind, len));
    let mut frame = vec![0; HEADER + len];
    frame[..6].copy_from_slice(&dst);
    frame[6..12].copy_from_slice(&src);
    frame[12..14].copy_from_slice(&ETHERTYPE.to_be_bytes());
    frame[14..16].copy_from_slice(&[2, kind]);
    frame[16..18].copy_from_slice(&(len as u16).to_be_bytes());
    frame[HEADER..].copy_from_slice(payload);
    frame
}

pub struct Packet<'a> {
    pub dst: [u8; 6],
    pub src: [u8; 6],
    pub kind: u8,
    pub payload: &'a [u8],
}

pub fn decode(frame: &[u8]) -> Option<Packet<'_>> {
    if frame.len() < HEADER || frame[12..14] != ETHERTYPE.to_be_bytes() || frame[14] != 2 {
        return None;
    }
    let len = u16::from_be_bytes(frame[16..18].try_into().ok()?) as usize;
    if !valid_len(frame[15], len) || frame.len() != HEADER + len {
        return None;
    }
    let src: [u8; 6] = frame[6..12].try_into().ok()?;
    if src == [0; 6] || src[0] & 1 != 0 {
        return None;
    }
    Some(Packet {
        dst: frame[..6].try_into().ok()?,
        src,
        kind: frame[15],
        payload: &frame[HEADER..],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_rejection() {
        let src = [2; 6];
        let frames = [
            encode(BROADCAST, src, HELLO, &[7; HELLO_LEN]),
            encode(src, src, REPLY, &[7; REPLY_LEN]),
            encode(src, src, CONFIRM, &[7; CONFIRM_LEN]),
        ];
        for frame in frames {
            let packet = decode(&frame).unwrap();
            assert_eq!(packet.src, src);
            assert_eq!(packet.kind, frame[15]);
            assert!(packet.payload.iter().all(|&b| b == 7));
            for len in 0..frame.len() {
                assert!(decode(&frame[..len]).is_none());
            }
            for index in [6, 12, 13, 14, 15, 16, 17] {
                let mut bad = frame.clone();
                bad[index] = 255;
                assert!(decode(&bad).is_none());
            }
            let mut bad = frame.clone();
            bad.push(0);
            assert!(decode(&bad).is_none());
        }
    }
}
