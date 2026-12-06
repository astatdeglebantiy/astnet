// SPDX-License-Identifier: MPL-2.0
#![forbid(unsafe_code)]

pub const ETHERTYPE: u16 = 0x88b5;
pub const BROADCAST: [u8; 6] = [255; 6];
pub const HELLO: u8 = 1;
pub const REPLY: u8 = 2;
pub const FRAME_SIZE: usize = 60;

pub fn encode(dst: [u8; 6], src: [u8; 6], kind: u8, token: [u8; 8]) -> [u8; FRAME_SIZE] {
    let mut frame = [0; FRAME_SIZE];
    frame[..6].copy_from_slice(&dst);
    frame[6..12].copy_from_slice(&src);
    frame[12..14].copy_from_slice(&ETHERTYPE.to_be_bytes());
    frame[14..18].copy_from_slice(&[1, kind, 0, 8]);
    frame[18..26].copy_from_slice(&token);
    frame
}

pub struct Packet {
    pub dst: [u8; 6],
    pub src: [u8; 6],
    pub kind: u8,
    pub token: [u8; 8],
}

pub fn decode(frame: &[u8]) -> Option<Packet> {
    if frame.len() < 26
        || frame[12..14] != ETHERTYPE.to_be_bytes()
        || frame[14] != 1
        || !matches!(frame[15], HELLO | REPLY)
        || frame[16..18] != [0, 8]
    {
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
        token: frame[18..26].try_into().ok()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let src = [2, 1, 2, 3, 4, 5];
        for kind in [HELLO, REPLY] {
            let frame = encode(BROADCAST, src, kind, [7; 8]);
            let packet = decode(&frame).unwrap();
            assert_eq!(packet.src, src);
            assert_eq!(packet.dst, BROADCAST);
            assert_eq!(packet.kind, kind);
            assert_eq!(packet.token, [7; 8]);
            assert!(frame[26..].iter().all(|&b| b == 0));
            for len in 0..26 {
                assert!(decode(&frame[..len]).is_none());
            }
        }
    }

    #[test]
    fn rejects_invalid_headers() {
        let frame = encode(BROADCAST, [2; 6], HELLO, [0; 8]);
        for index in [6, 12, 13, 14, 15, 16, 17] {
            let mut bad = frame;
            bad[index] = 255;
            assert!(decode(&bad).is_none());
        }
    }
}
