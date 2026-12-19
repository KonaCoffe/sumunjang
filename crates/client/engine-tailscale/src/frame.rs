//! 보조 프로그램(sumunjang-tailscale)과 주고받는 틀: `[종류 1바이트][길이 4바이트 big-endian][내용]`.
//! 종류 1은 IP 패킷, 2는 JSON(보조 프로그램 → agent 상태, agent → 보조 프로그램 명령). `helper/main.go`와 맞춘다.

use std::io::{self, Read, Write};

pub const KIND_PACKET: u8 = 1;
pub const KIND_JSON: u8 = 2;
/// 한 틀의 최대 크기. 보조 프로그램 쪽 `maxFrame`과 같다.
pub const MAX_FRAME: usize = 64 * 1024;

pub fn write_frame(w: &mut dyn Write, kind: u8, payload: &[u8]) -> io::Result<()> {
    if payload.len() > MAX_FRAME {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "틀이 너무 큽니다"));
    }
    let mut buf = Vec::with_capacity(5 + payload.len());
    buf.push(kind);
    buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    buf.extend_from_slice(payload);
    w.write_all(&buf)?;
    w.flush()
}

/// 틀 하나를 `buf`에 읽고 (종류, 길이)를 돌려준다. 끝이면 `UnexpectedEof`.
pub fn read_frame(r: &mut dyn Read, buf: &mut [u8]) -> io::Result<(u8, usize)> {
    let mut hdr = [0u8; 5];
    r.read_exact(&mut hdr)?;
    let n = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if n > MAX_FRAME || n > buf.len() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, format!("틀이 너무 큽니다: {n}")));
    }
    r.read_exact(&mut buf[..n])?;
    Ok((hdr[0], n))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_limits() {
        let mut v = Vec::new();
        write_frame(&mut v, KIND_PACKET, b"abc").unwrap();
        write_frame(&mut v, KIND_JSON, b"{}").unwrap();
        assert_eq!(&v[..5], &[1, 0, 0, 0, 3]);
        let mut r = io::Cursor::new(v);
        let mut buf = vec![0u8; MAX_FRAME];
        assert_eq!(read_frame(&mut r, &mut buf).unwrap(), (KIND_PACKET, 3));
        assert_eq!(&buf[..3], b"abc");
        assert_eq!(read_frame(&mut r, &mut buf).unwrap(), (KIND_JSON, 2));
        assert_eq!(read_frame(&mut r, &mut buf).unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        // 너무 큰 길이는 읽지 않는다.
        let mut r = io::Cursor::new(vec![1, 0xff, 0xff, 0xff, 0xff]);
        assert_eq!(read_frame(&mut r, &mut buf).unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert!(write_frame(&mut Vec::new(), KIND_PACKET, &vec![0u8; MAX_FRAME + 1]).is_err());
    }
}
