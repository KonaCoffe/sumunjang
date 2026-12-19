//! Turns screens into the small set of changed rectangles a frame carries, and applies them back.

use std::io::{Read, Write};

use flate2::Compression;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;

use crate::wire::Rect;

/// Screen pixels are BGRA, four bytes each.
pub const BPP: usize = 4;

/// Edge of the squares the screen is compared in. Small enough that a blinking cursor stays cheap, large enough
/// that per-rect headers do not dominate.
pub const TILE: usize = 64;

/// 압축에 쓰는 스레드 수의 상한. 원격 기기에서 사용자가 하는 일을 빼앗지 않을 만큼.
const MAX_WORKERS: usize = 4;

/// 한 프레임에 보내는 이동(`CopyRect`)의 상한.
pub const MAX_COPIES: usize = 4;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CodecError {
    #[error("rectangle {x},{y} {w}x{h} does not fit the {width}x{height} screen")]
    OutOfBounds { x: u32, y: u32, w: u32, h: u32, width: u32, height: u32 },
    #[error("rectangle data is not {0} bytes of valid compressed pixels")]
    BadData(usize),
}

/// 사각형 픽셀을 담는 방식. 알린 버전에 따라 정해진다([`RectFormat::for_version`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RectFormat {
    /// 버전 5까지: BGRA 그대로 `w * h * 4` 바이트.
    #[default]
    Bgra,
    /// 버전 6부터: 알파를 빼고 B−G, G, R−G 세 면을 차례로 둔다(`w * h * 3` 바이트). 각 면의 점은 같은 사각형 안의
    /// 왼쪽·위·왼쪽 위 점으로 예측한 값(MED, LOCO-I)과의 차이다. 사진 같은 화면에서 BGRA보다 1.7배쯤 작다.
    Predicted,
}

impl RectFormat {
    pub fn for_version(version: u16) -> RectFormat {
        if version >= 6 { RectFormat::Predicted } else { RectFormat::Bgra }
    }

    fn bytes(self, w: usize, h: usize) -> usize {
        match self {
            RectFormat::Bgra => w * h * BPP,
            RectFormat::Predicted => w * h * 3,
        }
    }
}

/// MED 예측: 왼쪽 `a`, 위 `b`, 왼쪽 위 `c`. 가장자리가 보이면 그쪽 이웃을, 아니면 기울기를 따른다.
fn med(a: u8, b: u8, c: u8) -> u8 {
    let (lo, hi) = (a.min(b), a.max(b));
    if c >= hi {
        lo
    } else if c <= lo {
        hi
    } else {
        // lo < c < hi 이므로 a + b - c 도 lo..hi 안이다.
        (u16::from(a) + u16::from(b) - u16::from(c)) as u8
    }
}

/// `plane`(`w x h`)의 각 점을 예측과의 차이로 바꾼다. 뒤에서부터 바꿔 이웃은 원래 값을 본다.
fn predict(plane: &mut [u8], w: usize, h: usize) {
    for y in (0..h).rev() {
        for x in (0..w).rev() {
            let at = y * w + x;
            let a = if x > 0 { plane[at - 1] } else { 0 };
            let b = if y > 0 { plane[at - w] } else { 0 };
            let c = if x > 0 && y > 0 { plane[at - w - 1] } else { 0 };
            plane[at] = plane[at].wrapping_sub(med(a, b, c));
        }
    }
}

/// [`predict`]를 되돌린다. 앞에서부터 풀어 이웃은 이미 풀린 값이다. 첫 줄과 첫 칸을 따로 풀어 안쪽 고리에는 가장자리
/// 검사가 없다(보는 쪽이 프레임마다 도는 곳).
fn unpredict(plane: &mut [u8], w: usize, h: usize) {
    if w == 0 || h == 0 {
        return;
    }
    // 첫 줄: 위가 없으니 예측은 왼쪽(med(a, 0, 0) == a).
    for x in 1..w {
        plane[x] = plane[x].wrapping_add(plane[x - 1]);
    }
    for y in 1..h {
        let (done, rest) = plane.split_at_mut(y * w);
        let up = &done[(y - 1) * w..];
        let row = &mut rest[..w];
        // 첫 칸: 왼쪽이 없으니 예측은 위(med(0, b, 0) == b).
        row[0] = row[0].wrapping_add(up[0]);
        for x in 1..w {
            row[x] = row[x].wrapping_add(med(row[x - 1], up[x], up[x - 1]));
        }
    }
}

/// Remembers the last screen sent and reports what changed since.
pub struct Encoder {
    width: usize,
    height: usize,
    prev: Option<Vec<u8>>,
    format: RectFormat,
}

impl Encoder {
    pub fn new(width: u32, height: u32) -> Encoder {
        Encoder::with_format(width, height, RectFormat::Bgra)
    }

    pub fn with_format(width: u32, height: u32, format: RectFormat) -> Encoder {
        Encoder { width: width as usize, height: height as usize, prev: None, format }
    }

    /// Forgets the previous screen, so the next `encode` sends everything. Used after a size change.
    pub fn reset(&mut self, width: u32, height: u32) {
        *self = Encoder::with_format(width, height, self.format);
    }

    /// `bgra`에서 이전 화면이 옮겨진 덩어리(스크롤, 창 이동)들을 찾아, 찾을 때마다 이전 화면에 적용하고 다음 것을 찾는다.
    /// 찾은 차례대로 돌려준다. 그러면 다음 [`Encoder::encode`]는 이동으로 채워지지 않은 곳만 보낸다. 보는 쪽은 프레임보다
    /// 먼저 같은 차례로 이동을 적용해야 한다. 각 이동은 바이트가 그대로 맞는 것만이라, 앞 이동이 덮은 곳을 뒤 이동이
    /// 원본으로 써도 보는 쪽과 같은 결과다.
    pub fn find_moves(&mut self, bgra: &[u8]) -> Vec<crate::moves::Copy> {
        let mut found = Vec::new();
        let Some(prev) = self.prev.as_mut() else { return found };
        while found.len() < MAX_COPIES {
            let Some(c) = crate::moves::find_scroll(prev, bgra, self.width, self.height)
                .or_else(|| crate::moves::find_move(prev, bgra, self.width, self.height))
            else {
                break;
            };
            crate::moves::apply(prev, self.width, &c);
            found.push(c);
        }
        found
    }

    /// `bgra` is the whole screen. Returns nothing when it equals the last one. Adjacent changed tiles in a
    /// row are sent as one rectangle. 타일 줄들을 몇 갈래로 나눠 동시에 비교·압축하고, 결과는 위에서 아래 순서다.
    pub fn encode(&mut self, bgra: &[u8]) -> Vec<Rect> {
        assert_eq!(bgra.len(), self.width * self.height * BPP, "screen buffer does not match the encoder size");
        let rows: Vec<usize> = (0..self.height).step_by(TILE).collect();
        let workers = std::thread::available_parallelism().map_or(1, |n| n.get()).clamp(1, MAX_WORKERS).min(rows.len().max(1));
        let rects = if workers <= 1 {
            rows.iter().flat_map(|&ty| self.encode_row(bgra, ty)).collect()
        } else {
            let this = &*self;
            let per = rows.len().div_ceil(workers);
            std::thread::scope(|s| {
                let parts: Vec<_> = rows
                    .chunks(per)
                    .map(|band| s.spawn(move || band.iter().flat_map(|&ty| this.encode_row(bgra, ty)).collect::<Vec<_>>()))
                    .collect();
                parts.into_iter().flat_map(|p| p.join().expect("an encoder thread panicked")).collect()
            })
        };
        match &mut self.prev {
            Some(prev) => prev.copy_from_slice(bgra),
            None => self.prev = Some(bgra.to_vec()),
        }
        rects
    }

    /// 타일 한 줄에서 바뀐 사각형들.
    fn encode_row(&self, bgra: &[u8], ty: usize) -> Vec<Rect> {
        let mut rects = Vec::new();
        let stride = self.width * BPP;
        let th = TILE.min(self.height - ty);
        let mut run_start: Option<usize> = None;
        for tx in (0..self.width).step_by(TILE).chain(std::iter::once(self.width)) {
            let changed = tx < self.width && {
                let tw = TILE.min(self.width - tx);
                self.tile_changed(bgra, tx, ty, tw, th, stride)
            };
            match (changed, run_start) {
                (true, None) => run_start = Some(tx),
                (false, Some(start)) => {
                    rects.push(pack(bgra, start, ty, tx - start, th, stride, self.format));
                    run_start = None;
                }
                _ => {}
            }
        }
        rects
    }

    fn tile_changed(&self, now: &[u8], x: usize, y: usize, w: usize, h: usize, stride: usize) -> bool {
        let Some(prev) = &self.prev else { return true };
        (y..y + h).any(|row| {
            let at = row * stride + x * BPP;
            now[at..at + w * BPP] != prev[at..at + w * BPP]
        })
    }
}

fn pack(bgra: &[u8], x: usize, y: usize, w: usize, h: usize, stride: usize, format: RectFormat) -> Rect {
    let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
    match format {
        RectFormat::Bgra => {
            for row in y..y + h {
                let at = row * stride + x * BPP;
                enc.write_all(&bgra[at..at + w * BPP]).expect("writing to a Vec cannot fail");
            }
        }
        RectFormat::Predicted => {
            let n = w * h;
            let mut planes = vec![0u8; n * 3];
            let (bg, rest) = planes.split_at_mut(n);
            let (g, rg) = rest.split_at_mut(n);
            for row in 0..h {
                let src = &bgra[(y + row) * stride + x * BPP..][..w * BPP];
                for (i, px) in src.chunks_exact(BPP).enumerate() {
                    let at = row * w + i;
                    g[at] = px[1];
                    bg[at] = px[0].wrapping_sub(px[1]);
                    rg[at] = px[2].wrapping_sub(px[1]);
                }
            }
            if n > 0 {
                for plane in planes.chunks_exact_mut(n) {
                    predict(plane, w, h);
                }
            }
            enc.write_all(&planes).expect("writing to a Vec cannot fail");
        }
    }
    Rect { x: x as u32, y: y as u32, w: w as u32, h: h as u32, data: enc.finish().expect("finishing a Vec cannot fail") }
}

/// The viewer's copy of the remote screen.
pub struct Framebuffer {
    pub width: u32,
    pub height: u32,
    /// BGRA, `width * height * 4` bytes.
    pub pixels: Vec<u8>,
}

impl Framebuffer {
    pub fn new(width: u32, height: u32) -> Framebuffer {
        Framebuffer { width, height, pixels: vec![0; width as usize * height as usize * BPP] }
    }

    /// 화면 안의 사각형을 옮긴다(`CopyRect`).
    pub fn copy(&mut self, c: &crate::moves::Copy) -> Result<(), CodecError> {
        let fits = |a: u32, b: u32, limit: u32| a.checked_add(b).is_some_and(|end| end <= limit);
        for (x, y) in [(c.sx, c.sy), (c.x, c.y)] {
            if !fits(x, c.w, self.width) || !fits(y, c.h, self.height) {
                return Err(CodecError::OutOfBounds { x, y, w: c.w, h: c.h, width: self.width, height: self.height });
            }
        }
        crate::moves::apply(&mut self.pixels, self.width as usize, c);
        Ok(())
    }

    /// 버전 5까지의 사각형(BGRA)을 그린다.
    pub fn apply(&mut self, r: &Rect) -> Result<(), CodecError> {
        self.apply_as(r, RectFormat::Bgra)
    }

    /// `format`으로 담긴 사각형을 그린다. 맞지 않는 사각형은 화면을 건드리지 않고 거절한다.
    pub fn apply_as(&mut self, r: &Rect, format: RectFormat) -> Result<(), CodecError> {
        let fits = |a: u32, b: u32, limit: u32| a.checked_add(b).is_some_and(|end| end <= limit);
        if !fits(r.x, r.w, self.width) || !fits(r.y, r.h, self.height) {
            return Err(CodecError::OutOfBounds { x: r.x, y: r.y, w: r.w, h: r.h, width: self.width, height: self.height });
        }
        let (w, h) = (r.w as usize, r.h as usize);
        let want = format.bytes(w, h);
        let mut raw = Vec::with_capacity(want);
        // Read one byte past the expected size so a payload that inflates too far is caught, not truncated.
        DeflateDecoder::new(r.data.as_slice())
            .take(want as u64 + 1)
            .read_to_end(&mut raw)
            .map_err(|_| CodecError::BadData(want))?;
        if raw.len() != want {
            return Err(CodecError::BadData(want));
        }
        let stride = self.width as usize * BPP;
        let row_len = w * BPP;
        match format {
            RectFormat::Bgra => {
                for (i, row) in raw.chunks_exact(row_len).enumerate() {
                    let at = (r.y as usize + i) * stride + r.x as usize * BPP;
                    self.pixels[at..at + row_len].copy_from_slice(row);
                }
            }
            RectFormat::Predicted => {
                let n = w * h;
                if n == 0 {
                    return Ok(());
                }
                for plane in raw.chunks_exact_mut(n) {
                    unpredict(plane, w, h);
                }
                let (bg, rest) = raw.split_at(n);
                let (g, rg) = rest.split_at(n);
                for row in 0..h {
                    let at = (r.y as usize + row) * stride + r.x as usize * BPP;
                    for (i, px) in self.pixels[at..at + row_len].chunks_exact_mut(BPP).enumerate() {
                        let k = row * w + i;
                        px.copy_from_slice(&[bg[k].wrapping_add(g[k]), g[k], rg[k].wrapping_add(g[k]), 0xff]);
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A screen whose pixel values depend on position, so a misplaced copy shows up.
    fn screen(w: usize, h: usize, seed: u8) -> Vec<u8> {
        (0..w * h * BPP).map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed)).collect()
    }

    fn rebuild(w: u32, h: u32, frames: &[Vec<Rect>]) -> Vec<u8> {
        let mut fb = Framebuffer::new(w, h);
        for rects in frames {
            for r in rects {
                fb.apply(r).unwrap();
            }
        }
        fb.pixels
    }

    #[test]
    fn first_frame_covers_the_whole_screen_and_reproduces_it() {
        // 150x100 is not a multiple of the tile size in either direction.
        let (w, h) = (150, 100);
        let s = screen(w, h, 1);
        let rects = Encoder::new(w as u32, h as u32).encode(&s);
        assert_eq!(rects.len(), h.div_ceil(TILE), "one merged rectangle per tile row");
        assert_eq!(rebuild(w as u32, h as u32, &[rects]), s);
    }

    #[test]
    fn an_unchanged_screen_sends_nothing() {
        let s = screen(130, 70, 2);
        let mut e = Encoder::new(130, 70);
        e.encode(&s);
        assert!(e.encode(&s).is_empty());
    }

    #[test]
    fn a_small_change_sends_only_its_tile() {
        let (w, h) = (200, 200);
        let a = screen(w, h, 3);
        let mut b = a.clone();
        let (px, py) = (130, 70); // inside tile column 2, tile row 1
        b[(py * w + px) * BPP] ^= 0xff;

        let mut e = Encoder::new(w as u32, h as u32);
        let first = e.encode(&a);
        let delta = e.encode(&b);
        assert_eq!(delta.len(), 1);
        assert_eq!((delta[0].x, delta[0].y), (128, 64));
        assert!(delta[0].w as usize <= TILE && delta[0].h as usize <= TILE);
        assert_eq!(rebuild(w as u32, h as u32, &[first, delta]), b);
    }

    #[test]
    fn neighbouring_changed_tiles_merge_into_one_rect() {
        let (w, h) = (256, 64);
        let a = screen(w, h, 4);
        let mut b = a.clone();
        for x in [10, 70, 140] {
            b[x * BPP] ^= 1;
        }
        let mut e = Encoder::new(w as u32, h as u32);
        e.encode(&a);
        let delta = e.encode(&b);
        assert_eq!(delta.len(), 1);
        assert_eq!((delta[0].x, delta[0].w), (0, 192));
    }

    #[test]
    fn flat_screens_compress_well() {
        let s = vec![0x20; 1920 * 1080 * BPP];
        let sent: usize = Encoder::new(1920, 1080).encode(&s).iter().map(|r| r.data.len()).sum();
        assert!(sent < s.len() / 50, "{sent} bytes for a flat screen");
    }

    #[test]
    fn two_windows_moving_apart_become_two_copies() {
        let (w, h) = (640, 400);
        let desk: Vec<u8> = (0..w * h).flat_map(|i| if (i / w) % 9 == 0 || (i % w) % 13 == 0 { [90u8, 90, 90, 255] } else { [250, 250, 250, 255] }).collect();
        let put = |buf: &mut Vec<u8>, wx: usize, wy: usize, seed: usize| {
            for y in 0..120 {
                for x in 0..160usize {
                    let v = ((x * 5 + seed) ^ (y * 11)).wrapping_mul(2246822519) >> 9;
                    buf[((wy + y) * w + wx + x) * BPP..][..BPP].copy_from_slice(&[(v % 253) as u8, (v % 7) as u8 * 30, seed as u8, 255]);
                }
            }
        };
        let (mut a, mut b) = (desk.clone(), desk.clone());
        put(&mut a, 20, 30, 1);
        put(&mut a, 400, 200, 2);
        put(&mut b, 61, 52, 1);
        put(&mut b, 350, 170, 2);
        let mut e = Encoder::new(w as u32, h as u32);
        let first = e.encode(&a);
        let copies = e.find_moves(&b);
        assert!(copies.len() >= 2, "each window is its own move: {copies:?}");
        let moved: usize = copies.iter().map(|c| (c.w * c.h) as usize).sum();
        assert!(moved >= 2 * 160 * 120, "both windows are covered: {copies:?}");
        let rest = e.encode(&b);
        let mut fb = Framebuffer::new(w as u32, h as u32);
        first.iter().for_each(|r| fb.apply(r).unwrap());
        copies.iter().for_each(|c| fb.copy(c).unwrap());
        rest.iter().for_each(|r| fb.apply(r).unwrap());
        assert_eq!(fb.pixels, b, "the viewer ends up with the same screen");
    }

    /// 사진처럼 부드럽게 변하면서 잡티가 조금 있는 화면.
    fn photo(w: usize, h: usize) -> Vec<u8> {
        let mut seed = 7u32;
        let mut noise = || {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
            (seed >> 16) as u8 % 6
        };
        (0..w * h)
            .flat_map(|i| {
                let (x, y) = (i % w, i / w);
                let base = ((x * 3 + y * 2) / 7) as u8;
                [base.wrapping_add(noise()), base.wrapping_add(40).wrapping_add(noise()), base.wrapping_add(90).wrapping_add(noise()), 255]
            })
            .collect()
    }

    #[test]
    fn predicted_rects_reproduce_the_screen_and_are_smaller() {
        // 타일 크기의 배수가 아닌 크기, 바뀐 곳만 보내는 둘째 프레임까지.
        let (w, h) = (300, 170);
        let a = photo(w, h);
        let mut b = a.clone();
        for p in b[(80 * w + 100) * BPP..(90 * w + 100) * BPP].chunks_exact_mut(BPP) {
            p[0] = p[0].wrapping_add(33);
        }
        let mut e = Encoder::with_format(w as u32, h as u32, RectFormat::Predicted);
        let first = e.encode(&a);
        let delta = e.encode(&b);
        let mut fb = Framebuffer::new(w as u32, h as u32);
        first.iter().for_each(|r| fb.apply_as(r, RectFormat::Predicted).unwrap());
        assert_eq!(fb.pixels, a);
        delta.iter().for_each(|r| fb.apply_as(r, RectFormat::Predicted).unwrap());
        assert_eq!(fb.pixels, b, "the viewer ends up with the same screen");

        let size = |f| Encoder::with_format(w as u32, h as u32, f).encode(&a).iter().map(|r| r.data.len()).sum::<usize>();
        let (old, new) = (size(RectFormat::Bgra), size(RectFormat::Predicted));
        assert!(new * 3 < old * 2, "predicted {new} bytes against {old} as BGRA");
    }

    #[test]
    fn a_rect_read_in_the_wrong_format_is_refused() {
        let s = photo(64, 64);
        let r = Encoder::with_format(64, 64, RectFormat::Predicted).encode(&s).remove(0);
        let mut fb = Framebuffer::new(64, 64);
        assert_eq!(fb.apply(&r), Err(CodecError::BadData(64 * 64 * BPP)));
        let old = Encoder::new(64, 64).encode(&s).remove(0);
        assert_eq!(fb.apply_as(&old, RectFormat::Predicted), Err(CodecError::BadData(64 * 64 * 3)));
        assert!(fb.pixels.iter().all(|&b| b == 0));
        assert_eq!(RectFormat::for_version(5), RectFormat::Bgra);
        assert_eq!(RectFormat::for_version(6), RectFormat::Predicted);
    }

    #[test]
    fn med_follows_edges_and_gradients() {
        assert_eq!(med(10, 50, 60), 10, "c above both: the smaller one");
        assert_eq!(med(10, 50, 5), 50, "c below both: the larger one");
        assert_eq!(med(10, 50, 30), 30, "in between: a + b - c");
        assert_eq!(med(255, 255, 254), 255);
        let mut plane: Vec<u8> = (0..35).map(|i| (i * 37 % 251) as u8).collect();
        let original = plane.clone();
        predict(&mut plane, 7, 5);
        unpredict(&mut plane, 7, 5);
        assert_eq!(plane, original);
    }

    #[test]
    fn bad_rects_are_rejected_not_applied() {
        let mut fb = Framebuffer::new(10, 10);
        let good = Encoder::new(10, 10).encode(&vec![7; 10 * 10 * BPP]).remove(0);
        assert!(matches!(fb.apply(&Rect { x: 5, ..good.clone() }), Err(CodecError::OutOfBounds { .. })));
        assert!(matches!(fb.apply(&Rect { x: u32::MAX, w: 2, ..good.clone() }), Err(CodecError::OutOfBounds { .. })));
        assert_eq!(fb.apply(&Rect { data: vec![1, 2, 3], ..good.clone() }), Err(CodecError::BadData(400)));
        // Inflates to more than the rectangle holds.
        let big = Encoder::new(20, 10).encode(&vec![7; 20 * 10 * BPP]).remove(0);
        assert_eq!(fb.apply(&Rect { data: big.data, ..good }), Err(CodecError::BadData(400)));
        assert!(fb.pixels.iter().all(|&b| b == 0), "a rejected rect must not touch the screen");
    }
}
