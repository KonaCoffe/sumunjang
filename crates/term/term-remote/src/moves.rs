//! 스크롤과 창 이동 찾기: 이전 화면의 한 덩어리가 위아래로 옮겨졌으면 그것을 [`Copy`] 하나로 알아내, 픽셀 대신 "여기를 저리로
//! 옮겨라"만 보낸다. 바뀐 곳의 가로 범위 안에서 줄마다 해시를 내어 이전 화면의 같은 줄을 찾고, 가장 많이 맞는 세로
//! 이동을 고른 다음 실제 바이트로 맞는 가장 긴 연속 구간을 쓴다.

use std::collections::HashMap;

use crate::codec::BPP;

/// 보는 쪽 화면에서 `(sx, sy)`의 `w x h`를 `(x, y)`로 옮긴다. 겹쳐도 옮기기 전 픽셀을 쓴다.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Copy {
    pub sx: u32,
    pub sy: u32,
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

/// 이보다 작은 이동은 찾지 않는다: 타일 차분이 더 싸다.
const MIN_ROWS: usize = 32;
const MIN_WIDTH: usize = 64;

fn row_hash(row: &[u8]) -> u64 {
    // FNV-1a를 8바이트씩.
    let mut h = 0xcbf29ce484222325u64;
    for c in row.chunks(8) {
        let mut v = [0u8; 8];
        v[..c.len()].copy_from_slice(c);
        h = (h ^ u64::from_le_bytes(v)).wrapping_mul(0x100000001b3);
    }
    h
}

fn flat(row: &[u8]) -> bool {
    row.chunks_exact(BPP).all(|p| p == &row[..BPP])
}

/// `prev`에서 `now`로 바뀐 사이에 세로로 옮겨진 덩어리. 화면 둘은 `width x height` BGRA.
pub fn find_scroll(prev: &[u8], now: &[u8], width: usize, height: usize) -> Option<Copy> {
    let stride = width * BPP;
    let row = |y: usize| y * stride..(y + 1) * stride;
    // 줄마다 바뀐 가로 범위. 다른 곳의 작은 변화(시계, 깜박이는 커서)가 범위를 넓히지 않도록, 바뀐 줄들의 가운데
    // 중앙값을 지나는 줄들만 묶는다.
    let mut spans = Vec::new();
    for y in 0..height {
        let (a, b) = (&prev[row(y)], &now[row(y)]);
        if a == b {
            continue;
        }
        let first = a.iter().zip(b).position(|(p, q)| p != q).unwrap_or(0) / BPP;
        let last = (stride - a.iter().rev().zip(b.iter().rev()).position(|(p, q)| p != q).unwrap_or(0) - 1) / BPP;
        spans.push((y, first, last + 1));
    }
    if spans.len() < MIN_ROWS {
        return None;
    }
    let mut centers: Vec<usize> = spans.iter().map(|&(_, a, b)| (a + b) / 2).collect();
    centers.sort_unstable();
    let c = centers[centers.len() / 2];
    let (mut y0, mut y1, mut x0, mut x1) = (usize::MAX, 0, usize::MAX, 0);
    for &(y, a, b) in spans.iter().filter(|&&(_, a, b)| a <= c && c < b) {
        y0 = y0.min(y);
        y1 = y + 1;
        x0 = x0.min(a);
        x1 = x1.max(b);
    }
    if y0 == usize::MAX || y1 - y0 < MIN_ROWS * 2 || x1 - x0 < MIN_WIDTH {
        return None;
    }
    let span = x0 * BPP..x1 * BPP;
    let part = |y: usize| -> std::ops::Range<usize> { y * stride + span.start..y * stride + span.end };
    let mut where_prev: HashMap<u64, usize> = HashMap::new();
    for y in y0..y1 {
        let p = &prev[part(y)];
        if !flat(p) {
            where_prev.entry(row_hash(p)).or_insert(y);
        }
    }
    let mut votes: HashMap<isize, usize> = HashMap::new();
    for y in y0..y1 {
        let n = &now[part(y)];
        if flat(n) {
            continue;
        }
        if let Some(&py) = where_prev.get(&row_hash(n)) {
            let d = py as isize - y as isize;
            if d != 0 {
                *votes.entry(d).or_default() += 1;
            }
        }
    }
    let (&d, &count) = votes.iter().max_by_key(|(d, c)| (**c, std::cmp::Reverse(d.unsigned_abs())))?;
    if count < MIN_ROWS / 2 {
        return None;
    }
    // now[y] == prev[y + d]인 가장 긴 연속 구간.
    let (mut best, mut run_start) = ((0, 0), None);
    for y in y0..=y1 {
        let ok = y < y1 && {
            let py = y as isize + d;
            py >= y0 as isize && py < y1 as isize && now[part(y)] == prev[part(py as usize)]
        };
        match (ok, run_start) {
            (true, None) => run_start = Some(y),
            (false, Some(s)) => {
                if y - s > best.1 - best.0 {
                    best = (s, y);
                }
                run_start = None;
            }
            _ => {}
        }
    }
    let (ya, yb) = best;
    if yb - ya < MIN_ROWS {
        return None;
    }
    Some(Copy { sx: x0 as u32, sy: (ya as isize + d) as u32, x: x0 as u32, y: ya as u32, w: (x1 - x0) as u32, h: (yb - ya) as u32 })
}

/// 기준 조각의 픽셀 수. 이만큼 가로로 이어진 픽셀이 같으면 같은 곳으로 본다.
const SEG: usize = 32;
/// 기준 조각을 고르는 간격.
const ANCHOR_STEP_Y: usize = 8;
const ANCHOR_STEP_X: usize = 48;
const BASE: u64 = 0x100000001b3;

fn px(buf: &[u8], stride: usize, x: usize, y: usize) -> u64 {
    let at = y * stride + x * BPP;
    u64::from(u32::from_le_bytes(buf[at..at + BPP].try_into().expect("four bytes")))
}

fn seg_hash(buf: &[u8], stride: usize, x: usize, y: usize) -> u64 {
    (0..SEG).fold(0u64, |h, i| h.wrapping_mul(BASE).wrapping_add(px(buf, stride, x + i, y) + 1))
}

/// `prev`에서 `now`로 바뀐 사이에 어느 방향으로든 옮겨진 덩어리(창 드래그). 바뀐 곳에서 기준 조각들을 골라 이전 화면의
/// 바뀐 곳을 굴림 해시로 훑어 같은 조각을 찾고, 가장 많이 나온 이동을 고른다. 그 이동을 낸 조각들을 감싼 사각형에서
/// 시작해, 바이트가 맞는 동안 네 변을 넓힌다.
pub fn find_move(prev: &[u8], now: &[u8], width: usize, height: usize) -> Option<Copy> {
    let stride = width * BPP;
    let (mut y0, mut y1, mut x0, mut x1) = (usize::MAX, 0, usize::MAX, 0);
    let mut spans = Vec::new();
    for y in 0..height {
        let (a, b) = (&prev[y * stride..(y + 1) * stride], &now[y * stride..(y + 1) * stride]);
        if a == b {
            continue;
        }
        let first = a.iter().zip(b).position(|(p, q)| p != q).unwrap_or(0) / BPP;
        let last = (stride - a.iter().rev().zip(b.iter().rev()).position(|(p, q)| p != q).unwrap_or(0) - 1) / BPP;
        y0 = y0.min(y);
        y1 = y + 1;
        x0 = x0.min(first);
        x1 = x1.max(last + 1);
        spans.push((y, first, last + 1));
    }
    if y0 == usize::MAX || y1 - y0 < MIN_ROWS || x1 - x0 < MIN_WIDTH {
        return None;
    }
    // 지금 화면의 바뀐 곳에서 기준 조각들. 한 가지 색만 있는 조각은 어디에나 맞으므로 뺀다.
    let mut anchors: HashMap<u64, Vec<(usize, usize)>> = HashMap::new();
    for y in (y0..y1).step_by(ANCHOR_STEP_Y) {
        for x in (x0..x1.saturating_sub(SEG)).step_by(ANCHOR_STEP_X) {
            let at = y * stride + x * BPP;
            if prev[at..at + SEG * BPP] == now[at..at + SEG * BPP] || flat(&now[at..at + SEG * BPP]) {
                continue;
            }
            let list = anchors.entry(seg_hash(now, stride, x, y)).or_default();
            if list.len() < 4 {
                list.push((x, y));
            }
        }
    }
    if anchors.len() < 4 {
        return None;
    }
    // 이전 화면의 바뀐 곳을 굴림 해시로 훑는다. 위치마다 해시 표를 찾으면 느리므로, 기준 조각 해시의 아래 16비트로
    // 만든 비트 집합에 걸린 것만 찾는다.
    let mut filter = vec![0u64; 1 << 10];
    for &k in anchors.keys() {
        filter[(k as usize >> 6) & 0x3ff] |= 1 << (k & 63);
    }
    let top = (0..SEG - 1).fold(1u64, |p, _| p.wrapping_mul(BASE));
    let mut votes: HashMap<(isize, isize), Vec<(usize, usize)>> = HashMap::new();
    // 옮겨진 것의 원래 자리는 이전 화면에서 바뀐 곳이므로, 바뀐 줄의 바뀐 가로 범위만 훑는다.
    for &(y, first, last) in &spans {
        if last - first < SEG {
            continue;
        }
        let mut h = seg_hash(prev, stride, first, y);
        for x in first..=last - SEG {
            if x > first {
                h = h.wrapping_sub((px(prev, stride, x - 1, y) + 1).wrapping_mul(top)).wrapping_mul(BASE).wrapping_add(px(prev, stride, x + SEG - 1, y) + 1);
            }
            if filter[(h as usize >> 6) & 0x3ff] & (1 << (h & 63)) == 0 {
                continue;
            }
            if let Some(list) = anchors.get(&h) {
                for &(ax, ay) in list {
                    let d = (x as isize - ax as isize, y as isize - ay as isize);
                    if d != (0, 0) {
                        votes.entry(d).or_default().push((ax, ay));
                    }
                }
            }
        }
    }
    let (&(dx, dy), found) = votes.iter().max_by_key(|(d, v)| (v.len(), std::cmp::Reverse(d.0.unsigned_abs() + d.1.unsigned_abs())))?;
    if found.len() < 6 {
        return None;
    }
    // 지금 화면 좌표의 사각형 [l, r) x [t, b)가 이전 화면의 같은 사각형 + (dx, dy)와 같은가.
    let same_row = |y: usize, l: usize, r: usize| {
        let sy = (y as isize + dy) as usize;
        let sl = (l as isize + dx) as usize;
        now[y * stride + l * BPP..y * stride + r * BPP] == prev[sy * stride + sl * BPP..sy * stride + (sl + r - l) * BPP]
    };
    let same_col = |x: usize, t: usize, b: usize| {
        let sx = (x as isize + dx) as usize;
        (t..b).all(|y| {
            let sy = (y as isize + dy) as usize;
            now[y * stride + x * BPP..y * stride + (x + 1) * BPP] == prev[sy * stride + sx * BPP..sy * stride + (sx + 1) * BPP]
        })
    };
    // 이동을 낸 조각들 가운데 가운데 것에서 시작해, 맞는 동안 넓힌다.
    let mut pts = found.clone();
    pts.sort_unstable();
    let (ax, ay) = pts[pts.len() / 2];
    let (mut l, mut r, mut t, mut b) = (ax, ax + SEG, ay, ay + 1);
    let fits_x = |v: isize| v >= 0 && v <= width as isize;
    let fits_y = |v: isize| v >= 0 && v <= height as isize;
    if !fits_x(l as isize + dx) || !fits_x(r as isize + dx) || !fits_y(t as isize + dy) || !fits_y(b as isize + dy) || !same_row(t, l, r) {
        return None;
    }
    loop {
        let mut grew = false;
        while t > 0 && fits_y(t as isize - 1 + dy) && same_row(t - 1, l, r) {
            t -= 1;
            grew = true;
        }
        while b < height && fits_y(b as isize + 1 + dy) && same_row(b, l, r) {
            b += 1;
            grew = true;
        }
        while l > 0 && fits_x(l as isize - 1 + dx) && same_col(l - 1, t, b) {
            l -= 1;
            grew = true;
        }
        while r < width && fits_x(r as isize + 1 + dx) && same_col(r, t, b) {
            r += 1;
            grew = true;
        }
        if !grew {
            break;
        }
    }
    if b - t < MIN_ROWS || r - l < MIN_WIDTH {
        return None;
    }
    Some(Copy { sx: (l as isize + dx) as u32, sy: (t as isize + dy) as u32, x: l as u32, y: t as u32, w: (r - l) as u32, h: (b - t) as u32 })
}

/// `c`를 `buf`(`width` 픽셀 폭)에 적용한다. 범위는 부른 쪽이 확인한다.
pub fn apply(buf: &mut [u8], width: usize, c: &Copy) {
    let stride = width * BPP;
    let (w, h) = (c.w as usize * BPP, c.h as usize);
    let block: Vec<u8> = (0..h).flat_map(|i| {
        let at = (c.sy as usize + i) * stride + c.sx as usize * BPP;
        buf[at..at + w].to_vec()
    }).collect();
    for (i, src) in block.chunks_exact(w).enumerate() {
        let at = (c.y as usize + i) * stride + c.x as usize * BPP;
        buf[at..at + w].copy_from_slice(src);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(w: usize, h: usize, off: usize) -> Vec<u8> {
        let mut b = vec![255u8; w * h * BPP];
        for y in 0..h {
            for x in 40..w - 40 {
                let v = ((x * 7) ^ ((y + off) * 13)).wrapping_mul(2654435761) >> 7;
                if v.is_multiple_of(5) {
                    b[(y * w + x) * BPP..][..BPP].copy_from_slice(&[(v % 251) as u8, 20, 20, 255]);
                }
            }
        }
        b
    }

    #[test]
    fn a_scrolled_region_is_found_and_copying_it_leaves_only_the_new_strip() {
        let (w, h) = (300, 400);
        let prev = text(w, h, 0);
        let now = text(w, h, 37);
        let c = find_scroll(&prev, &now, w, h).expect("a scroll");
        assert_eq!((c.sy as i64 - c.y as i64, c.x, c.w), (37, 40, (w - 80) as u32));
        assert_eq!(c.h as usize, h - 37);
        let mut moved = prev.clone();
        apply(&mut moved, w, &c);
        let differing = (0..h).filter(|&y| moved[y * w * BPP..(y + 1) * w * BPP] != now[y * w * BPP..(y + 1) * w * BPP]).count();
        assert_eq!(differing, 37, "only the rows that scrolled in remain");
    }

    #[test]
    fn a_small_change_elsewhere_does_not_hide_the_scroll() {
        let (w, h) = (300, 400);
        let prev = text(w, h, 0);
        let mut now = text(w, h, 20);
        // 왼쪽 위 시계: 바깥 여백의 8x8.
        for y in 0..8 {
            for x in 0..8 {
                now[(y * w + x) * BPP] = 1;
            }
        }
        let c = find_scroll(&prev, &now, w, h).expect("a scroll");
        assert_eq!(c.sy - c.y, 20, "the clock rows share the scroll rows, so the copy may also cover the flat margin");
    }

    #[test]
    fn a_dragged_window_is_found_in_both_directions() {
        let (w, h) = (500, 400);
        let desk = text(w, h, 0);
        let window = |buf: &mut Vec<u8>, wx: usize, wy: usize| {
            for y in 0..150 {
                for x in 0..200usize {
                    let v = ((x * 5) ^ (y * 11)).wrapping_mul(2246822519) >> 9;
                    let p = if y < 20 { [200, 120, 40, 255] } else { [(v % 253) as u8, (v % 7) as u8 * 30, 90, 255] };
                    buf[((wy + y) * w + wx + x) * BPP..][..BPP].copy_from_slice(&p);
                }
            }
        };
        let mut prev = desk.clone();
        window(&mut prev, 60, 50);
        let mut now = desk.clone();
        window(&mut now, 97, 81);
        let c = find_move(&prev, &now, w, h).expect("a move");
        assert_eq!((c.sx, c.sy, c.x, c.y), (60, 50, 97, 81));
        assert!(c.w >= 200 && c.h >= 150, "the whole window moves: {c:?}");
        let mut moved = prev.clone();
        apply(&mut moved, w, &c);
        let window_rows = (81..231).all(|y| moved[(y * w + 97) * BPP..(y * w + 297) * BPP] == now[(y * w + 97) * BPP..(y * w + 297) * BPP]);
        assert!(window_rows, "the window lands where it is now");
    }

    #[test]
    fn unrelated_changes_are_not_mistaken_for_a_scroll() {
        let (w, h) = (300, 400);
        assert!(find_scroll(&text(w, h, 0), &text(w, h, 0), w, h).is_none());
        let other: Vec<u8> = text(w, h, 0).iter().map(|b| b.wrapping_add(1)).collect();
        assert!(find_scroll(&text(w, h, 0), &other, w, h).is_none());
        assert!(find_move(&text(w, h, 0), &other, w, h).is_none());
    }
}
