//! Fitting the screen to the viewer's window before it is sent, so text stays sharp instead of being squeezed by the viewer.

use crate::codec::BPP;

/// The size to send for a screen of `sw`x`sh` when the viewer can show at most `view` pixels. The screen is only ever
/// made smaller, and keeps its aspect ratio.
pub fn fit(sw: u32, sh: u32, view: Option<(u32, u32)>) -> (u32, u32) {
    let Some((vw, vh)) = view.filter(|&(w, h)| w > 0 && h > 0) else { return (sw, sh) };
    if sw == 0 || sh == 0 || (sw <= vw && sh <= vh) {
        return (sw, sh);
    }
    let scale = (f64::from(vw) / f64::from(sw)).min(f64::from(vh) / f64::from(sh));
    let dim = |v: u32| ((f64::from(v) * scale).floor() as u32).max(1);
    (dim(sw), dim(sh))
}

/// Maps a position in the sent picture back to the real screen.
pub fn to_screen(v: i32, sent: u32, screen: u32) -> i32 {
    if sent == 0 || sent == screen {
        return v;
    }
    (i64::from(v) * i64::from(screen) / i64::from(sent)) as i32
}

/// Averages every source pixel into the destination pixel it falls in (a box filter). BGRA in and out, alpha forced opaque.
pub fn downscale(src: &[u8], sw: usize, sh: usize, dw: usize, dh: usize) -> Vec<u8> {
    assert_eq!(src.len(), sw * sh * BPP, "source does not match its size");
    assert!(dw > 0 && dh > 0 && dw <= sw && dh <= sh, "destination must be smaller than the source");
    let mut out = vec![0u8; dw * dh * BPP];
    for dy in 0..dh {
        let (y0, y1) = (dy * sh / dh, ((dy + 1) * sh / dh).max(dy * sh / dh + 1));
        for dx in 0..dw {
            let (x0, x1) = (dx * sw / dw, ((dx + 1) * sw / dw).max(dx * sw / dw + 1));
            let (mut b, mut g, mut r) = (0u32, 0u32, 0u32);
            for y in y0..y1 {
                let row = &src[(y * sw + x0) * BPP..(y * sw + x1) * BPP];
                for px in row.chunks_exact(BPP) {
                    b += u32::from(px[0]);
                    g += u32::from(px[1]);
                    r += u32::from(px[2]);
                }
            }
            let n = ((y1 - y0) * (x1 - x0)) as u32;
            let o = (dy * dw + dx) * BPP;
            out[o] = (b / n) as u8;
            out[o + 1] = (g / n) as u8;
            out[o + 2] = (r / n) as u8;
            out[o + 3] = 0xff;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_screen_that_fits_is_sent_as_it_is() {
        assert_eq!(fit(1920, 1080, None), (1920, 1080));
        assert_eq!(fit(1920, 1080, Some((0, 0))), (1920, 1080));
        assert_eq!(fit(1920, 1080, Some((3000, 2000))), (1920, 1080));
        assert_eq!(fit(1920, 1080, Some((1920, 1080))), (1920, 1080));
    }

    #[test]
    fn a_larger_screen_shrinks_to_the_window_keeping_its_aspect() {
        assert_eq!(fit(2880, 1800, Some((1440, 1000))), (1440, 900));
        assert_eq!(fit(2880, 1800, Some((2000, 450))), (720, 450));
        assert_eq!(fit(2, 2, Some((1, 1))), (1, 1));
    }

    #[test]
    fn positions_map_back_to_the_screen() {
        assert_eq!(to_screen(10, 1440, 2880), 20);
        assert_eq!(to_screen(1439, 1440, 2880), 2878);
        assert_eq!(to_screen(10, 100, 100), 10);
        assert_eq!(to_screen(10, 0, 100), 10);
        assert_eq!(to_screen(-3, 100, 200), -6);
    }

    #[test]
    fn downscaling_averages_each_block() {
        // 2x2 -> 1x1: B 0,2,4,6 average 3.
        let src: Vec<u8> = [0u8, 10, 20, 7, 2, 12, 22, 7, 4, 14, 24, 7, 6, 16, 26, 7].to_vec();
        assert_eq!(downscale(&src, 2, 2, 1, 1), vec![3, 13, 23, 0xff]);
    }

    #[test]
    fn a_flat_color_stays_flat_at_any_ratio() {
        let src = [40u8, 80, 120, 255].repeat(7 * 5);
        let out = downscale(&src, 7, 5, 3, 2);
        assert_eq!(out.len(), 3 * 2 * BPP);
        assert!(out.chunks_exact(BPP).all(|p| p == [40, 80, 120, 255]));
    }

    #[test]
    fn every_source_pixel_lands_in_some_block() {
        let (sw, sh, dw, dh) = (2880usize, 1800usize, 1440usize, 900usize);
        let src = vec![9u8; sw * sh * BPP];
        let out = downscale(&src, sw, sh, dw, dh);
        assert!(out.chunks_exact(BPP).all(|p| p == [9, 9, 9, 255]));
    }
}
