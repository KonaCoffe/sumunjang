//! Unix permission words as the UI shows and sets them.

const TYPE_MASK: u32 = 0o170_000;
const SPECIAL: [u32; 3] = [0o4000, 0o2000, 0o1000];

/// The `ls -l` string for an SFTP `permissions` word, which carries the file type in its upper bits.
pub fn mode_string(permissions: u32) -> String {
    let kind = match permissions & TYPE_MASK {
        0o040_000 => 'd',
        0o120_000 => 'l',
        0o020_000 => 'c',
        0o060_000 => 'b',
        0o010_000 => 'p',
        0o140_000 => 's',
        _ => '-',
    };
    let mut out = [kind, '-', '-', '-', '-', '-', '-', '-', '-', '-'];
    for (i, slot) in out[1..].iter_mut().enumerate() {
        if permissions & (1 << (8 - i)) != 0 {
            *slot = ['r', 'w', 'x'][i % 3];
        }
    }
    for (group, bit) in SPECIAL.into_iter().enumerate() {
        if permissions & bit == 0 {
            continue;
        }
        let pos = 3 + 3 * group;
        let (set, plain) = if group == 2 { ('t', 'T') } else { ('s', 'S') };
        out[pos] = if out[pos] == 'x' { set } else { plain };
    }
    out.iter().collect()
}

/// The digits chmod takes: `755`, `4755`. The type bits are masked out.
pub fn octal(permissions: u32) -> String {
    format!("{:03o}", permissions & 0o7777)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_and_octal_ignore_the_type_bits_but_keep_the_special_ones() {
        assert_eq!(mode_string(0o100_755), "-rwxr-xr-x");
        assert_eq!(mode_string(0o040_750), "drwxr-x---");
        assert_eq!(mode_string(0o120_777), "lrwxrwxrwx");
        assert_eq!(mode_string(0o104_755), "-rwsr-xr-x");
        assert_eq!(mode_string(0o102_644), "-rw-r-Sr--");
        assert_eq!(mode_string(0o041_777), "drwxrwxrwt");
        assert_eq!(mode_string(0o041_776), "drwxrwxrwT");
        assert_eq!(octal(0o104_755), "4755");
        assert_eq!(octal(0o100_644), "644");
        assert_eq!(octal(0o040_007), "007");
    }
}
