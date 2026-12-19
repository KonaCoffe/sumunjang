//! Parses raw LIST and MLSD lines. suppaftp's own parsers drop setuid, setgid and sticky bits and
//! reject modes such as `02755`, so this parser reads the `ls -l` and MLSD
//! fields itself.

use term_session::Entry;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    /// Whether it points at a folder is for the caller to probe: listings do not say.
    Link,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub name: String,
    pub size: i64,
    /// `ls` permission string, empty unless the server's text parsed reliably.
    pub mode: String,
    pub mod_time: i64,
    pub kind: Kind,
}

impl Listed {
    pub fn into_entry(self) -> Entry {
        Entry {
            octal: perm_octal(&self.mode).unwrap_or_default(),
            name: self.name,
            size: self.size,
            mode: self.mode,
            mod_time: self.mod_time,
            is_dir: self.kind == Kind::Dir,
            is_link: self.kind == Kind::Link,
        }
    }
}

/// Entries of a listing. `now` (Unix seconds) resolves the year of `ls` dates that carry a time
/// instead of a year. Lines that are not entries (`total 4`, blanks, the `.` of MLSD) are dropped.
pub fn parse<S: AsRef<str>>(lines: &[S], now: i64) -> Vec<Listed> {
    lines
        .iter()
        .filter_map(|l| parse_line(l.as_ref().trim_end_matches(['\r', '\n']), now))
        .collect()
}

pub fn parse_line(line: &str, now: i64) -> Option<Listed> {
    parse_mlsd(line)
        .or_else(|| parse_ls(line, now))
        .or_else(|| parse_dos(line))
}

fn parse_mlsd(line: &str) -> Option<Listed> {
    let (facts, name) = line.split_once(' ')?;
    if !facts.contains('=') || !facts.contains(';') {
        return None;
    }
    let mut kind = Kind::File;
    let (mut size, mut mod_time, mut bits) = (0, 0, None);
    for fact in facts.split(';') {
        let (k, v) = fact.split_once('=').unwrap_or((fact, ""));
        let lower = v.to_ascii_lowercase();
        match k.to_ascii_lowercase().as_str() {
            "type" => match lower.as_str() {
                "dir" => kind = Kind::Dir,
                // The directory itself and its parent are not entries of it.
                "cdir" | "pdir" => return None,
                // ProFTPD says `type=OS.unix=symlink`, RFC 3659 examples `type=OS.unix=slink:/target`.
                t if t.starts_with("os.unix=slink") || t.starts_with("os.unix=symlink") => {
                    kind = Kind::Link
                }
                _ => {}
            },
            "os.unix" if lower.starts_with("slink") || lower.starts_with("symlink") => {
                kind = Kind::Link
            }
            "size" | "sizd" => size = v.parse().unwrap_or(0),
            "modify" => mod_time = parse_mlsd_time(v).unwrap_or(0),
            "unix.mode" => bits = u32::from_str_radix(v, 8).ok().filter(|n| *n <= 0o7777),
            _ => {}
        }
    }
    let mode = match bits {
        Some(b) => mode_string(
            match kind {
                Kind::Dir => 'd',
                Kind::Link => 'l',
                Kind::File => '-',
            },
            b,
        ),
        None => String::new(),
    };
    Some(Listed {
        name: name.to_owned(),
        size,
        mode,
        mod_time,
        kind,
    })
}

fn parse_mlsd_time(v: &str) -> Option<i64> {
    let digits = v.split('.').next()?;
    if digits.len() != 14 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n = |r: std::ops::Range<usize>| digits[r].parse::<i64>().ok();
    epoch(
        n(0..4)?,
        n(4..6)?,
        n(6..8)?,
        n(8..10)?,
        n(10..12)?,
        n(12..14)?,
    )
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

fn parse_ls(line: &str, now: i64) -> Option<Listed> {
    if line.len() < 11 || !b"-dlcbpsDL".contains(&line.as_bytes()[0]) {
        return None;
    }
    let perm = line.get(..10)?;
    let mut rest = &line[10..];
    // Servers append a marker for ACLs or SELinux contexts to the permission string.
    if rest.starts_with(['+', '.', '@']) {
        rest = &rest[1..];
    }
    // links, owner, group, size, month, day, time-or-year, name: find the date and read around it,
    // because device files print `major, minor` for the size and some servers omit the group.
    let toks = tokens(rest);
    let at = (2..toks.len().saturating_sub(2)).find(|&i| {
        let month = MONTHS.iter().any(|m| *m == toks[i].1);
        let day = toks[i + 1]
            .1
            .parse::<u32>()
            .is_ok_and(|d| (1..=31).contains(&d));
        let size = toks[i - 1]
            .1
            .trim_end_matches(',')
            .bytes()
            .all(|b| b.is_ascii_digit());
        month && day && size
    })?;
    let (month, day, when) = (toks[at].1, toks[at + 1].1, toks[at + 2]);
    let mod_time = ls_time(month, day, when.1, now)?;
    let after = &rest[when.0 + when.1.len()..];
    let mut name = after.strip_prefix(' ').unwrap_or(after);
    let kind = match line.as_bytes()[0] {
        b'd' => Kind::Dir,
        b'l' => Kind::Link,
        _ => Kind::File,
    };
    if kind == Kind::Link {
        name = name.split_once(" -> ").map_or(name, |(n, _)| n);
    }
    if name.is_empty() {
        return None;
    }
    Some(Listed {
        name: name.to_owned(),
        size: toks[at - 1].1.trim_end_matches(',').parse().unwrap_or(0),
        mode: if perm_octal(perm).is_some() {
            perm.to_owned()
        } else {
            String::new()
        },
        mod_time,
        kind,
    })
}

/// Whitespace separated words with their byte offsets, enough of them to cover the metadata columns.
fn tokens(s: &str) -> Vec<(usize, &str)> {
    let mut out = Vec::new();
    let mut start = None;
    for (i, c) in s.char_indices() {
        match (c == ' ', start) {
            (false, None) => start = Some(i),
            (true, Some(st)) => {
                out.push((st, &s[st..i]));
                start = None;
                if out.len() == 12 {
                    return out;
                }
            }
            _ => {}
        }
    }
    if let Some(st) = start {
        out.push((st, &s[st..]));
    }
    out
}

fn ls_time(month: &str, day: &str, when: &str, now: i64) -> Option<i64> {
    let m = MONTHS.iter().position(|x| *x == month)? as i64 + 1;
    let d: i64 = day.parse().ok()?;
    if let Some((h, min)) = when.split_once(':') {
        let (h, min): (i64, i64) = (h.parse().ok()?, min.parse().ok()?);
        let this_year = civil_from_days(now.div_euclid(86_400)).0;
        let t = epoch(this_year, m, d, h, min, 0)?;
        // No year means within the last six months, so a date still ahead of us is last year's.
        if t > now + 86_400 {
            return epoch(this_year - 1, m, d, h, min, 0);
        }
        Some(t)
    } else {
        epoch(when.parse().ok()?, m, d, 0, 0, 0)
    }
}

/// IIS style: `10-30-24  12:00PM       <DIR>          docs`.
fn parse_dos(line: &str) -> Option<Listed> {
    let toks = tokens(line);
    if toks.len() < 4 {
        return None;
    }
    let mut date = toks[0].1.split('-');
    let (mo, da, yr): (i64, i64, i64) = (
        date.next()?.parse().ok()?,
        date.next()?.parse().ok()?,
        date.next()?.parse().ok()?,
    );
    let t = toks[1].1;
    let pm = t.ends_with("PM");
    let (h, min) = t.get(..t.len().checked_sub(2)?)?.split_once(':')?;
    let (h, min): (i64, i64) = (h.parse().ok()?, min.parse().ok()?);
    let h = h % 12 + if pm { 12 } else { 0 };
    let year = if yr < 70 {
        2000 + yr
    } else if yr < 100 {
        1900 + yr
    } else {
        yr
    };
    let (kind, size) = match toks[2].1 {
        "<DIR>" => (Kind::Dir, 0),
        n => (Kind::File, n.parse().ok()?),
    };
    let name = line[toks[2].0 + toks[2].1.len()..].trim_start();
    if name.is_empty() {
        return None;
    }
    Some(Listed {
        name: name.to_owned(),
        size,
        mode: String::new(),
        mod_time: epoch(year, mo, da, h, min, 0)?,
        kind,
    })
}

/// Seconds since the Unix epoch for a UTC calendar time, `None` for an impossible one.
fn epoch(y: i64, mo: i64, d: i64, h: i64, mi: i64, s: i64) -> Option<i64> {
    if !(1..=12).contains(&mo) || h > 23 || mi > 59 || s > 60 {
        return None;
    }
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let in_month = match mo {
        2 => 28 + i64::from(leap),
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if !(1..=in_month).contains(&d) {
        return None;
    }
    // Howard Hinnant's days_from_civil.
    let y = if mo <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((mo + 9) % 12) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + h * 3600 + mi * 60 + s)
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

const SETUID: u32 = 0o4000;
const SETGID: u32 = 0o2000;
const STICKY: u32 = 0o1000;
const SPECIAL: [u32; 3] = [SETUID, SETGID, STICKY];

/// The octal form chmod takes (`755`, `4755`) for the last nine characters of an `ls` permission
/// string, `None` unless every character is valid for its place.
pub fn perm_octal(perm: &str) -> Option<String> {
    let b = perm.as_bytes();
    if b.len() < 9 {
        return None;
    }
    let p = &b[b.len() - 9..];
    let mut v = 0u32;
    for i in 0..3 {
        let (r, w, x) = (p[i * 3], p[i * 3 + 1], p[i * 3 + 2]);
        let mut d = 0;
        match r {
            b'r' => d |= 4,
            b'-' => {}
            _ => return None,
        }
        match w {
            b'w' => d |= 2,
            b'-' => {}
            _ => return None,
        }
        // `s` marks setuid in the owner and setgid in the group triple, `t` the sticky bit in the
        // other triple; the capital form means the execute bit is off.
        match (x, i) {
            (b'x', _) => d |= 1,
            (b'-', _) => {}
            (b's', 0 | 1) | (b't', 2) => {
                d |= 1;
                v |= SPECIAL[i];
            }
            (b'S', 0 | 1) | (b'T', 2) => v |= SPECIAL[i],
            _ => return None,
        }
        v |= d << (6 - 3 * i);
    }
    Some(format!("{v:03o}"))
}

/// `ls` permission string for `bits` led by `typ` (`-`, `d` or `l`).
pub fn mode_string(typ: char, bits: u32) -> String {
    let mut out: Vec<u8> = vec![b'-'; 10];
    out[0] = typ as u8;
    for i in 0..9 {
        if bits & (1 << (8 - i)) != 0 {
            out[1 + i] = b"rwx"[i % 3];
        }
    }
    for (g, bit) in SPECIAL.iter().enumerate() {
        if bits & bit == 0 {
            continue;
        }
        let pos = 3 + 3 * g;
        let (set, plain) = if g == 2 { (b't', b'T') } else { (b's', b'S') };
        out[pos] = if out[pos] == b'x' { set } else { plain };
    }
    String::from_utf8(out).expect("ascii")
}

#[cfg(test)]
mod tests {
    use super::*;

    // 2024-10-30 12:00:00 UTC
    const NOW: i64 = 1_730_289_600;

    fn modes(text: &str) -> Vec<(String, String)> {
        parse(&text.split_inclusive('\n').collect::<Vec<_>>(), NOW)
            .into_iter()
            .filter(|l| !l.mode.is_empty())
            .map(|l| (l.name, l.mode))
            .collect()
    }

    fn pairs(v: &[(&str, &str)]) -> Vec<(String, String)> {
        v.iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    }

    #[test]
    fn go_vector_ls_l() {
        let text = "drwxr-xr-x    2 1000     1000         4096 Oct 30 12:00 my dir\r\n\
                    -rw-r--r--    1 ftp      ftp            12 Oct 30  2023 a b.txt\r\n\
                    lrwxrwxrwx    1 ftp      ftp             5 Oct 30 12:00 link -> target\r\n";
        assert_eq!(
            modes(text),
            pairs(&[
                ("my dir", "drwxr-xr-x"),
                ("a b.txt", "-rw-r--r--"),
                ("link", "lrwxrwxrwx")
            ])
        );
    }

    #[test]
    fn go_vector_mlsd_unix_mode() {
        let text = "type=file;size=3;modify=20240101000000;unix.mode=0640; f.txt\r\n\
                    Type=dir;UNIX.mode=02775; d\r\n\
                    type=file;size=3;perm=r; nomode\r\n";
        assert_eq!(
            modes(text),
            pairs(&[("f.txt", "-rw-r-----"), ("d", "drwxrwsr-x")])
        );
        let all = parse(&text.split_inclusive('\n').collect::<Vec<_>>(), NOW);
        assert_eq!(all.len(), 3);
        assert_eq!(all[2].mode, "");
    }

    #[test]
    fn go_vector_windows_style_has_no_mode() {
        let all = parse(
            &["10-30-24  12:00PM       <DIR>          docs", "total 4", ""],
            NOW,
        );
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].name, "docs");
        assert_eq!(all[0].kind, Kind::Dir);
        assert_eq!(all[0].mode, "");
        assert_eq!(all[0].mod_time, 1_730_289_600);
    }

    #[test]
    fn special_bits_survive_in_ls_lines() {
        let text = "-rwsr-xr-x 1 root root 100 Jan  2  2020 su\n\
                    drwxr-sr-x 2 root root 4096 Jan  2  2020 shared\n\
                    drwxrwxrwt 2 root root 4096 Jan  2  2020 tmp\n\
                    -rwSr--r-- 1 root root 1 Jan  2  2020 nox\n\
                    drwxr-Sr-x 2 root root 4096 Jan  2  2020 gnox\n\
                    drwxrwxrwT 2 root root 4096 Jan  2  2020 onox\n";
        let got: Vec<_> = parse(&text.split_inclusive('\n').collect::<Vec<_>>(), NOW)
            .into_iter()
            .map(|l| (l.name.clone(), l.into_entry().octal))
            .collect();
        assert_eq!(
            got,
            pairs(&[
                ("su", "4755"),
                ("shared", "2755"),
                ("tmp", "1777"),
                ("nox", "4644"),
                ("gnox", "2745"),
                ("onox", "1776"),
            ])
        );
    }

    #[test]
    fn mlsd_modes_that_suppaftp_rejects() {
        let text = "type=dir;unix.mode=02755; sg\n\
                    type=file;size=7;unix.mode=04755;modify=20240101000000; su\n\
                    type=file;unix.mode=01777; st\n\
                    type=file;unix.mode=0777777; toolarge\n\
                    type=file;unix.mode=zz; junk\n";
        let all = parse(&text.split_inclusive('\n').collect::<Vec<_>>(), NOW);
        let e: Vec<_> = all
            .iter()
            .map(|l| (l.name.as_str(), l.mode.as_str()))
            .collect();
        assert_eq!(
            e,
            [
                ("sg", "drwxr-sr-x"),
                ("su", "-rwsr-xr-x"),
                ("st", "-rwxrwxrwt"),
                ("toolarge", ""),
                ("junk", "")
            ]
        );
        assert_eq!(all[1].size, 7);
        assert_eq!(all[1].mod_time, 1_704_067_200);
        assert_eq!(all[0].clone().into_entry().octal, "2755");
    }

    #[test]
    fn mlsd_skips_self_and_parent_and_marks_links() {
        let text = "type=cdir;modify=20240101000000; .\n\
                    type=pdir;modify=20240101000000; ..\n\
                    type=OS.unix=slink:/etc;unix.mode=0777; etc-link\n\
                    type=file;os.unix=slink:x;unix.mode=0777; other\n";
        let all = parse(&text.split_inclusive('\n').collect::<Vec<_>>(), NOW);
        assert_eq!(all.len(), 2);
        assert!(
            all.iter()
                .all(|l| l.kind == Kind::Link && l.mode == "lrwxrwxrwx")
        );
        let e = all[0].clone().into_entry();
        assert!(e.is_link && !e.is_dir);
        assert_eq!(e.octal, "777");
    }

    // Captured from ProFTPD 1.3.8d.
    #[test]
    fn proftpd_mlsd_output() {
        let lines = [
            "modify=20261030052458;perm=flcdmpe;type=cdir;unique=81UF4FA;UNIX.group=1000;UNIX.groupname=tester;UNIX.mode=02755;UNIX.owner=1000;UNIX.ownername=tester; .",
            "modify=20261030052458;perm=adfr;size=2;type=OS.unix=symlink;unique=81UF290;UNIX.group=1000;UNIX.groupname=tester;UNIX.mode=0777;UNIX.owner=0;UNIX.ownername=tester; dirlink",
            "modify=20261030052458;perm=fle;type=dir;unique=81UF290;UNIX.group=1000;UNIX.groupname=tester;UNIX.mode=02755;UNIX.owner=0;UNIX.ownername=tester; sg",
        ];
        let all = parse(&lines, NOW);
        let e: Vec<_> = all
            .iter()
            .map(|l| (l.name.as_str(), l.kind, l.mode.as_str()))
            .collect();
        assert_eq!(
            e,
            [
                ("dirlink", Kind::Link, "lrwxrwxrwx"),
                ("sg", Kind::Dir, "drwxr-sr-x")
            ]
        );
    }

    #[test]
    fn links_and_names_with_spaces() {
        let all = parse(
            &[
                "lrwxrwxrwx    1 ftp      ftp             5 Oct 30 12:00 my link -> some target -> x",
                "-rw-r--r--    1 ftp      ftp            12 Oct 30  2023  leading space.txt",
                "-rw-r--r--    1 ftp      ftp            12 Oct 30  2023 -> arrow.txt",
            ],
            NOW,
        );
        assert_eq!(all[0].name, "my link");
        assert_eq!(all[0].kind, Kind::Link);
        assert_eq!(all[1].name, " leading space.txt");
        assert_eq!(all[2].name, "-> arrow.txt");
        assert_eq!(all[2].kind, Kind::File);
    }

    #[test]
    fn year_guess_and_dates() {
        let all = parse(
            &[
                "-rw-r--r-- 1 a b 1 Oct 30 12:00 now",
                "-rw-r--r-- 1 a b 1 Dec 25 08:30 lastyear",
                "-rw-r--r-- 1 a b 1 Feb 29  2024 leap",
                "-rw-r--r-- 1 a b 1 Feb 30  2024 impossible",
            ],
            NOW,
        );
        assert_eq!(all[0].mod_time, NOW);
        assert_eq!(all[1].mod_time, 1_703_493_000);
        assert_eq!(all[2].mod_time, 1_709_164_800);
        assert_eq!(all.len(), 3, "an impossible date is not an entry");
    }

    #[test]
    fn unusual_ls_shapes() {
        let all = parse(
            &[
                "crw-rw-rw-   1 root root 1, 3 Jan  1  2020 null",
                "-rw-r--r--+ 1 u g 9 Jan  1  2020 acl.txt",
                "-rw-r--r-- 1 u 9 Jan  1  2020 nogroup.txt",
                "total 12",
                "drwxr-xr-x",
                "random text that is not a listing",
            ],
            NOW,
        );
        let e: Vec<_> = all
            .iter()
            .map(|l| (l.name.as_str(), l.size, l.mode.as_str()))
            .collect();
        assert_eq!(
            e,
            [
                ("null", 3, "crw-rw-rw-"),
                ("acl.txt", 9, "-rw-r--r--"),
                ("nogroup.txt", 9, "-rw-r--r--")
            ]
        );
    }

    #[test]
    fn mode_helpers_round_trip() {
        for bits in [
            0o640, 0o755, 0o4755, 0o2755, 0o1777, 0o6000, 0o7777, 0, 0o111,
        ] {
            let s = mode_string('-', bits);
            assert_eq!(
                perm_octal(&s).as_deref(),
                Some(format!("{bits:03o}").as_str()),
                "{s}"
            );
        }
        assert_eq!(mode_string('d', 0o755), "drwxr-xr-x");
        assert_eq!(perm_octal("rwxr-xr-x").as_deref(), Some("755"));
        assert_eq!(perm_octal("-rwxr-xr-t").as_deref(), Some("1755"));
        for bad in [
            "",
            "-rwxr-xr",
            "-rwxr-xr-q",
            "-rwxrwxrws",
            "-twxr-xr-x",
            "-rwxr-xr-s",
        ] {
            assert_eq!(perm_octal(bad), None, "{bad}");
        }
    }
}
