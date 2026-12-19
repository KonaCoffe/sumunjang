//! `/etc/resolver/<domain>` 파일로 하는 split DNS. 첫 줄 표식으로 이 프로그램의 파일만 고르고 지운다.

use crate::dns::normalize_domain;
use crate::{Result, SplitDns};
use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;

const MARKER: &str = "# sumunjang";

pub struct ResolverDir {
    dir: PathBuf,
}

impl ResolverDir {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    /// 이 프로그램이 쓴 파일의 도메인 목록.
    pub fn owned(&self) -> Result<Vec<String>> {
        let rd = match fs::read_dir(&self.dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(vec![]),
            Err(e) => return Err(e.into()),
        };
        let mut out = vec![];
        for e in rd.flatten() {
            let ours = fs::read_to_string(e.path()).map(|t| t.starts_with(MARKER)).unwrap_or(false);
            if ours {
                out.push(e.file_name().to_string_lossy().into_owned());
            }
        }
        out.sort();
        Ok(out)
    }

    /// 원하는 상태로 맞춘다. 남이 만든 같은 이름의 파일은 덮어쓰지 않는다.
    pub fn apply(&self, dns: &SplitDns) -> Result<()> {
        let mut want: BTreeMap<String, String> = BTreeMap::new();
        for d in &dns.domains {
            if d.nameservers.is_empty() {
                continue;
            }
            let name = normalize_domain(&d.domain)?;
            let mut body = format!("{MARKER}: mesh-agent가 관리합니다. 고치지 마세요.\n");
            for ns in &d.nameservers {
                body.push_str(&format!("nameserver {ns}\n"));
            }
            want.insert(name, body);
        }
        let owned = self.owned()?;
        for name in owned.iter().filter(|n| !want.contains_key(*n)) {
            fs::remove_file(self.dir.join(name))?;
        }
        if want.is_empty() {
            return Ok(());
        }
        fs::create_dir_all(&self.dir)?;
        for (name, body) in &want {
            let path = self.dir.join(name);
            if path.exists() && !owned.contains(name) {
                tracing::warn!(domain = %name, "다른 프로그램의 resolver 파일이 있어 건너뜁니다");
                continue;
            }
            if fs::read_to_string(&path).ok().as_deref() != Some(body.as_str()) {
                fs::write(&path, body)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DnsDomain;

    fn dom(d: &str, ns: &str) -> DnsDomain {
        DnsDomain { domain: d.into(), nameservers: vec![ns.parse().unwrap()] }
    }

    #[test]
    fn writes_and_removes_only_owned() {
        let tmp = tempfile::tempdir().unwrap();
        let r = ResolverDir::new(tmp.path().join("resolver"));
        fs::create_dir_all(tmp.path().join("resolver")).unwrap();
        fs::write(tmp.path().join("resolver/corp.example"), "nameserver 10.0.0.53\n").unwrap();

        r.apply(&SplitDns { domains: vec![dom("Mesh.Sumunjang.Internal", "100.100.100.100"), dom("corp.example", "100.64.0.1")] }).unwrap();
        assert_eq!(r.owned().unwrap(), vec!["mesh.sumunjang.internal"]);
        let body = fs::read_to_string(tmp.path().join("resolver/mesh.sumunjang.internal")).unwrap();
        assert!(body.ends_with("nameserver 100.100.100.100\n"));
        // 남의 파일은 그대로
        assert_eq!(fs::read_to_string(tmp.path().join("resolver/corp.example")).unwrap(), "nameserver 10.0.0.53\n");

        r.apply(&SplitDns::default()).unwrap();
        assert!(r.owned().unwrap().is_empty());
        assert!(tmp.path().join("resolver/corp.example").exists());
    }

    #[test]
    fn rejects_path_like_domain() {
        let tmp = tempfile::tempdir().unwrap();
        let r = ResolverDir::new(tmp.path().to_path_buf());
        assert!(r.apply(&SplitDns { domains: vec![dom("../../etc/hosts", "1.1.1.1")] }).is_err());
    }
}
