//! `mesh-gateway`: 출구 노드 역할(설계 3.5 "출구 노드 쪽 강제").
//!
//! 출구 노드는 서버가 내려준 [`EgressGrant`] 조합표(`NetMap::egress_grants`)대로만 패킷을 전달한다.
//! 그래야 출구 노드가 범용 프록시가 되지 않는다. 강제는 두 겹이다.
//! 1. 엔진(`engine-mesh`)이 복호화한 패킷 중 조합표에 맞는 것만 가상 어댑터로 넘긴다.
//! 2. 이 crate가 OS 전달 규칙을 만든다. 어댑터에서 들어온 패킷은 조합표에 맞을 때만 전달하고
//!    (`nat: true`면 SNAT), 나머지와 밖에서 메시로 들어오는 새 연결은 버린다.
//!
//! 구성
//! - [`GatewayPlan`]: 조합표를 줄로 펼친 것. 순수 값이다.
//! - [`nft_ruleset`], [`iptables_restore`]: 규칙 텍스트를 만드는 순수 함수. 시험은 이 텍스트로 한다.
//! - [`GatewayBackend`]: 실제 적용. Linux는 [`NftBackend`](`nft -f -`), nftables가 없으면 [`IptablesBackend`]
//!   (`iptables-restore --noflush` + 점프 규칙). 다른 OS는 [`native`]가 `Unsupported`.
//! - [`ExitNodeRole`]: 맵이 바뀔 때마다 부르면 조합표가 바뀐 경우에만 다시 적용한다. 조합표가 비면 규칙을 지운다.
//!
//! 원칙
//! - 기본 거부: 조합표가 없거나 비었으면 어떤 전달도 허용하지 않는다.
//! - 0/0, ::/0 목적지는 조합으로 치지 않는다(설계 결정: 모든 트래픽을 보내지 않는다).
//! - 이 프로그램이 만든 테이블(`sumunjang_gateway`)만 바꾸고 지운다.

use ipnet::IpNet;
use mesh_proto::policy::EgressGrant;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::io::Write as _;
use std::net::IpAddr;
use std::process::{Command, Stdio};

#[derive(Debug, thiserror::Error)]
pub enum GatewayError {
    #[error("잘못된 설정: {0}")]
    InvalidConfig(String),
    #[error("명령 실패: {cmd}: {detail}")]
    Command { cmd: String, detail: String },
    #[error("입출력 오류: {0}")]
    Io(#[from] std::io::Error),
    #[error("이 플랫폼에서 지원하지 않습니다: {0}")]
    Unsupported(&'static str),
}

pub type Result<T> = std::result::Result<T, GatewayError>;

/// 출구 노드의 OS 쪽 설정.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayConfig {
    /// 메시 가상 어댑터 이름(예: `sumunjang0`).
    pub tun: String,
    /// 밖으로 나가는 인터페이스. 있으면 SNAT를 이 인터페이스로 나갈 때만 한다. 없으면 어댑터가 아닌 모든 인터페이스.
    pub wan: Option<String>,
    /// nftables 테이블 이름(`inet` 계열). 이 이름의 테이블만 만들고 지운다.
    pub table: String,
}

impl GatewayConfig {
    pub fn new(tun: impl Into<String>) -> Self {
        Self { tun: tun.into(), wan: None, table: "sumunjang_gateway".into() }
    }

    /// 인터페이스·테이블 이름이 규칙 텍스트를 깨뜨리지 못하게 막는다.
    pub fn validate(&self) -> Result<()> {
        fn ifname_ok(s: &str) -> bool {
            !s.is_empty() && s.len() <= 15 && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        }
        if !ifname_ok(&self.tun) {
            return Err(GatewayError::InvalidConfig(format!("어댑터 이름 '{}'", self.tun)));
        }
        if let Some(w) = &self.wan {
            if !ifname_ok(w) || w == &self.tun {
                return Err(GatewayError::InvalidConfig(format!("밖 인터페이스 이름 '{w}'")));
            }
        }
        if self.table.is_empty() || self.table.len() > 32 || !self.table.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err(GatewayError::InvalidConfig(format!("테이블 이름 '{}'", self.table)));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Family {
    V4,
    V6,
}

fn family(n: &IpNet) -> Family {
    match n {
        IpNet::V4(_) => Family::V4,
        IpNet::V6(_) => Family::V6,
    }
}

/// 전달 규칙 한 줄: 이 출발 주소들에서 이 목적지들로 가는 것을 전달한다(같은 주소 계열끼리만).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Forward {
    pub rule_id: String,
    pub family: Family,
    pub src: Vec<IpNet>,
    pub dst: Vec<IpNet>,
    pub snat: bool,
}

/// 조합표를 주소 계열별 줄로 펼친 것. 같은 입력이면 같은 결과(정렬·중복 제거)라 바뀜 비교에 쓸 수 있다.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GatewayPlan {
    pub forwards: Vec<Forward>,
}

impl GatewayPlan {
    pub fn from_grants(grants: &[EgressGrant]) -> Self {
        let mut out: BTreeSet<Forward> = BTreeSet::new();
        for g in grants {
            for fam in [Family::V4, Family::V6] {
                let pick = |v: &[IpNet], drop_default: bool| -> Vec<IpNet> {
                    let s: BTreeSet<IpNet> = v
                        .iter()
                        .map(|n| n.trunc())
                        .filter(|n| family(n) == fam && !(drop_default && n.prefix_len() == 0))
                        .collect();
                    s.into_iter().collect()
                };
                let src = pick(&g.src, true);
                let dst = pick(&g.dst, true);
                if !src.is_empty() && !dst.is_empty() {
                    out.insert(Forward { rule_id: g.rule_id.clone(), family: fam, src, dst, snat: g.snat });
                }
            }
        }
        Self { forwards: out.into_iter().collect() }
    }

    pub fn is_empty(&self) -> bool {
        self.forwards.is_empty()
    }

    /// 이 (출발, 목적지)를 전달하나. 규칙 텍스트와 같은 판정이다.
    pub fn allows(&self, src: IpAddr, dst: IpAddr) -> bool {
        self.forwards.iter().any(|f| f.src.iter().any(|n| n.contains(&src)) && f.dst.iter().any(|n| n.contains(&dst)))
    }

    /// SNAT 대상인가.
    pub fn snat(&self, src: IpAddr, dst: IpAddr) -> bool {
        self.forwards
            .iter()
            .any(|f| f.snat && f.src.iter().any(|n| n.contains(&src)) && f.dst.iter().any(|n| n.contains(&dst)))
    }

    pub fn families(&self) -> BTreeSet<Family> {
        self.forwards.iter().map(|f| f.family).collect()
    }
}

fn set(v: &[IpNet]) -> String {
    let items: Vec<String> = v.iter().map(|n| n.to_string()).collect();
    format!("{{ {} }}", items.join(", "))
}

fn sel(f: &Forward) -> String {
    let kw = match f.family {
        Family::V4 => "ip",
        Family::V6 => "ip6",
    };
    format!("{kw} saddr {} {kw} daddr {}", set(&f.src), set(&f.dst))
}

/// nftables 규칙(`nft -f -` 입력). 테이블을 통째로 바꾼다: 먼저 비어 있는 테이블을 선언하고 지운 뒤 다시 만든다.
///
/// 계획이 비어 있어도 어댑터에서 들어오는 전달은 모두 버리는 테이블을 만든다(기본 거부).
/// 규칙을 아예 없애려면 [`nft_delete`]를 쓴다.
pub fn nft_ruleset(plan: &GatewayPlan, cfg: &GatewayConfig) -> Result<String> {
    cfg.validate()?;
    let (t, tun) = (&cfg.table, &cfg.tun);
    let mut s = String::new();
    let _ = writeln!(s, "# sumunjang 출구 노드 규칙(mesh-gateway가 만듦). 손으로 고치지 마세요.");
    let _ = writeln!(s, "table inet {t}");
    let _ = writeln!(s, "delete table inet {t}");
    let _ = writeln!(s, "table inet {t} {{");
    let _ = writeln!(s, "  chain forward {{");
    let _ = writeln!(s, "    type filter hook forward priority filter - 5; policy accept;");
    for f in &plan.forwards {
        let _ = writeln!(s, "    iifname \"{tun}\" {} accept comment \"{}\"", sel(f), comment(&f.rule_id));
    }
    let _ = writeln!(s, "    iifname \"{tun}\" counter drop comment \"sumunjang: deny outside grants\"");
    let _ = writeln!(s, "    oifname \"{tun}\" ct state established,related accept");
    let _ = writeln!(s, "    oifname \"{tun}\" counter drop comment \"sumunjang: deny new inbound to mesh\"");
    let _ = writeln!(s, "  }}");
    let _ = writeln!(s, "  chain postrouting {{");
    let _ = writeln!(s, "    type nat hook postrouting priority srcnat; policy accept;");
    for f in plan.forwards.iter().filter(|f| f.snat) {
        let out = match &cfg.wan {
            Some(w) => format!("oifname \"{w}\""),
            None => format!("oifname != \"{tun}\""),
        };
        let _ = writeln!(s, "    iifname \"{tun}\" {out} {} masquerade comment \"{}\"", sel(f), comment(&f.rule_id));
    }
    let _ = writeln!(s, "  }}");
    let _ = writeln!(s, "}}");
    Ok(s)
}

/// 테이블을 지우는 입력(있을 때만 지워지도록 먼저 선언한다).
pub fn nft_delete(cfg: &GatewayConfig) -> Result<String> {
    cfg.validate()?;
    Ok(format!("table inet {t}\ndelete table inet {t}\n", t = cfg.table))
}

/// 규칙 ID를 주석에 넣을 때 따옴표·제어 문자를 뺀다.
fn comment(id: &str) -> String {
    let c: String = id.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':')).take(64).collect();
    format!("sumunjang rule {c}")
}

/// nftables가 없는 배포판용 `iptables-restore --noflush`(IPv4) 또는 `ip6tables-restore --noflush`(IPv6) 입력.
///
/// 이 프로그램의 체인(`SUMUNJANG-GW`, `SUMUNJANG-GW-NAT`)만 비우고 다시 채운다. FORWARD·POSTROUTING에서 이 체인으로
/// 뛰는 규칙 한 줄은 적용하는 쪽(백엔드)이 한 번만 넣는다.
pub fn iptables_restore(plan: &GatewayPlan, cfg: &GatewayConfig, fam: Family) -> Result<String> {
    cfg.validate()?;
    let tun = &cfg.tun;
    let mut s = String::new();
    let _ = writeln!(s, "*filter");
    let _ = writeln!(s, ":SUMUNJANG-GW - [0:0]");
    let _ = writeln!(s, "-F SUMUNJANG-GW");
    for f in plan.forwards.iter().filter(|f| f.family == fam) {
        for src in &f.src {
            for dst in &f.dst {
                let _ = writeln!(s, "-A SUMUNJANG-GW -i {tun} -s {src} -d {dst} -j ACCEPT");
            }
        }
    }
    let _ = writeln!(s, "-A SUMUNJANG-GW -i {tun} -j DROP");
    let _ = writeln!(s, "-A SUMUNJANG-GW -o {tun} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT");
    let _ = writeln!(s, "-A SUMUNJANG-GW -o {tun} -j DROP");
    let _ = writeln!(s, "COMMIT");
    let _ = writeln!(s, "*nat");
    let _ = writeln!(s, ":SUMUNJANG-GW-NAT - [0:0]");
    let _ = writeln!(s, "-F SUMUNJANG-GW-NAT");
    for f in plan.forwards.iter().filter(|f| f.family == fam && f.snat) {
        let out = match &cfg.wan {
            Some(w) => format!("-o {w}"),
            None => format!("! -o {tun}"),
        };
        for src in &f.src {
            for dst in &f.dst {
                let _ = writeln!(s, "-A SUMUNJANG-GW-NAT -i {tun} {out} -s {src} -d {dst} -j MASQUERADE");
            }
        }
    }
    let _ = writeln!(s, "COMMIT");
    Ok(s)
}

/// OS에 규칙을 적용하는 창구. 같은 입력에 여러 번 불려도 결과가 같아야 한다.
pub trait GatewayBackend: Send + Sync {
    fn apply(&self, plan: &GatewayPlan, cfg: &GatewayConfig) -> Result<()>;
    /// 이 프로그램이 만든 규칙을 모두 지운다.
    fn clear(&self, cfg: &GatewayConfig) -> Result<()>;
}

/// Linux nftables. `nft -f -`로 테이블을 통째로 바꾸고, 계획에 있는 주소 계열의 IP 전달(sysctl)을 켠다.
/// IP 전달은 끄지 않는다(다른 프로그램이 켜 두었을 수 있다). 대신 이 테이블이 어댑터 쪽 전달을 기본 거부한다.
#[derive(Debug, Clone)]
pub struct NftBackend {
    pub nft: String,
    /// sysctl 파일을 쓸지(시험·컨테이너에서는 끌 수 있다).
    pub set_forwarding: bool,
}

impl Default for NftBackend {
    fn default() -> Self {
        Self { nft: "nft".into(), set_forwarding: true }
    }
}

impl NftBackend {
    fn run(&self, input: &str) -> Result<()> {
        let mut child = Command::new(&self.nft)
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| GatewayError::Command { cmd: self.nft.clone(), detail: e.to_string() })?;
        child.stdin.take().expect("stdin piped").write_all(input.as_bytes())?;
        let out = child.wait_with_output()?;
        if !out.status.success() {
            return Err(GatewayError::Command {
                cmd: format!("{} -f -", self.nft),
                detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
            });
        }
        Ok(())
    }
}

impl GatewayBackend for NftBackend {
    fn apply(&self, plan: &GatewayPlan, cfg: &GatewayConfig) -> Result<()> {
        let text = nft_ruleset(plan, cfg)?;
        if self.set_forwarding {
            enable_forwarding(plan)?;
        }
        self.run(&text)
    }

    fn clear(&self, cfg: &GatewayConfig) -> Result<()> {
        self.run(&nft_delete(cfg)?)
    }
}

/// iptables 계열에서 실행할 한 단계. 순수 값이라 시험은 이 목록으로 한다.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IptStep {
    /// `<restore> --noflush`에 규칙 텍스트를 넣는다(이 프로그램의 체인만 비우고 다시 채운다).
    Restore { program: &'static str, input: String },
    /// 점프 규칙이 없을 때만 맨 앞에 넣는다(`-C`로 보고 없으면 `-I <chain> 1`).
    EnsureJump { program: &'static str, table: &'static str, chain: &'static str, target: &'static str },
    /// 점프 규칙을 지운다(없으면 무시).
    DeleteJump { program: &'static str, table: &'static str, chain: &'static str, target: &'static str },
    /// 체인을 비우고 지운다(없으면 무시).
    DropChain { program: &'static str, table: &'static str, chain: &'static str },
}

fn ipt_programs(fam: Family) -> (&'static str, &'static str) {
    match fam {
        Family::V4 => ("iptables", "iptables-restore"),
        Family::V6 => ("ip6tables", "ip6tables-restore"),
    }
}

/// 적용 단계. 두 주소 계열 모두에 체인을 만든다(계획에 없는 계열도 어댑터 쪽 전달은 기본 거부).
pub fn iptables_apply_steps(plan: &GatewayPlan, cfg: &GatewayConfig) -> Result<Vec<IptStep>> {
    let mut steps = vec![];
    for fam in [Family::V4, Family::V6] {
        let (ipt, restore) = ipt_programs(fam);
        steps.push(IptStep::Restore { program: restore, input: iptables_restore(plan, cfg, fam)? });
        steps.push(IptStep::EnsureJump { program: ipt, table: "filter", chain: "FORWARD", target: "SUMUNJANG-GW" });
        steps.push(IptStep::EnsureJump { program: ipt, table: "nat", chain: "POSTROUTING", target: "SUMUNJANG-GW-NAT" });
    }
    Ok(steps)
}

/// 지우는 단계: 점프 규칙을 먼저 빼고 체인을 지운다.
pub fn iptables_clear_steps() -> Vec<IptStep> {
    let mut steps = vec![];
    for fam in [Family::V4, Family::V6] {
        let (ipt, _) = ipt_programs(fam);
        steps.push(IptStep::DeleteJump { program: ipt, table: "filter", chain: "FORWARD", target: "SUMUNJANG-GW" });
        steps.push(IptStep::DeleteJump { program: ipt, table: "nat", chain: "POSTROUTING", target: "SUMUNJANG-GW-NAT" });
        steps.push(IptStep::DropChain { program: ipt, table: "filter", chain: "SUMUNJANG-GW" });
        steps.push(IptStep::DropChain { program: ipt, table: "nat", chain: "SUMUNJANG-GW-NAT" });
    }
    steps
}

fn run_cmd(program: &str, args: &[&str], stdin: Option<&str>) -> Result<()> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| GatewayError::Command { cmd: program.into(), detail: e.to_string() })?;
    if let (Some(text), Some(mut pipe)) = (stdin, child.stdin.take()) {
        pipe.write_all(text.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        return Err(GatewayError::Command {
            cmd: format!("{program} {}", args.join(" ")),
            detail: String::from_utf8_lossy(&out.stderr).trim().to_string(),
        });
    }
    Ok(())
}

/// nftables가 없는 배포판용. 이 프로그램의 체인(`SUMUNJANG-GW`, `SUMUNJANG-GW-NAT`)과 점프 규칙 한 줄씩만 만든다.
#[derive(Debug, Clone)]
pub struct IptablesBackend {
    pub set_forwarding: bool,
}

impl Default for IptablesBackend {
    fn default() -> Self {
        Self { set_forwarding: true }
    }
}

impl IptablesBackend {
    fn exec(&self, steps: &[IptStep]) -> Result<()> {
        for st in steps {
            match st {
                IptStep::Restore { program, input } => run_cmd(program, &["--noflush"], Some(input))?,
                IptStep::EnsureJump { program, table, chain, target } => {
                    if run_cmd(program, &["-t", table, "-C", chain, "-j", target], None).is_err() {
                        run_cmd(program, &["-t", table, "-I", chain, "1", "-j", target], None)?;
                    }
                }
                IptStep::DeleteJump { program, table, chain, target } => {
                    while run_cmd(program, &["-t", table, "-D", chain, "-j", target], None).is_ok() {}
                }
                IptStep::DropChain { program, table, chain } => {
                    let _ = run_cmd(program, &["-t", table, "-F", chain], None);
                    let _ = run_cmd(program, &["-t", table, "-X", chain], None);
                }
            }
        }
        Ok(())
    }
}

fn enable_forwarding(plan: &GatewayPlan) -> Result<()> {
    for fam in plan.families() {
        let path = match fam {
            Family::V4 => "/proc/sys/net/ipv4/ip_forward",
            Family::V6 => "/proc/sys/net/ipv6/conf/all/forwarding",
        };
        std::fs::write(path, "1")?;
    }
    Ok(())
}

impl GatewayBackend for IptablesBackend {
    fn apply(&self, plan: &GatewayPlan, cfg: &GatewayConfig) -> Result<()> {
        let steps = iptables_apply_steps(plan, cfg)?;
        if self.set_forwarding {
            enable_forwarding(plan)?;
        }
        self.exec(&steps)
    }

    fn clear(&self, cfg: &GatewayConfig) -> Result<()> {
        cfg.validate()?;
        self.exec(&iptables_clear_steps())
    }
}

/// `PATH`에서 실행 파일을 찾는다.
pub fn find_in_path(program: &str) -> Option<std::path::PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path).map(|d| d.join(program)).find(|p| p.is_file())
}

/// 이 OS의 기본 구현. 출구 노드는 지금 Linux만 지원한다.
/// nftables(`nft`)가 있으면 그것을, 없고 `iptables-restore`가 있으면 iptables를 쓴다.
pub fn native() -> Result<Box<dyn GatewayBackend>> {
    #[cfg(target_os = "linux")]
    {
        if find_in_path("nft").is_none() && find_in_path("iptables-restore").is_some() {
            tracing::info!("nftables가 없어 iptables로 출구 노드 규칙을 적용합니다");
            return Ok(Box::new(IptablesBackend::default()));
        }
        Ok(Box::new(NftBackend::default()))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(GatewayError::Unsupported("출구 노드 OS 규칙은 Linux(nftables)만 지원합니다"))
    }
}

/// 출구 노드 역할. 맵을 받을 때마다 [`ExitNodeRole::update`]를 부른다.
pub struct ExitNodeRole<B: GatewayBackend> {
    backend: B,
    cfg: GatewayConfig,
    applied: Option<GatewayPlan>,
}

impl<B: GatewayBackend> ExitNodeRole<B> {
    pub fn new(backend: B, cfg: GatewayConfig) -> Result<Self> {
        cfg.validate()?;
        Ok(Self { backend, cfg, applied: None })
    }

    /// 조합표가 바뀌었으면 적용한다. 적용했으면 true.
    /// 조합표가 비면 테이블을 지운다(이 기기는 출구 노드가 아님). 적용에 실패하면 다음 호출에서 다시 시도한다.
    pub fn update(&mut self, grants: &[EgressGrant]) -> Result<bool> {
        let plan = GatewayPlan::from_grants(grants);
        if self.applied.as_ref() == Some(&plan) {
            return Ok(false);
        }
        self.applied = None;
        if plan.is_empty() {
            self.backend.clear(&self.cfg)?;
        } else {
            self.backend.apply(&plan, &self.cfg)?;
            tracing::info!(forwards = plan.forwards.len(), "출구 노드 전달 규칙을 적용했습니다");
        }
        self.applied = Some(plan);
        Ok(true)
    }

    /// 종료할 때 규칙을 지운다.
    pub fn shutdown(&mut self) -> Result<()> {
        self.applied = None;
        self.backend.clear(&self.cfg)
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }
}

#[cfg(test)]
mod tests;
