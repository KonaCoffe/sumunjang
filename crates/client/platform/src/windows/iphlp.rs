//! IP Helper API로 주소, MTU, 경로를 바꾼다.

use crate::{PlatformError, Result};
use ipnet::IpNet;
use std::net::IpAddr;
use windows_sys::Win32::Foundation::{ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CreateIpForwardEntry2, CreateUnicastIpAddressEntry, DeleteIpForwardEntry2, DeleteUnicastIpAddressEntry,
    GetIpInterfaceEntry, InitializeIpForwardEntry, InitializeIpInterfaceEntry, InitializeUnicastIpAddressEntry,
    SetIpInterfaceEntry, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::Networking::WinSock::{
    IpDadStatePreferred, AF_INET, AF_INET6, MIB_IPPROTO_NETMGMT, SOCKADDR_INET,
};

fn check(op: &str, code: u32) -> Result<()> {
    if code == NO_ERROR {
        Ok(())
    } else {
        Err(PlatformError::Os(format!("{op} 실패: Win32 오류 {code}")))
    }
}

fn sockaddr(ip: IpAddr) -> SOCKADDR_INET {
    // SAFETY: SOCKADDR_INET은 C 공용체이며 0으로 채운 값이 올바른 빈 주소다.
    let mut sa: SOCKADDR_INET = unsafe { std::mem::zeroed() };
    match ip {
        IpAddr::V4(v4) => {
            sa.Ipv4.sin_family = AF_INET;
            sa.Ipv4.sin_addr.S_un.S_addr = u32::from_ne_bytes(v4.octets());
        }
        IpAddr::V6(v6) => {
            sa.Ipv6.sin6_family = AF_INET6;
            sa.Ipv6.sin6_addr.u.Byte = v6.octets();
        }
    }
    sa
}

pub fn add_address(luid: u64, addr: &IpNet) -> Result<()> {
    // SAFETY: 구조체를 Initialize* 로 채운 뒤 필요한 칸만 바꿔 넘긴다.
    unsafe {
        let mut row: MIB_UNICASTIPADDRESS_ROW = std::mem::zeroed();
        InitializeUnicastIpAddressEntry(&mut row);
        row.InterfaceLuid.Value = luid;
        row.Address = sockaddr(addr.addr());
        row.OnLinkPrefixLength = addr.prefix_len();
        row.DadState = IpDadStatePreferred;
        let r = CreateUnicastIpAddressEntry(&row);
        if r == ERROR_OBJECT_ALREADY_EXISTS {
            return Ok(());
        }
        check("CreateUnicastIpAddressEntry", r)
    }
}

pub fn delete_address(luid: u64, addr: &IpNet) -> Result<()> {
    // SAFETY: 위와 같다.
    unsafe {
        let mut row: MIB_UNICASTIPADDRESS_ROW = std::mem::zeroed();
        InitializeUnicastIpAddressEntry(&mut row);
        row.InterfaceLuid.Value = luid;
        row.Address = sockaddr(addr.addr());
        row.OnLinkPrefixLength = addr.prefix_len();
        let r = DeleteUnicastIpAddressEntry(&row);
        if r == ERROR_NOT_FOUND {
            return Ok(());
        }
        check("DeleteUnicastIpAddressEntry", r)
    }
}

pub fn set_mtu(luid: u64, v6: bool, mtu: u16) -> Result<()> {
    // SAFETY: 위와 같다.
    unsafe {
        let mut row: MIB_IPINTERFACE_ROW = std::mem::zeroed();
        InitializeIpInterfaceEntry(&mut row);
        row.Family = if v6 { AF_INET6 } else { AF_INET };
        row.InterfaceLuid.Value = luid;
        check("GetIpInterfaceEntry", GetIpInterfaceEntry(&mut row))?;
        row.NlMtu = mtu as u32;
        // IPv4에서 SitePrefixLength는 0이어야 Set이 성공한다.
        if !v6 {
            row.SitePrefixLength = 0;
        }
        check("SetIpInterfaceEntry", SetIpInterfaceEntry(&mut row))
    }
}

fn route_row(luid: u64, prefix: &IpNet) -> MIB_IPFORWARD_ROW2 {
    // SAFETY: 위와 같다.
    unsafe {
        let mut row: MIB_IPFORWARD_ROW2 = std::mem::zeroed();
        InitializeIpForwardEntry(&mut row);
        row.InterfaceLuid.Value = luid;
        row.DestinationPrefix.Prefix = sockaddr(prefix.trunc().addr());
        row.DestinationPrefix.PrefixLength = prefix.prefix_len();
        // 다음 홉은 같은 판의 0 주소 = on-link
        let zero: IpAddr = match prefix {
            IpNet::V4(_) => IpAddr::from([0u8; 4]),
            IpNet::V6(_) => IpAddr::from([0u8; 16]),
        };
        row.NextHop = sockaddr(zero);
        row.Metric = 0;
        row.Protocol = MIB_IPPROTO_NETMGMT;
        row
    }
}

pub fn add_route(luid: u64, prefix: &IpNet) -> Result<()> {
    let row = route_row(luid, prefix);
    // SAFETY: row는 이 함수 안에서 살아 있다.
    let r = unsafe { CreateIpForwardEntry2(&row) };
    if r == ERROR_OBJECT_ALREADY_EXISTS {
        return Ok(());
    }
    check("CreateIpForwardEntry2", r)
}

pub fn delete_route(luid: u64, prefix: &IpNet) -> Result<()> {
    let row = route_row(luid, prefix);
    // SAFETY: 위와 같다.
    let r = unsafe { DeleteIpForwardEntry2(&row) };
    if r == ERROR_NOT_FOUND {
        return Ok(());
    }
    check("DeleteIpForwardEntry2", r)
}
