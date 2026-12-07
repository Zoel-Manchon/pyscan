//! Which device to capture on: what the user typed, or a sensible default.
//!
//! libpcap names devices the way the OS does internally. On Windows that is
//! `\Device\NPF_{GUID}`, which nobody types; people type the name Windows
//! shows them ("Ethernet", "Wi-Fi"). So a device is matched by its libpcap
//! name, its Windows alias, or its description, in that order. With no name
//! at all, Linux captures on "any" (every interface, as AF_PACKET did), and
//! elsewhere the device that carries the default route is chosen.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};

// pcap_if_t flags, from pcap/pcap.h.
pub const PCAP_IF_LOOPBACK: u32 = 0x0000_0001;
pub const PCAP_IF_UP: u32 = 0x0000_0002;
pub const PCAP_IF_RUNNING: u32 = 0x0000_0004;
pub const PCAP_IF_CONNECTION_STATUS: u32 = 0x0000_0030;
pub const PCAP_IF_CONNECTION_STATUS_DISCONNECTED: u32 = 0x0000_0020;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Device {
    /// The name libpcap opens it by.
    pub name: String,
    /// The name the OS shows people (Windows only: "Ethernet", "Wi-Fi").
    pub alias: Option<String>,
    pub description: Option<String>,
    pub flags: u32,
    pub ipv4: Vec<Ipv4Addr>,
}

impl Device {
    pub fn is_loopback(&self) -> bool {
        self.flags & PCAP_IF_LOOPBACK != 0
    }

    pub fn is_up(&self) -> bool {
        self.flags & (PCAP_IF_UP | PCAP_IF_RUNNING) == (PCAP_IF_UP | PCAP_IF_RUNNING)
    }

    pub fn is_disconnected(&self) -> bool {
        self.flags & PCAP_IF_CONNECTION_STATUS == PCAP_IF_CONNECTION_STATUS_DISCONNECTED
    }

    /// How the device is shown in a message: the friendly name first.
    pub fn label(&self) -> String {
        match &self.alias {
            Some(alias) => format!("{alias} ({})", self.name),
            None => self.name.clone(),
        }
    }

    /// The name to offer someone who typed a wrong one: what they would type.
    pub fn short_name(&self) -> &str {
        self.alias.as_deref().unwrap_or(&self.name)
    }
}

/// The names worth suggesting when a device name was wrong: devices with an
/// address (or loopback) first, since those carry traffic, at most ten.
pub fn offer(devices: &[Device]) -> Vec<String> {
    let live: Vec<&Device> = devices.iter().filter(|d| !d.ipv4.is_empty() || d.is_loopback()).collect();
    let pool: Vec<&Device> = if live.is_empty() { devices.iter().collect() } else { live };
    pool.into_iter().take(10).map(|d| d.short_name().to_owned()).collect()
}

fn same(a: &str, b: &str) -> bool {
    a == b || a.to_lowercase() == b.to_lowercase()
}

/// The device the user meant by `wanted`, if any device answers to it.
pub fn resolve<'a>(wanted: &str, devices: &'a [Device]) -> Option<&'a Device> {
    let wanted = wanted.trim();
    let by = |test: &dyn Fn(&Device) -> bool| devices.iter().find(|d| test(d));
    by(&|d| d.name == wanted)
        .or_else(|| by(&|d| d.alias.as_deref().is_some_and(|a| same(a, wanted))))
        .or_else(|| by(&|d| same(&d.name, wanted)))
        .or_else(|| by(&|d| d.description.as_deref().is_some_and(|x| same(x, wanted))))
        .or_else(|| {
            // A bare adapter GUID, with or without its braces.
            let guid = wanted.trim_matches(|c| c == '{' || c == '}').to_lowercase();
            if parse_guid(&guid).is_some() {
                by(&|d| d.name.to_lowercase().contains(&guid))
            } else {
                None
            }
        })
}

/// The device to use when none was named.
///
/// `route` is the local address of the default route. `prefer_any` is true on
/// Linux, where the "any" pseudo-device sees every interface at once.
pub fn pick_default(devices: &[Device], route: Option<Ipv4Addr>, prefer_any: bool) -> Option<&Device> {
    if prefer_any {
        if let Some(any) = devices.iter().find(|d| d.name == "any") {
            return Some(any);
        }
    }
    let usable = |d: &&Device| !d.is_loopback() && !d.is_disconnected();
    route
        .and_then(|ip| devices.iter().filter(usable).find(|d| d.ipv4.contains(&ip)))
        .or_else(|| devices.iter().filter(usable).find(|d| d.is_up() && !d.ipv4.is_empty()))
        .or_else(|| devices.iter().find(usable))
        .or_else(|| devices.first())
}

/// The local IPv4 address the OS would use to reach the internet, if any.
///
/// Connecting a UDP socket only asks the routing table; nothing is sent, and
/// 192.0.2.1 (TEST-NET-1) is never really contacted.
pub fn route_ipv4() -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    sock.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    match sock.local_addr().ok()? {
        SocketAddr::V4(local) if !local.ip().is_unspecified() => Some(*local.ip()),
        _ => None,
    }
}

/// A Windows GUID, laid out as the Win32 `GUID` struct.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

/// Parse `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx` (no braces).
pub fn parse_guid(text: &str) -> Option<Guid> {
    let parts: Vec<&str> = text.split('-').collect();
    let lengths = [8, 4, 4, 4, 12];
    if parts.len() != 5
        || parts.iter().zip(lengths).any(|(p, n)| p.len() != n || !p.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    let tail = format!("{}{}", parts[3], parts[4]);
    let mut data4 = [0u8; 8];
    for (i, byte) in data4.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&tail[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(Guid {
        data1: u32::from_str_radix(parts[0], 16).ok()?,
        data2: u16::from_str_radix(parts[1], 16).ok()?,
        data3: u16::from_str_radix(parts[2], 16).ok()?,
        data4,
    })
}

/// The name Windows shows for an Npcap device (`\Device\NPF_{GUID}`).
#[cfg(windows)]
pub fn alias_for(name: &str) -> Option<String> {
    #[link(name = "iphlpapi", kind = "raw-dylib")]
    extern "system" {
        fn ConvertInterfaceGuidToLuid(guid: *const Guid, luid: *mut u64) -> u32;
        fn ConvertInterfaceLuidToAlias(luid: *const u64, alias: *mut u16, length: usize) -> u32;
    }
    let start = name.find('{')?;
    let end = start + name[start..].find('}')?;
    let guid = parse_guid(&name[start + 1..end])?;
    let mut luid = 0u64;
    // SAFETY: both pointers are to live locals of the documented types.
    if unsafe { ConvertInterfaceGuidToLuid(&guid, &mut luid) } != 0 {
        return None;
    }
    let mut buffer = [0u16; 257]; // IF_MAX_STRING_SIZE + 1
                                  // SAFETY: the length passed is the buffer's, in UTF-16 units.
    if unsafe { ConvertInterfaceLuidToAlias(&luid, buffer.as_mut_ptr(), buffer.len()) } != 0 {
        return None;
    }
    let len = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
    Some(String::from_utf16_lossy(&buffer[..len])).filter(|alias| !alias.is_empty())
}

#[cfg(not(windows))]
pub fn alias_for(_name: &str) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const UP: u32 = PCAP_IF_UP | PCAP_IF_RUNNING;

    fn dev(name: &str, alias: Option<&str>, description: Option<&str>, flags: u32, ipv4: &[[u8; 4]]) -> Device {
        Device {
            name: name.into(),
            alias: alias.map(Into::into),
            description: description.map(Into::into),
            flags,
            ipv4: ipv4.iter().map(|o| Ipv4Addr::from(*o)).collect(),
        }
    }

    fn windows_like() -> Vec<Device> {
        vec![
            dev("\\Device\\NPF_{11111111-2222-3333-4444-555555555555}", Some("WAN Miniport (IP)"), None, 0, &[]),
            dev(
                "\\Device\\NPF_Loopback",
                None,
                Some("Adapter for loopback traffic capture"),
                PCAP_IF_LOOPBACK | UP,
                &[],
            ),
            dev(
                "\\Device\\NPF_{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}",
                Some("vEthernet (WSL)"),
                Some("Hyper-V Virtual Ethernet Adapter"),
                UP,
                &[[172, 20, 0, 1]],
            ),
            dev(
                "\\Device\\NPF_{0F0F0F0F-1234-5678-9ABC-DEF012345678}",
                Some("Ethernet"),
                Some("Intel(R) Ethernet Connection"),
                UP,
                &[[192, 168, 1, 20]],
            ),
            dev(
                "\\Device\\NPF_{99999999-8888-7777-6666-555555555555}",
                Some("Wi-Fi"),
                Some("Wireless"),
                PCAP_IF_CONNECTION_STATUS_DISCONNECTED,
                &[],
            ),
        ]
    }

    #[test]
    fn a_device_is_found_by_the_name_windows_shows() {
        let devices = windows_like();
        assert_eq!(resolve("Ethernet", &devices).unwrap().alias.as_deref(), Some("Ethernet"));
        assert_eq!(resolve("wi-fi", &devices).unwrap().alias.as_deref(), Some("Wi-Fi"));
    }

    #[test]
    fn a_device_is_found_by_libpcap_name_description_or_bare_guid() {
        let devices = windows_like();
        assert_eq!(resolve("\\Device\\NPF_Loopback", &devices).unwrap().name, "\\Device\\NPF_Loopback");
        assert_eq!(resolve("adapter for loopback traffic capture", &devices).unwrap().name, "\\Device\\NPF_Loopback");
        assert_eq!(
            resolve("{0f0f0f0f-1234-5678-9abc-def012345678}", &devices).unwrap().alias.as_deref(),
            Some("Ethernet")
        );
        assert!(resolve("eth9", &devices).is_none());
    }

    #[test]
    fn the_default_is_the_device_with_the_default_route() {
        let devices = windows_like();
        let chosen = pick_default(&devices, Some(Ipv4Addr::new(192, 168, 1, 20)), false).unwrap();
        assert_eq!(chosen.alias.as_deref(), Some("Ethernet"));
    }

    #[test]
    fn without_a_route_the_default_is_the_first_live_adapter_with_an_address() {
        let devices = windows_like();
        let chosen = pick_default(&devices, None, false).unwrap();
        assert_eq!(chosen.alias.as_deref(), Some("vEthernet (WSL)"));
    }

    #[test]
    fn linux_prefers_the_any_device() {
        let devices = vec![dev("eth0", None, None, UP, &[[10, 0, 0, 2]]), dev("any", None, None, UP, &[])];
        assert_eq!(pick_default(&devices, Some(Ipv4Addr::new(10, 0, 0, 2)), true).unwrap().name, "any");
        assert_eq!(pick_default(&devices, Some(Ipv4Addr::new(10, 0, 0, 2)), false).unwrap().name, "eth0");
    }

    #[test]
    fn loopback_is_only_chosen_when_nothing_else_exists() {
        let only_lo = vec![dev("lo0", None, None, PCAP_IF_LOOPBACK | UP, &[[127, 0, 0, 1]])];
        assert_eq!(pick_default(&only_lo, Some(Ipv4Addr::LOCALHOST), false).unwrap().name, "lo0");
        assert!(pick_default(&[], None, false).is_none());
    }

    #[test]
    fn labels_lead_with_the_friendly_name() {
        let devices = windows_like();
        assert_eq!(devices[3].label(), "Ethernet (\\Device\\NPF_{0F0F0F0F-1234-5678-9ABC-DEF012345678})");
        assert_eq!(devices[1].label(), "\\Device\\NPF_Loopback");
    }

    #[test]
    fn a_wrong_name_is_answered_with_names_that_carry_traffic() {
        let devices = windows_like();
        assert_eq!(offer(&devices), vec!["\\Device\\NPF_Loopback", "vEthernet (WSL)", "Ethernet"]);
        let bare = vec![dev("eth0", None, None, 0, &[]), dev("eth1", None, None, 0, &[])];
        assert_eq!(offer(&bare), vec!["eth0", "eth1"]);
    }

    #[test]
    fn guids_parse_strictly() {
        let guid = parse_guid("0f0f0f0f-1234-5678-9abc-def012345678").unwrap();
        assert_eq!(guid.data1, 0x0f0f_0f0f);
        assert_eq!(guid.data2, 0x1234);
        assert_eq!(guid.data3, 0x5678);
        assert_eq!(guid.data4, [0x9a, 0xbc, 0xde, 0xf0, 0x12, 0x34, 0x56, 0x78]);
        assert!(parse_guid("0f0f0f0f-1234-5678-9abc").is_none());
        assert!(parse_guid("0f0f0f0g-1234-5678-9abc-def012345678").is_none());
        assert!(parse_guid("").is_none());
    }

    #[test]
    fn the_route_lookup_never_panics() {
        // Whatever the machine's network, this answers or declines; it never fails.
        let _ = route_ipv4();
    }
}
