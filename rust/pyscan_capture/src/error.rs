//! What can go wrong opening a capture, sorted by what the user can do about it.
//!
//! The Python layer turns each kind into the matching built-in exception
//! (`PermissionError`, `ValueError`, ...), and pyscan turns that into one
//! sentence saying how to fix it. So the sorting happens here, once, from
//! libpcap's status codes and, where libpcap is vague, from its message.

use std::fmt;

// pcap_activate() status codes, from pcap/pcap.h.
pub const PCAP_ERROR: i32 = -1;
pub const PCAP_ERROR_BREAK: i32 = -2;
pub const PCAP_ERROR_NO_SUCH_DEVICE: i32 = -5;
pub const PCAP_ERROR_PERM_DENIED: i32 = -8;
pub const PCAP_ERROR_IFACE_NOT_UP: i32 = -9;
pub const PCAP_ERROR_PROMISC_PERM_DENIED: i32 = -11;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureError {
    /// libpcap (Npcap on Windows) is not installed, or could not be loaded.
    LibraryMissing(String),
    /// The OS refused: not root / not Administrator / no CAP_NET_RAW.
    PermissionDenied(String),
    /// No device by that name; the message lists the ones that exist.
    NoSuchDevice(String),
    /// The BPF expression does not compile for this link type.
    BadFilter(String),
    /// The capture file does not exist.
    FileNotFound(String),
    /// The file exists but is not a capture libpcap can read.
    BadFile(String),
    /// Anything else: the message is libpcap's own.
    Failed(String),
}

impl fmt::Display for CaptureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            CaptureError::LibraryMissing(m)
            | CaptureError::PermissionDenied(m)
            | CaptureError::NoSuchDevice(m)
            | CaptureError::BadFilter(m)
            | CaptureError::FileNotFound(m)
            | CaptureError::BadFile(m)
            | CaptureError::Failed(m) => m,
        };
        f.write_str(text)
    }
}

impl std::error::Error for CaptureError {}

/// Sort a failure to open or activate `device` by its status and message.
///
/// `available` is the list of device names to offer when the name was wrong.
/// `known` is false when `device` matched none of the devices libpcap lists:
/// then any failure that is not about permission is about the name, whatever
/// words the driver chose (Npcap says "the filename ... syntax is incorrect").
pub fn classify(status: i32, device: &str, detail: &str, available: &[String], known: bool) -> CaptureError {
    let lower = detail.to_lowercase();
    let says = |words: &[&str]| words.iter().any(|w| lower.contains(w));
    if status == PCAP_ERROR_PERM_DENIED
        || status == PCAP_ERROR_PROMISC_PERM_DENIED
        || says(&["permission", "not permitted", "access is denied", "denied"])
    {
        return CaptureError::PermissionDenied(format!("{device}: {detail}"));
    }
    if !known
        || status == PCAP_ERROR_NO_SUCH_DEVICE
        || says(&["no such device", "cannot find the device", "doesn't exist", "does not exist"])
    {
        let known =
            if available.is_empty() { "none are visible to this process".to_owned() } else { available.join(", ") };
        return CaptureError::NoSuchDevice(format!("No capture device {device:?} ({detail}); available: {known}"));
    }
    if status == PCAP_ERROR_IFACE_NOT_UP {
        return CaptureError::Failed(format!("{device} is down: bring it up, or capture on another interface"));
    }
    CaptureError::Failed(format!("{device}: {detail}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permission_is_recognised_by_code_and_by_message() {
        assert!(matches!(classify(PCAP_ERROR_PERM_DENIED, "eth0", "x", &[], true), CaptureError::PermissionDenied(_)));
        assert!(matches!(
            classify(PCAP_ERROR, "eth0", "socket: Operation not permitted", &[], true),
            CaptureError::PermissionDenied(_)
        ));
        assert!(matches!(
            classify(PCAP_ERROR, "\\Device\\NPF_{X}", "Error opening adapter: Access is denied.  (5)", &[], false),
            CaptureError::PermissionDenied(_)
        ));
    }

    #[test]
    fn a_wrong_name_lists_the_devices_that_exist() {
        let err =
            classify(PCAP_ERROR_NO_SUCH_DEVICE, "eth9", "No such device exists", &["eth0".into(), "lo".into()], true);
        assert_eq!(
            err,
            CaptureError::NoSuchDevice(
                "No capture device \"eth9\" (No such device exists); available: eth0, lo".into()
            )
        );
        let none = classify(PCAP_ERROR, "Ethernet", "The system cannot find the device specified. (20)", &[], true);
        assert!(none.to_string().ends_with("none are visible to this process"));
    }

    #[test]
    fn a_name_no_device_answers_to_is_the_problem_whatever_the_driver_says() {
        let err = classify(
            PCAP_ERROR,
            "nope0",
            "Error opening adapter: The filename, directory name, or volume label syntax is incorrect. (123)",
            &["Ethernet".into()],
            false,
        );
        assert!(matches!(err, CaptureError::NoSuchDevice(m) if m.ends_with("available: Ethernet")));
    }

    #[test]
    fn anything_else_keeps_libpcaps_words() {
        assert_eq!(classify(PCAP_ERROR, "en0", "BIOCSETIF failed", &[], true).to_string(), "en0: BIOCSETIF failed");
        assert!(classify(PCAP_ERROR_IFACE_NOT_UP, "eth1", "", &[], true).to_string().contains("eth1 is down"));
    }
}
