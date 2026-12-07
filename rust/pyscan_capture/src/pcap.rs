//! libpcap, loaded at run time.
//!
//! Nothing here is linked against libpcap. The library is opened with
//! `dlopen` / `LoadLibraryEx` the first time it is needed, from a short list
//! of well-known places, and the dozen functions pyscan uses are looked up by
//! name. That buys three things: the wheel builds on a machine with no Npcap
//! SDK and no libpcap headers; one wheel runs wherever the library exists;
//! and a machine without it gets a clear error at open time, not an import
//! failure. `PYSCAN_LIBPCAP` points at a specific build (PF_RING's libpcap,
//! say) when the default is not wanted.
//!
//! On Windows the library is Npcap's `wpcap.dll`, loaded by full path from
//! `System32\Npcap` so it can never be planted in the working directory.

use std::ffi::{c_char, c_int, c_uint, c_void, CStr, CString};
use std::net::Ipv4Addr;
use std::path::Path;
use std::ptr;
use std::sync::{Arc, Mutex, OnceLock};

use libloading::Library;

use crate::device::{self, Device};
use crate::engine::{Interrupt, KernelStats, Read, Source};
use crate::error::{classify, CaptureError, PCAP_ERROR, PCAP_ERROR_BREAK, PCAP_ERROR_NO_SUCH_DEVICE};
use crate::queue::Frame;

const ERRBUF_SIZE: usize = 256; // PCAP_ERRBUF_SIZE
const PCAP_NETMASK_UNKNOWN: u32 = 0xffff_ffff;
const PCAP_CHAR_ENC_UTF_8: c_uint = 1;

type PcapT = c_void;

// struct timeval, as each platform's libpcap lays it out in pcap_pkthdr.
#[cfg(windows)]
#[repr(C)]
struct TimeVal {
    tv_sec: i32, // Windows `long` is 32 bits, even on x64
    tv_usec: i32,
}

#[cfg(target_vendor = "apple")]
#[repr(C)]
struct TimeVal {
    tv_sec: i64,
    tv_usec: i32, // __darwin_suseconds_t; the struct is padded to 16 bytes
}

#[cfg(all(unix, not(target_vendor = "apple")))]
#[repr(C)]
struct TimeVal {
    tv_sec: std::ffi::c_long,
    tv_usec: std::ffi::c_long,
}

#[repr(C)]
struct PktHdr {
    ts: TimeVal,
    caplen: u32,
    len: u32,
}

#[repr(C)]
#[derive(Default)]
struct Stat {
    recv: c_uint,
    drop: c_uint,
    ifdrop: c_uint,
    // Windows builds of libpcap append three more counters; room for them
    // costs nothing elsewhere.
    _windows: [c_uint; 3],
}

#[repr(C)]
struct BpfProgram {
    bf_len: c_uint,
    bf_insns: *mut c_void,
}

#[repr(C)]
struct PcapIf {
    next: *mut PcapIf,
    name: *const c_char,
    description: *const c_char,
    addresses: *const PcapAddr,
    flags: u32,
}

#[repr(C)]
struct PcapAddr {
    next: *const PcapAddr,
    addr: *const u8,
    netmask: *const u8,
    broadaddr: *const u8,
    dstaddr: *const u8,
}

type Handler = unsafe extern "C" fn(*mut u8, *const PktHdr, *const u8);

/// The libpcap functions pyscan uses, resolved once per process.
pub struct Api {
    create: unsafe extern "C" fn(*const c_char, *mut c_char) -> *mut PcapT,
    set_snaplen: unsafe extern "C" fn(*mut PcapT, c_int) -> c_int,
    set_promisc: unsafe extern "C" fn(*mut PcapT, c_int) -> c_int,
    set_timeout: unsafe extern "C" fn(*mut PcapT, c_int) -> c_int,
    set_buffer_size: unsafe extern "C" fn(*mut PcapT, c_int) -> c_int,
    activate: unsafe extern "C" fn(*mut PcapT) -> c_int,
    geterr: unsafe extern "C" fn(*mut PcapT) -> *const c_char,
    statustostr: unsafe extern "C" fn(c_int) -> *const c_char,
    compile: unsafe extern "C" fn(*mut PcapT, *mut BpfProgram, *const c_char, c_int, u32) -> c_int,
    setfilter: unsafe extern "C" fn(*mut PcapT, *mut BpfProgram) -> c_int,
    freecode: unsafe extern "C" fn(*mut BpfProgram),
    dispatch: unsafe extern "C" fn(*mut PcapT, c_int, Handler, *mut u8) -> c_int,
    breakloop: unsafe extern "C" fn(*mut PcapT),
    stats: unsafe extern "C" fn(*mut PcapT, *mut Stat) -> c_int,
    datalink: unsafe extern "C" fn(*mut PcapT) -> c_int,
    close: unsafe extern "C" fn(*mut PcapT),
    open_offline: unsafe extern "C" fn(*const c_char, *mut c_char) -> *mut PcapT,
    findalldevs: unsafe extern "C" fn(*mut *mut PcapIf, *mut c_char) -> c_int,
    freealldevs: unsafe extern "C" fn(*mut PcapIf),
    lib_version: unsafe extern "C" fn() -> *const c_char,
    /// Where the library was loaded from.
    pub path: String,
    // Keeps every pointer above valid. The Api lives in a static and is never
    // dropped, so the library is never unloaded under a running capture.
    _library: Library,
}

static API: OnceLock<Result<Api, String>> = OnceLock::new();

/// libpcap, loading it on first use.
pub fn api() -> Result<&'static Api, CaptureError> {
    API.get_or_init(load).as_ref().map_err(|why| CaptureError::LibraryMissing(why.clone()))
}

/// libpcap's own version string, e.g. "Npcap version 1.79, based on libpcap version 1.10.4".
pub fn library_version() -> Result<String, CaptureError> {
    let api = api()?;
    // SAFETY: pcap_lib_version returns a static NUL-terminated string.
    Ok(unsafe { text((api.lib_version)()) })
}

fn candidates() -> Vec<String> {
    let mut list = Vec::new();
    if let Some(path) = std::env::var_os("PYSCAN_LIBPCAP") {
        list.push(path.to_string_lossy().into_owned());
    }
    #[cfg(windows)]
    if let Some(system) = system_directory() {
        list.push(format!("{system}\\Npcap\\wpcap.dll"));
        list.push(format!("{system}\\wpcap.dll")); // Npcap's WinPcap-compatible mode, or WinPcap
    }
    #[cfg(target_vendor = "apple")]
    list.extend(
        [
            "libpcap.A.dylib",
            "/usr/lib/libpcap.A.dylib",
            "/opt/homebrew/opt/libpcap/lib/libpcap.dylib",
            "/usr/local/opt/libpcap/lib/libpcap.dylib",
        ]
        .map(String::from),
    );
    #[cfg(all(unix, not(target_vendor = "apple")))]
    list.extend(["libpcap.so.1", "libpcap.so", "libpcap.so.0.8"].map(String::from));
    list
}

#[cfg(windows)]
fn system_directory() -> Option<String> {
    #[link(name = "kernel32", kind = "raw-dylib")]
    extern "system" {
        fn GetSystemDirectoryW(buffer: *mut u16, size: u32) -> u32;
    }
    let mut buffer = [0u16; 512];
    // SAFETY: the size passed is the buffer's, in UTF-16 units.
    let len = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    (len > 0 && len < buffer.len()).then(|| String::from_utf16_lossy(&buffer[..len]))
}

/// SAFETY: loading a library runs its initialisers. Every candidate is
/// libpcap from a system location (or the one PYSCAN_LIBPCAP names).
#[cfg(windows)]
unsafe fn open_library(path: &str) -> Result<Library, libloading::Error> {
    use libloading::os::windows::{Library as WindowsLibrary, LOAD_WITH_ALTERED_SEARCH_PATH};
    // Resolve wpcap.dll's own dependency (Packet.dll) from its folder.
    WindowsLibrary::load_with_flags(path, LOAD_WITH_ALTERED_SEARCH_PATH).map(Into::into)
}

#[cfg(not(windows))]
unsafe fn open_library(path: &str) -> Result<Library, libloading::Error> {
    Library::new(path)
}

fn load() -> Result<Api, String> {
    let candidates = candidates();
    let mut reasons = Vec::new();
    for candidate in &candidates {
        // SAFETY: see open_library.
        let library = match unsafe { open_library(candidate) } {
            Ok(library) => library,
            Err(error) => {
                reasons.push(format!("{candidate}: {error}"));
                continue;
            }
        };
        // SAFETY: the signatures below are libpcap's documented ones.
        match unsafe { Api::resolve(library, candidate) } {
            Ok(api) => {
                api.init();
                return Ok(api);
            }
            Err(error) => reasons.push(format!("{candidate}: {error}")),
        }
    }
    let mut message = format!("libpcap could not be loaded (tried {})", candidates.join(", "));
    if let Some(first) = reasons.first() {
        message.push_str("; ");
        message.push_str(first);
    }
    Err(message)
}

impl Api {
    unsafe fn resolve(library: Library, path: &str) -> Result<Api, libloading::Error> {
        macro_rules! sym {
            ($name:literal) => {
                *library.get(concat!($name, "\0").as_bytes())?
            };
        }
        Ok(Api {
            create: sym!("pcap_create"),
            set_snaplen: sym!("pcap_set_snaplen"),
            set_promisc: sym!("pcap_set_promisc"),
            set_timeout: sym!("pcap_set_timeout"),
            set_buffer_size: sym!("pcap_set_buffer_size"),
            activate: sym!("pcap_activate"),
            geterr: sym!("pcap_geterr"),
            statustostr: sym!("pcap_statustostr"),
            compile: sym!("pcap_compile"),
            setfilter: sym!("pcap_setfilter"),
            freecode: sym!("pcap_freecode"),
            dispatch: sym!("pcap_dispatch"),
            breakloop: sym!("pcap_breakloop"),
            stats: sym!("pcap_stats"),
            datalink: sym!("pcap_datalink"),
            close: sym!("pcap_close"),
            open_offline: sym!("pcap_open_offline"),
            findalldevs: sym!("pcap_findalldevs"),
            freealldevs: sym!("pcap_freealldevs"),
            lib_version: sym!("pcap_lib_version"),
            path: path.to_owned(),
            _library: library,
        })
    }

    /// Ask for UTF-8 strings (paths, names, errors) where libpcap can do that
    /// (1.10 and later, Npcap included). Older libraries keep their defaults.
    fn init(&self) {
        type InitFn = unsafe extern "C" fn(c_uint, *mut c_char) -> c_int;
        // SAFETY: pcap_init has this signature wherever it exists.
        unsafe {
            if let Ok(init) = self._library.get::<InitFn>(b"pcap_init\0") {
                let mut errbuf = [0 as c_char; ERRBUF_SIZE];
                init(PCAP_CHAR_ENC_UTF_8, errbuf.as_mut_ptr());
            }
        }
    }
}

/// SAFETY: `ptr` is null or a NUL-terminated C string.
unsafe fn text(ptr: *const c_char) -> String {
    if ptr.is_null() {
        String::new()
    } else {
        CStr::from_ptr(ptr).to_string_lossy().trim().to_owned()
    }
}

fn errbuf_text(buffer: &[c_char; ERRBUF_SIZE]) -> String {
    // SAFETY: libpcap writes a NUL-terminated message, and the buffer starts zeroed.
    unsafe { text(buffer.as_ptr()) }
}

/// One open libpcap handle. Closed when dropped.
struct Handle {
    api: &'static Api,
    ptr: *mut PcapT,
}

// SAFETY: a pcap_t may move between threads; it is only ever used by one at a time.
unsafe impl Send for Handle {}

impl Handle {
    fn error(&self) -> String {
        // SAFETY: ptr is a live pcap_t; geterr returns its own buffer.
        unsafe { text((self.api.geterr)(self.ptr)) }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: ptr came from pcap_create / pcap_open_offline and is closed once.
        unsafe { (self.api.close)(self.ptr) }
    }
}

/// `pcap_breakloop`, callable from any thread while the handle is open.
pub struct Breaker {
    api: &'static Api,
    target: Mutex<Option<SendPtr>>,
}

struct SendPtr(*mut PcapT);
// SAFETY: only used for pcap_breakloop, which libpcap allows from other threads.
unsafe impl Send for SendPtr {}

impl Interrupt for Breaker {
    fn interrupt(&self) {
        let target = self.target.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(handle) = target.as_ref() {
            // SAFETY: the handle cannot be closed while this lock is held.
            unsafe { (self.api.breakloop)(handle.0) }
        }
    }
}

/// A libpcap handle as the engine's `Source`.
pub struct PcapSource {
    handle: Handle,
    breaker: Arc<Breaker>,
    offline: bool,
}

impl Drop for PcapSource {
    fn drop(&mut self) {
        // Disarm the breaker first; `handle` is closed right after this body.
        *self.breaker.target.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }
}

unsafe extern "C" fn on_packet(user: *mut u8, header: *const PktHdr, data: *const u8) {
    if user.is_null() || header.is_null() {
        return;
    }
    // SAFETY: `user` is the &mut Vec<Frame> passed to pcap_dispatch below, and
    // `header`/`data` describe one captured packet, valid during this call.
    let out = &mut *(user as *mut Vec<Frame>);
    let header = &*header;
    let bytes = if data.is_null() || header.caplen == 0 {
        &[][..]
    } else {
        std::slice::from_raw_parts(data, header.caplen as usize)
    };
    let ts = header.ts.tv_sec as f64 + header.ts.tv_usec as f64 / 1_000_000.0;
    out.push(Frame { ts, data: bytes.to_vec() });
}

impl Source for PcapSource {
    fn read(&mut self, max: usize, out: &mut Vec<Frame>) -> Read {
        let api = self.handle.api;
        let count = c_int::try_from(max).unwrap_or(c_int::MAX);
        // SAFETY: the handle is open, and `out` outlives the call.
        let status = unsafe { (api.dispatch)(self.handle.ptr, count, on_packet, out as *mut Vec<Frame> as *mut u8) };
        match status {
            n if n > 0 => Read::Frames,
            0 if self.offline => Read::Eof,
            0 | PCAP_ERROR_BREAK => Read::Timeout,
            _ => Read::Failed(self.handle.error()),
        }
    }

    fn kernel_stats(&mut self) -> Option<KernelStats> {
        if self.offline {
            return None;
        }
        let mut stat = Stat::default();
        // SAFETY: the handle is open; `stat` has room for every platform's layout.
        if unsafe { (self.handle.api.stats)(self.handle.ptr, &mut stat) } != 0 {
            return None;
        }
        Some(KernelStats {
            received: u64::from(stat.recv),
            dropped: u64::from(stat.drop),
            if_dropped: u64::from(stat.ifdrop),
        })
    }
}

/// An open capture, ready to hand to the engine.
pub struct Opened {
    pub source: PcapSource,
    pub breaker: Arc<Breaker>,
    pub device: String,
    pub linktype: i32,
    pub filter: Option<String>,
}

pub struct LiveOptions {
    pub snaplen: i32,
    pub promisc: bool,
    pub buffer_bytes: i32,
    pub timeout_ms: i32,
}

fn opened(handle: Handle, device: String, filter: Option<String>, offline: bool) -> Opened {
    // SAFETY: the handle is open (and activated, for a live one).
    let linktype = unsafe { (handle.api.datalink)(handle.ptr) };
    let breaker = Arc::new(Breaker { api: handle.api, target: Mutex::new(Some(SendPtr(handle.ptr))) });
    Opened { source: PcapSource { handle, breaker: Arc::clone(&breaker), offline }, breaker, device, linktype, filter }
}

/// Open `wanted` (or the default device) for live capture, now.
pub fn open_live(wanted: Option<&str>, filters: &[String], options: &LiveOptions) -> Result<Opened, CaptureError> {
    let api = api()?;
    // The device list only helps (friendly names, the default, the error
    // message); a failure to list is not a failure to capture.
    let devices = list_devices().unwrap_or_default();
    let available = device::offer(&devices);
    let resolved = wanted.and_then(|wanted| device::resolve(wanted, &devices));
    // A name no listed device answers to: if opening it fails, the name is why.
    let known = wanted.is_none() || resolved.is_some() || devices.is_empty();
    let name = match wanted {
        Some(wanted) => resolved.map_or_else(|| wanted.to_owned(), |d| d.name.clone()),
        None => match device::pick_default(&devices, device::route_ipv4(), cfg!(target_os = "linux")) {
            Some(chosen) => chosen.name.clone(),
            None if cfg!(target_os = "linux") => "any".to_owned(),
            None => {
                return Err(classify(
                    PCAP_ERROR_NO_SUCH_DEVICE,
                    "(default)",
                    "no capture devices are visible",
                    &available,
                    true,
                ))
            }
        },
    };
    let c_name = CString::new(name.as_str())
        .map_err(|_| CaptureError::NoSuchDevice(format!("{name:?} is not a valid device name")))?;

    let mut errbuf = [0 as c_char; ERRBUF_SIZE];
    // SAFETY: both pointers are valid for the call.
    let ptr = unsafe { (api.create)(c_name.as_ptr(), errbuf.as_mut_ptr()) };
    if ptr.is_null() {
        return Err(classify(PCAP_ERROR, &name, &errbuf_text(&errbuf), &available, known));
    }
    let handle = Handle { api, ptr };
    // SAFETY: setters on a created, not yet activated handle. Their failures
    // (an option this platform lacks) are not fatal; activate decides.
    let status = unsafe {
        (api.set_snaplen)(ptr, options.snaplen);
        (api.set_promisc)(ptr, c_int::from(options.promisc));
        (api.set_timeout)(ptr, options.timeout_ms);
        (api.set_buffer_size)(ptr, options.buffer_bytes);
        (api.activate)(ptr)
    };
    if status < 0 {
        let detail = match handle.error() {
            message if !message.is_empty() && status == PCAP_ERROR => message,
            // SAFETY: statustostr returns a static string for any code.
            _ => unsafe { text((api.statustostr)(status)) },
        };
        return Err(classify(status, &name, &detail, &available, known));
    }
    let filter = apply_filters(&handle, filters)?;
    let label = devices.iter().find(|d| d.name == name).map_or_else(|| name.clone(), Device::label);
    Ok(opened(handle, label, filter, false))
}

/// Open a capture file through libpcap.
pub fn open_offline(path: &str, filters: &[String]) -> Result<Opened, CaptureError> {
    let api = api()?;
    if !Path::new(path).is_file() {
        return Err(CaptureError::FileNotFound(format!("No such capture file: {path}")));
    }
    let c_path = CString::new(path).map_err(|_| CaptureError::FileNotFound(format!("{path:?} is not a valid path")))?;
    let mut errbuf = [0 as c_char; ERRBUF_SIZE];
    // SAFETY: both pointers are valid for the call.
    let ptr = unsafe { (api.open_offline)(c_path.as_ptr(), errbuf.as_mut_ptr()) };
    if ptr.is_null() {
        return Err(CaptureError::BadFile(format!("Cannot read {path}: {}", errbuf_text(&errbuf))));
    }
    let handle = Handle { api, ptr };
    let filter = apply_filters(&handle, filters)?;
    Ok(opened(handle, path.to_owned(), filter, true))
}

/// Apply the first filter in `filters` that compiles for this handle's link
/// type. Callers pass fallbacks after the filter they want: the OT default
/// tries a VLAN-aware form first, which loopback and Linux "any" reject.
fn apply_filters(handle: &Handle, filters: &[String]) -> Result<Option<String>, CaptureError> {
    let api = handle.api;
    let mut last_error = None;
    for filter in filters {
        let c_filter = CString::new(filter.as_str()).map_err(|_| {
            CaptureError::BadFilter(format!("Invalid capture filter {filter:?}: it contains a NUL byte"))
        })?;
        let mut program = BpfProgram { bf_len: 0, bf_insns: ptr::null_mut() };
        // SAFETY: the handle is open; `program` is filled by compile and freed below.
        unsafe {
            if (api.compile)(handle.ptr, &mut program, c_filter.as_ptr(), 1, PCAP_NETMASK_UNKNOWN) != 0 {
                last_error = Some(format!("Invalid capture filter {filter:?}: {}", handle.error()));
                continue;
            }
            let status = (api.setfilter)(handle.ptr, &mut program);
            (api.freecode)(&mut program);
            if status != 0 {
                last_error = Some(format!("Cannot apply capture filter {filter:?}: {}", handle.error()));
                continue;
            }
        }
        return Ok(Some(filter.clone()));
    }
    last_error.map_or(Ok(None), |message| Err(CaptureError::BadFilter(message)))
}

/// Every device libpcap can capture on, with friendly names where the OS has them.
pub fn list_devices() -> Result<Vec<Device>, CaptureError> {
    let api = api()?;
    let mut head: *mut PcapIf = ptr::null_mut();
    let mut errbuf = [0 as c_char; ERRBUF_SIZE];
    // SAFETY: both pointers are valid; the list is freed below.
    if unsafe { (api.findalldevs)(&mut head, errbuf.as_mut_ptr()) } != 0 {
        return Err(CaptureError::Failed(errbuf_text(&errbuf)));
    }
    let mut devices = Vec::new();
    let mut cursor = head;
    while !cursor.is_null() {
        // SAFETY: a node of the list findalldevs returned, alive until freealldevs.
        let node = unsafe { &*cursor };
        let name = unsafe { text(node.name) };
        let description = Some(unsafe { text(node.description) }).filter(|d| !d.is_empty());
        let mut ipv4 = Vec::new();
        let mut address = node.addresses;
        while !address.is_null() {
            // SAFETY: as above, for the node's address list.
            let entry = unsafe { &*address };
            if let Some(ip) = unsafe { sockaddr_ipv4(entry.addr) } {
                ipv4.push(ip);
            }
            address = entry.next;
        }
        devices.push(Device { alias: device::alias_for(&name), name, description, flags: node.flags, ipv4 });
        cursor = node.next;
    }
    // SAFETY: head came from findalldevs and is freed once.
    unsafe { (api.freealldevs)(head) };
    Ok(devices)
}

/// The IPv4 address in a `struct sockaddr`, if it holds one.
///
/// SAFETY: `sa` is null or points to a sockaddr at least as long as its family needs.
unsafe fn sockaddr_ipv4(sa: *const u8) -> Option<Ipv4Addr> {
    const AF_INET: u16 = 2; // the same on Linux, macOS, the BSDs and Windows
    if sa.is_null() {
        return None;
    }
    // BSD-derived systems start a sockaddr with a length byte, then the family.
    #[cfg(any(target_vendor = "apple", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd"))]
    let family = u16::from(*sa.add(1));
    #[cfg(not(any(target_vendor = "apple", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd")))]
    let family = u16::from_ne_bytes([*sa, *sa.add(1)]);
    (family == AF_INET).then(|| Ipv4Addr::new(*sa.add(4), *sa.add(5), *sa.add(6), *sa.add(7)))
}

#[cfg(test)]
mod tests {
    //! These need libpcap on the machine. Where it is missing they say so and
    //! pass: the CI job that has it runs them for real.
    use super::*;

    fn sample() -> String {
        concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/ot.pcap").to_owned()
    }

    fn have_libpcap() -> bool {
        match api() {
            Ok(api) => {
                eprintln!("libpcap: {}", api.path);
                true
            }
            Err(error) => {
                eprintln!("skipped: {error}");
                false
            }
        }
    }

    fn read_all(mut source: PcapSource) -> Vec<Frame> {
        let mut frames = Vec::new();
        loop {
            match source.read(64, &mut frames) {
                Read::Frames | Read::Timeout => {}
                Read::Eof => return frames,
                Read::Failed(error) => panic!("{error}"),
            }
        }
    }

    #[test]
    fn a_capture_file_reads_through_libpcap() {
        if !have_libpcap() {
            return;
        }
        let opened = open_offline(&sample(), &[]).unwrap();
        assert_eq!(opened.linktype, 1);
        assert_eq!(opened.filter, None);
        let frames = read_all(opened.source);
        // The practice capture `pyscan lab` writes: 22 Ethernet frames.
        assert_eq!(frames.len(), 22);
        assert!((frames[0].ts - 1_700_000_000.9).abs() < 1e-6);
        assert_eq!(frames[0].data.len(), 66);
    }

    #[test]
    fn a_filter_is_applied_and_the_first_that_compiles_wins() {
        if !have_libpcap() {
            return;
        }
        let filters = vec!["this is not bpf".to_owned(), "tcp port 2404".to_owned()];
        let opened = open_offline(&sample(), &filters).unwrap();
        assert_eq!(opened.filter.as_deref(), Some("tcp port 2404"));
        assert_eq!(read_all(opened.source).len(), 3); // the IEC-104 exchange
    }

    #[test]
    fn a_filter_that_never_compiles_is_refused_with_libpcaps_reason() {
        if !have_libpcap() {
            return;
        }
        match open_offline(&sample(), &["tcp port".to_owned()]) {
            Err(CaptureError::BadFilter(message)) => {
                assert!(message.starts_with("Invalid capture filter \"tcp port\""), "{message}")
            }
            Err(other) => panic!("wrong error: {other}"),
            Ok(_) => panic!("a broken filter was accepted"),
        }
    }

    #[test]
    fn missing_and_unreadable_files_are_told_apart() {
        if !have_libpcap() {
            return;
        }
        assert!(matches!(open_offline("no/such/file.pcap", &[]), Err(CaptureError::FileNotFound(_))));
        let not_a_capture = concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml");
        assert!(matches!(open_offline(not_a_capture, &[]), Err(CaptureError::BadFile(_))));
    }

    #[test]
    fn the_library_reports_its_version_and_devices_list_without_failing() {
        if !have_libpcap() {
            return;
        }
        assert!(library_version().unwrap().to_lowercase().contains("pcap"));
        // Listing may legitimately be empty without privileges; it must not crash.
        let _ = list_devices();
    }
}
