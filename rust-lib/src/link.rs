//! A link to a Keycard: APDUs to a smart-card reader over PC/SC, or over TCP to the Keycard
//! applet in jCardSim, in tests. `KEYCARD_SIMULATOR=host:port` picks the simulator.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use keycard_rs::{ApduCommand, ApduResponse, CardChannel, Error};

/// The CA that signs the simulator's card identity: the test CA of the applet's own tests. Only
/// the simulator's link trusts it; a reader trusts the CAs keycard-rs names for real cards.
pub const SIMULATOR_CA: [u8; 33] = [
    0x02, 0x58, 0x77, 0x22, 0x0a, 0xaa, 0xe6, 0xe5, 0x4a, 0x6f, 0x97, 0x46, 0x02, 0xd5, 0x99, 0x5c,
    0x0f, 0xe2, 0x4a, 0x3e, 0xa7, 0xdd, 0xab, 0xd8, 0x64, 0x4b, 0xec, 0x79, 0x5b, 0x9d, 0xa0, 0x07,
    0x43,
];

/// The simulator's name as a reader.
pub const SIMULATOR_READER: &str = "Keycard simulator";

/// How long one answer may take: a card computes, it never waits on a person.
const PATIENCE: Duration = Duration::from_secs(60);

/// A reader holding a card. `epoch` changes when a card is inserted again; `None` means the link
/// can't tell, so the card is read again each time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slot {
    pub reader: String,
    pub epoch: Option<u64>,
}

/// One session with the card in a reader. A PC/SC session resets the card when it ends, so no
/// verified PIN outlives it.
pub enum Channel {
    Tcp(TcpLink),
    #[cfg(feature = "pcsc")]
    Pcsc(PcscLink),
}

impl CardChannel for Channel {
    fn send(&mut self, cmd: &ApduCommand) -> Result<ApduResponse, Error> {
        match self {
            Channel::Tcp(t) => t.send(cmd),
            #[cfg(feature = "pcsc")]
            Channel::Pcsc(p) => p.send(cmd),
        }
    }

    fn is_connected(&self) -> bool {
        match self {
            Channel::Tcp(_) => true,
            #[cfg(feature = "pcsc")]
            Channel::Pcsc(p) => p.card.is_some(),
        }
    }
}

/// The readers this module can reach.
pub trait Readers: Send + Sync {
    /// The readers holding a card now.
    fn present(&self) -> Vec<Slot>;
    /// Every connected reader, empty or not.
    fn readers(&self) -> Vec<String> {
        self.present().into_iter().map(|s| s.reader).collect()
    }
    /// A session with the card in `reader`; `keep` leaves the card as it is when the session ends.
    fn connect(&self, reader: &str, keep: bool) -> Result<Channel, String>;
    /// The CAs a 4.0 card's identity must be signed by.
    fn trusted_cas(&self) -> Vec<[u8; 33]>;
    /// Whether the smart-card service can be reached, so the UI can say why no reader shows.
    fn service(&self) -> Service {
        Service::Ok
    }
}

/// The smart-card service, as the last attempt to reach it found it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Service {
    Ok,
    /// Linux: no pcsc-lite client library on the host. The module uses the host's, never one of
    /// its own, so its protocol matches the host's pcscd and it gets the distro's security fixes.
    NotInstalled,
    /// The client is there but no pcscd answers: not installed, or not running.
    NotRunning,
    /// pcscd answers but refuses this process (polkit's access_pcsc): Basecamp wasn't started
    /// from the active desktop session, e.g. over SSH or as a background service.
    NotAllowed,
}

impl Service {
    pub fn as_str(self) -> &'static str {
        match self {
            Service::Ok => "ok",
            Service::NotInstalled => "not_installed",
            Service::NotRunning => "not_running",
            Service::NotAllowed => "not_allowed",
        }
    }
}

/// APDUs over TCP: each one length-prefixed, its answer the data's length, the data and the
/// status word, as the simulator in `sim/` serves them.
pub struct TcpLink {
    stream: TcpStream,
}

impl TcpLink {
    pub fn connect(addr: &str) -> std::io::Result<Self> {
        let stream = TcpStream::connect(addr)?;
        let _ = stream.set_nodelay(true);
        stream.set_read_timeout(Some(PATIENCE))?;
        Ok(TcpLink { stream })
    }

    /// Raw bytes in, the answer with its status word out.
    pub fn exchange(&mut self, apdu: &[u8]) -> std::io::Result<Vec<u8>> {
        let mut out = (apdu.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(apdu);
        self.stream.write_all(&out)?;
        let mut len = [0u8; 4];
        self.stream.read_exact(&mut len)?;
        let mut answer = vec![0u8; u32::from_be_bytes(len) as usize + 2];
        self.stream.read_exact(&mut answer)?;
        Ok(answer)
    }
}

impl CardChannel for TcpLink {
    fn send(&mut self, cmd: &ApduCommand) -> Result<ApduResponse, Error> {
        ApduResponse::new(&self.exchange(&cmd.serialize())?)
    }

    fn is_connected(&self) -> bool {
        true
    }
}

/// The Keycard applet in jCardSim at `host:port`, as one reader that always holds the card.
pub struct Simulator {
    addr: String,
}

impl Simulator {
    pub fn new(addr: impl Into<String>) -> Self {
        Simulator { addr: addr.into() }
    }
}

impl Readers for Simulator {
    fn present(&self) -> Vec<Slot> {
        let Ok(mut link) = TcpLink::connect(&self.addr) else {
            return Vec::new();
        };
        // As a reader's event count: how often the simulator swapped in a fresh card.
        let epoch = link
            .exchange(&[0xff, 0x7f, 0x01, 0x00])
            .ok()
            .filter(|r| r.len() == 6 && r[4..] == [0x90, 0x00])
            .map(|r| u64::from(u32::from_be_bytes([r[0], r[1], r[2], r[3]])));
        vec![Slot {
            reader: SIMULATOR_READER.into(),
            epoch,
        }]
    }

    fn connect(&self, _reader: &str, _keep: bool) -> Result<Channel, String> {
        TcpLink::connect(&self.addr)
            .map(Channel::Tcp)
            .map_err(|e| format!("{}: {e}", self.addr))
    }

    fn trusted_cas(&self) -> Vec<[u8; 33]> {
        vec![SIMULATOR_CA]
    }
}

/// A card in a PC/SC reader.
#[cfg(feature = "pcsc")]
pub struct PcscLink {
    card: Option<pcsc::Card>,
    keep: bool,
}

#[cfg(feature = "pcsc")]
impl CardChannel for PcscLink {
    fn send(&mut self, cmd: &ApduCommand) -> Result<ApduResponse, Error> {
        let card = self
            .card
            .as_ref()
            .ok_or_else(|| Error::io_other("the card's session is closed"))?;
        let mut buf = [0u8; pcsc::MAX_BUFFER_SIZE_EXTENDED];
        let answer = card
            .transmit(&cmd.serialize(), &mut buf)
            .map_err(Error::io_other)?;
        ApduResponse::new(answer)
    }

    fn is_connected(&self) -> bool {
        self.card.is_some()
    }
}

#[cfg(feature = "pcsc")]
impl Drop for PcscLink {
    fn drop(&mut self) {
        if let Some(card) = self.card.take() {
            let how = if self.keep {
                pcsc::Disposition::LeaveCard
            } else {
                pcsc::Disposition::ResetCard
            };
            let _ = card.disconnect(how);
        }
    }
}

/// Linux: the module talks to pcscd through the host's own pcsc-lite client, never one it
/// carries. The client must speak the protocol of the host's pcscd, which only the host's own
/// library is sure to (pcsc-lite 2.3.0 against Ubuntu 24.04's pcscd 2.0.3 fails with
/// SCARD_E_SERVICE_STOPPED), and the distro keeps it patched.
///
/// The package still links pcsc-lite's redirecting `libpcsclite.so.1`, which loads the real
/// client on the first call from `LIBPCSCLITE_DELEGATE`, else from the /nix/store path it was
/// built with. Point it at the host's library before that call. A value someone already set
/// wins. Without a host library this returns false and no PC/SC call is made, so the redirect
/// never falls back to the store path.
///
/// Not cached while missing: someone who installs pcsc-lite while Basecamp runs gets their
/// readers on the next look, since the redirect hasn't loaded anything yet.
#[cfg(all(feature = "pcsc", target_os = "linux"))]
fn use_host_pcsclite() -> bool {
    if std::env::var_os("LIBPCSCLITE_DELEGATE").is_some_and(|v| !v.is_empty()) {
        return true;
    }
    match host_pcsclite(|p| p.is_file()) {
        Some(lib) => {
            // Set once before the first PC/SC call while the context mutex is held.
            // Note: POSIX setenv is not thread-safe against concurrent getenv in other host
            // threads; a future cleanup should dlopen the host library directly instead of
            // relying on pcsc-lite's redirector.
            std::env::set_var("LIBPCSCLITE_DELEGATE", lib);
            true
        }
        None => false,
    }
}

/// The host's pcsc-lite client: its real library where the distro splits it out like the
/// package does, else its `libpcsclite.so.1`, in the usual library directories.
#[cfg(target_os = "linux")]
#[cfg_attr(not(feature = "pcsc"), allow(dead_code))]
fn host_pcsclite(exists: impl Fn(&std::path::Path) -> bool) -> Option<std::path::PathBuf> {
    #[cfg(target_arch = "x86_64")]
    const TRIPLET: &str = "x86_64-linux-gnu";
    #[cfg(target_arch = "aarch64")]
    const TRIPLET: &str = "aarch64-linux-gnu";
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    const TRIPLET: &str = "";

    let mut dirs = Vec::new();
    if !TRIPLET.is_empty() {
        dirs.push(format!("/usr/lib/{TRIPLET}"));
        dirs.push(format!("/lib/{TRIPLET}"));
    }
    for d in ["/usr/lib64", "/usr/lib", "/lib64", "/lib", "/run/current-system/sw/lib"] {
        dirs.push(d.to_string());
    }
    // Search directories in priority order (64-bit / multiarch first) so a 32-bit
    // libpcsclite_real.so.1 in /usr/lib cannot shadow a 64-bit libpcsclite.so.1 in /usr/lib64.
    dirs.iter()
        .flat_map(|d| {
            ["libpcsclite_real.so.1", "libpcsclite.so.1"]
                .iter()
                .map(move |name| std::path::Path::new(d).join(name))
        })
        .find(|p| exists(p))
}

#[cfg(feature = "pcsc")]
enum PcscErr {
    #[cfg(target_os = "linux")]
    NotInstalled,
    NotRunning,
    NotAllowed,
    Other(pcsc::Error),
}

#[cfg(feature = "pcsc")]
impl PcscErr {
    fn service(&self) -> Service {
        match self {
            #[cfg(target_os = "linux")]
            PcscErr::NotInstalled => Service::NotInstalled,
            PcscErr::NotRunning => Service::NotRunning,
            PcscErr::NotAllowed => Service::NotAllowed,
            // Another error (a card, a reader) says the service itself answered.
            PcscErr::Other(_) => Service::Ok,
        }
    }

    fn message(&self) -> String {
        match self {
            #[cfg(target_os = "linux")]
            PcscErr::NotInstalled => "PC/SC: pcsc-lite is not installed".into(),
            PcscErr::NotRunning => "PC/SC: the smart-card service is not running".into(),
            PcscErr::NotAllowed => "PC/SC: the smart-card service refused this process".into(),
            PcscErr::Other(e) => format!("PC/SC: {e}"),
        }
    }
}

/// The smart-card readers PC/SC knows: pcscd on Linux, the system's service elsewhere.
#[cfg(feature = "pcsc")]
pub struct Pcsc {
    ctx: std::sync::Mutex<Option<pcsc::Context>>,
    service: std::sync::Mutex<Service>,
}

#[cfg(feature = "pcsc")]
impl Pcsc {
    pub fn new() -> Self {
        Pcsc {
            ctx: std::sync::Mutex::new(None),
            service: std::sync::Mutex::new(Service::Ok),
        }
    }

    /// The context, established on first use and again after the service restarts. Notes how
    /// the service was found, for `service`.
    fn with_ctx<T>(
        &self,
        f: impl Fn(&pcsc::Context) -> Result<T, pcsc::Error>,
    ) -> Result<T, String> {
        let r = self.with_ctx_inner(f);
        let state = match &r {
            Ok(_) => Service::Ok,
            Err(e) => e.service(),
        };
        *self.service.lock().unwrap_or_else(|e| e.into_inner()) = state;
        r.map_err(|e| e.message())
    }

    fn with_ctx_inner<T>(
        &self,
        f: impl Fn(&pcsc::Context) -> Result<T, pcsc::Error>,
    ) -> Result<T, PcscErr> {
        let mut guard = self.ctx.lock().unwrap_or_else(|e| e.into_inner());
        for _ in 0..2 {
            if guard.is_none() {
                #[cfg(target_os = "linux")]
                if !use_host_pcsclite() {
                    return Err(PcscErr::NotInstalled);
                }
                *guard = Some(match pcsc::Context::establish(pcsc::Scope::User) {
                    Ok(c) => c,
                    Err(pcsc::Error::NoService) | Err(pcsc::Error::ServiceStopped) => {
                        return Err(PcscErr::NotRunning)
                    }
                    Err(pcsc::Error::SecurityViolation) => return Err(PcscErr::NotAllowed),
                    Err(e) => return Err(PcscErr::Other(e)),
                });
            }
            match f(guard.as_ref().expect("just made")) {
                Err(pcsc::Error::InvalidHandle)
                | Err(pcsc::Error::NoService)
                | Err(pcsc::Error::ServiceStopped) => *guard = None,
                Err(pcsc::Error::SecurityViolation) => {
                    *guard = None;
                    return Err(PcscErr::NotAllowed);
                }
                other => return other.map_err(PcscErr::Other),
            }
        }
        Err(PcscErr::NotRunning)
    }
}

#[cfg(feature = "pcsc")]
impl Default for Pcsc {
    fn default() -> Self {
        Pcsc::new()
    }
}

#[cfg(feature = "pcsc")]
impl Readers for Pcsc {
    fn service(&self) -> Service {
        *self.service.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn readers(&self) -> Vec<String> {
        self.with_ctx(|ctx| match ctx.list_readers_owned() {
            Ok(r) => Ok(r.iter().map(|n| n.to_string_lossy().into_owned()).collect()),
            Err(pcsc::Error::NoReadersAvailable) => Ok(Vec::new()),
            Err(e) => Err(e),
        })
        .unwrap_or_default()
    }

    fn present(&self) -> Vec<Slot> {
        self.with_ctx(|ctx| {
            let readers = match ctx.list_readers_owned() {
                Ok(r) => r,
                Err(pcsc::Error::NoReadersAvailable) => return Ok(Vec::new()),
                Err(e) => return Err(e),
            };
            let mut states: Vec<pcsc::ReaderState> = readers
                .into_iter()
                .map(|r| pcsc::ReaderState::new(r, pcsc::State::UNAWARE))
                .collect();
            if states.is_empty() {
                return Ok(Vec::new());
            }
            match ctx.get_status_change(Duration::ZERO, &mut states) {
                Ok(()) | Err(pcsc::Error::Timeout) => {}
                Err(e) => return Err(e),
            }
            Ok(states
                .iter()
                .filter(|s| {
                    let st = s.event_state();
                    st.contains(pcsc::State::PRESENT) && !st.contains(pcsc::State::MUTE)
                })
                .map(|s| Slot {
                    reader: s.name().to_string_lossy().into_owned(),
                    epoch: Some(u64::from(s.event_count())),
                })
                .collect())
        })
        .unwrap_or_default()
    }

    fn connect(&self, reader: &str, keep: bool) -> Result<Channel, String> {
        let name = std::ffi::CString::new(reader).map_err(|e| e.to_string())?;
        let card =
            self.with_ctx(|ctx| ctx.connect(&name, pcsc::ShareMode::Shared, pcsc::Protocols::ANY))?;
        Ok(Channel::Pcsc(PcscLink {
            card: Some(card),
            keep,
        }))
    }

    fn trusted_cas(&self) -> Vec<[u8; 33]> {
        vec![keycard_rs::constants::DEFAULT_CA_PUBLIC_KEY]
    }
}

/// The readers to use: the simulator when `KEYCARD_SIMULATOR` names one, else PC/SC.
pub fn from_env() -> Box<dyn Readers> {
    match std::env::var("KEYCARD_SIMULATOR") {
        Ok(addr) if !addr.trim().is_empty() => Box::new(Simulator::new(addr.trim())),
        #[cfg(feature = "pcsc")]
        _ => Box::new(Pcsc::new()),
        #[cfg(not(feature = "pcsc"))]
        _ => Box::new(Simulator::new("")),
    }
}

#[cfg(all(test, target_os = "linux"))]
mod host_pcsclite_tests {
    use super::host_pcsclite;
    use std::path::{Path, PathBuf};

    fn on(files: &[String]) -> Option<PathBuf> {
        host_pcsclite(|p| files.iter().any(|f| Path::new(f) == p))
    }

    #[test]
    fn picks_the_host_client() {
        let triplet = if cfg!(target_arch = "aarch64") { "aarch64-linux-gnu" } else { "x86_64-linux-gnu" };
        // Debian/Ubuntu: one client library in the multiarch directory.
        let ubuntu = format!("/usr/lib/{triplet}/libpcsclite.so.1");
        assert_eq!(on(&[ubuntu.clone()]), Some(PathBuf::from(&ubuntu)));
        // A distro that splits it like the package does: the real library, not the redirect.
        let split = ["/usr/lib/libpcsclite.so.1".to_string(), "/usr/lib/libpcsclite_real.so.1".to_string()];
        assert_eq!(on(&split), Some(PathBuf::from("/usr/lib/libpcsclite_real.so.1")));
        // 64-bit /usr/lib64 takes precedence over a 32-bit /usr/lib/libpcsclite_real.so.1.
        let multilib = [
            "/usr/lib64/libpcsclite.so.1".to_string(),
            "/usr/lib/libpcsclite_real.so.1".to_string(),
        ];
        assert_eq!(on(&multilib), Some(PathBuf::from("/usr/lib64/libpcsclite.so.1")));
        // NixOS: the system profile.
        assert_eq!(
            on(&["/run/current-system/sw/lib/libpcsclite.so.1".to_string()]),
            Some(PathBuf::from("/run/current-system/sw/lib/libpcsclite.so.1"))
        );
        // None: not installed. The module then makes no PC/SC call at all.
        assert_eq!(on(&[]), None);
    }
}

#[cfg(test)]
mod service_tests {
    use super::Service;

    #[test]
    fn service_names_are_the_api() {
        assert_eq!(Service::Ok.as_str(), "ok");
        assert_eq!(Service::NotInstalled.as_str(), "not_installed");
        assert_eq!(Service::NotRunning.as_str(), "not_running");
        assert_eq!(Service::NotAllowed.as_str(), "not_allowed");
    }
}
