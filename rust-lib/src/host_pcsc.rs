//! Linux: the `SCard*` functions the pcsc crate calls, forwarded to the host's own pcsc-lite
//! client, loaded at runtime. Nothing is linked or packaged: only the host's library is sure to
//! speak its pcscd's protocol (2.3.0 against Ubuntu 24.04's 2.0.3 fails), and the distro patches it.

use std::ffi::{c_char, c_long, c_ulong, c_void, CStr, CString};
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use pcsc::ffi::{SCARD_IO_REQUEST, SCARD_READERSTATE};

/// Why no client could be loaded.
#[derive(Debug, PartialEq, Eq)]
pub enum Missing {
    /// None on the host.
    NotInstalled,
    /// One is there but doesn't load: another architecture, or a newer glibc than this process's.
    NotLoadable,
}

const INTERNAL_ERROR: c_long = 0x8010_0001;

macro_rules! forward {
    ($(fn $name:ident($($arg:ident: $ty:ty),*);)*) => {
        #[allow(non_snake_case)]
        struct Api { $($name: unsafe extern "C" fn($($ty),*) -> c_long,)* }

        impl Api {
            /// # Safety
            /// `lib` must be a pcsc-lite client's dlopen handle.
            unsafe fn of(lib: *mut c_void) -> Result<Api, String> {
                Ok(Api { $($name: {
                    let symbol = libc::dlsym(lib, concat!(stringify!($name), "\0").as_ptr().cast());
                    if symbol.is_null() {
                        return Err(concat!("no ", stringify!($name)).into());
                    }
                    std::mem::transmute::<*mut c_void, unsafe extern "C" fn($($ty),*) -> c_long>(symbol)
                },)* })
            }
        }

        $(
            #[no_mangle]
            #[allow(non_snake_case, clippy::too_many_arguments)]
            unsafe extern "C" fn $name($($arg: $ty),*) -> c_long {
                match API.get() {
                    Some(api) => (api.$name)($($arg),*),
                    None => INTERNAL_ERROR,
                }
            }
        )*
    };
}

// Every function the pcsc crate references.
forward! {
    fn SCardEstablishContext(scope: c_ulong, r1: *const c_void, r2: *const c_void, ctx: *mut c_long);
    fn SCardReleaseContext(ctx: c_long);
    fn SCardIsValidContext(ctx: c_long);
    fn SCardCancel(ctx: c_long);
    fn SCardConnect(ctx: c_long, reader: *const c_char, share: c_ulong, protocols: c_ulong, card: *mut c_long, active: *mut c_ulong);
    fn SCardReconnect(card: c_long, share: c_ulong, protocols: c_ulong, init: c_ulong, active: *mut c_ulong);
    fn SCardDisconnect(card: c_long, disposition: c_ulong);
    fn SCardGetStatusChange(ctx: c_long, timeout: c_ulong, states: *mut SCARD_READERSTATE, count: c_ulong);
    fn SCardListReaders(ctx: c_long, groups: *const c_char, readers: *mut c_char, len: *mut c_ulong);
    fn SCardBeginTransaction(card: c_long);
    fn SCardEndTransaction(card: c_long, disposition: c_ulong);
    fn SCardStatus(card: c_long, reader: *mut c_char, reader_len: *mut c_ulong, state: *mut c_ulong, protocol: *mut c_ulong, atr: *mut u8, atr_len: *mut c_ulong);
    fn SCardGetAttrib(card: c_long, id: c_ulong, attr: *mut u8, len: *mut c_ulong);
    fn SCardSetAttrib(card: c_long, id: c_ulong, attr: *const u8, len: c_ulong);
    fn SCardTransmit(card: c_long, send_pci: *const SCARD_IO_REQUEST, send: *const u8, send_len: c_ulong, recv_pci: *mut SCARD_IO_REQUEST, recv: *mut u8, recv_len: *mut c_ulong);
    fn SCardControl(card: c_long, code: c_ulong, send: *const u8, send_len: c_ulong, recv: *mut u8, recv_len: c_ulong, returned: *mut c_ulong);
}

const fn pci(protocol: c_ulong) -> SCARD_IO_REQUEST {
    SCARD_IO_REQUEST {
        dwProtocol: protocol,
        cbPciLength: std::mem::size_of::<SCARD_IO_REQUEST>() as c_ulong,
    }
}
#[no_mangle]
#[allow(non_upper_case_globals)]
static g_rgSCardT0Pci: SCARD_IO_REQUEST = pci(1);
#[no_mangle]
#[allow(non_upper_case_globals)]
static g_rgSCardT1Pci: SCARD_IO_REQUEST = pci(2);
#[no_mangle]
#[allow(non_upper_case_globals)]
static g_rgSCardRawPci: SCARD_IO_REQUEST = pci(4);

static API: OnceLock<Api> = OnceLock::new();

/// Load the host's client, once. A failure isn't kept, so installing pcsc-lite while Basecamp
/// runs is enough.
pub fn load() -> Result<(), Missing> {
    static LAST: Mutex<String> = Mutex::new(String::new());
    if API.get().is_some() {
        return Ok(());
    }
    let (found, log) = first_loadable(&candidates());
    // The watcher asks every other second: say a failure once.
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    if found.is_err() && *last != log {
        eprintln!("keycard_module: no pcsc-lite client could be loaded: {log}");
        *last = log;
    }
    let _ = API.set(found?);
    Ok(())
}

/// `LIBPCSCLITE_DELEGATE` alone when set, as pcsc-lite's own redirect has it. Else by name, which
/// follows the host's loader configuration, then by path: a nix-built host process doesn't read
/// that configuration. On NixOS, last, the client this was built with, if it is in the store.
fn candidates() -> Vec<String> {
    if let Some(lib) = std::env::var("LIBPCSCLITE_DELEGATE")
        .ok()
        .filter(|v| !v.is_empty())
    {
        return vec![lib];
    }
    const NAMES: [&str; 2] = ["libpcsclite_real.so.1", "libpcsclite.so.1"];
    let multiarch = format!("/usr/lib/{}-linux-gnu", std::env::consts::ARCH);
    let dirs = [
        multiarch.as_str(),
        "/usr/lib64",
        "/usr/lib",
        "/lib64",
        "/lib",
        "/run/current-system/sw/lib",
    ];
    let mut all: Vec<String> = NAMES.iter().map(|n| n.to_string()).collect();
    for dir in dirs {
        all.extend(NAMES.iter().map(|n| format!("{dir}/{n}")));
    }
    if Path::new("/etc/NIXOS").exists() {
        all.extend(option_env!("KEYCARD_NIX_PCSCLITE").map(String::from));
    }
    all
}

/// The first candidate that loads and has every function, and what the others failed with.
fn first_loadable(candidates: &[String]) -> (Result<Api, Missing>, String) {
    let mut missing = Missing::NotInstalled;
    let mut log = Vec::new();
    for lib in candidates {
        // A bare name failing doesn't tell absent from broken; the paths do.
        let path = lib.contains('/');
        if path && !Path::new(lib).exists() {
            continue;
        }
        match open(lib) {
            Ok(api) => return (Ok(api), String::new()),
            Err(e) => {
                if path {
                    missing = Missing::NotLoadable;
                }
                log.push(format!("{lib}: {e}"));
            }
        }
    }
    (Err(missing), log.join("; "))
}

fn open(lib: &str) -> Result<Api, String> {
    let name = CString::new(lib).map_err(|e| e.to_string())?;
    // SAFETY: a valid C string; the handle is closed only when nothing of it is kept.
    unsafe {
        let handle = libc::dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
        if handle.is_null() {
            let e = libc::dlerror();
            return Err(if e.is_null() {
                "dlopen failed".into()
            } else {
                CStr::from_ptr(e).to_string_lossy().into_owned()
            });
        }
        Api::of(handle).inspect_err(|_| {
            libc::dlclose(handle);
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome(libs: &[&str]) -> Result<(), Missing> {
        let libs: Vec<String> = libs.iter().map(|l| l.to_string()).collect();
        first_loadable(&libs).0.map(|_| ())
    }

    #[test]
    fn absent_is_told_from_broken() {
        let bad = std::env::temp_dir().join(format!("keycard-bad-{}.so.1", std::process::id()));
        std::fs::write(&bad, "not an ELF").unwrap();
        let bad_path = bad.to_str().unwrap();
        assert_eq!(
            outcome(&["libnothere.so.1", "/nowhere/libpcsclite.so.1"]),
            Err(Missing::NotInstalled)
        );
        assert_eq!(outcome(&[bad_path]), Err(Missing::NotLoadable));
        // Loads, but isn't a pcsc-lite client.
        assert!(open("libc.so.6").is_err_and(|e| e == "no SCardEstablishContext"));
        std::fs::remove_file(bad).unwrap();
    }

    #[test]
    fn a_broken_library_does_not_hide_a_good_one() {
        // CI and the checks name a real client; it loads without a pcscd.
        let Ok(good) = std::env::var("KEYCARD_TEST_PCSCLITE") else {
            return;
        };
        let bad = std::env::temp_dir().join(format!("keycard-first-{}.so.1", std::process::id()));
        std::fs::write(&bad, "not an ELF").unwrap();
        assert_eq!(outcome(&[bad.to_str().unwrap(), &good]), Ok(()));
        std::fs::remove_file(bad).unwrap();
    }

    #[test]
    fn real_library_comes_first_and_64_bit_before_usr_lib() {
        if std::env::var_os("LIBPCSCLITE_DELEGATE").is_some() {
            return;
        }
        let all = candidates();
        let at = |p: &str| all.iter().position(|c| c == p).unwrap();
        assert_eq!(at("libpcsclite_real.so.1"), 0);
        assert!(at("/usr/lib64/libpcsclite.so.1") < at("/usr/lib/libpcsclite_real.so.1"));
        assert!(at("/usr/lib/libpcsclite_real.so.1") < at("/usr/lib/libpcsclite.so.1"));
    }
}
