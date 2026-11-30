//! Thin, safe wrappers over the Windows Filtering Platform (WFP) user-mode API.

use std::ffi::c_void;
use std::mem::zeroed;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::null_mut;
use std::sync::mpsc::Sender;

use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

use crate::logfmt::{decode_app_id, Blocked};
use crate::rules::{self, Action, App, Condition, FilterSpec, Layer};

/// An allowlist entry that could not be applied: (path, reason).
pub type Skipped = (String, String);

/// appwall's WFP provider (owner tag on everything it creates).
pub const PROVIDER_KEY: GUID = GUID::from_u128(0xc15a8d2d_cafb_4579_90da_8a6f696b95ec);
/// appwall's sublayer; all of its filters live here.
pub const SUBLAYER_KEY: GUID = GUID::from_u128(0xef90dcca_cd0a_4127_bfc4_6127a64584a0);
/// Sublayer used only by `appwall selftest` (temporary, never persistent).
pub const TEST_SUBLAYER_KEY: GUID = GUID::from_u128(0x579db648_7306_4fc5_9bdd_87f37c348fa5);

const FWP_E_FILTER_NOT_FOUND: u32 = 0x8032_0003;
const FWP_E_PROVIDER_NOT_FOUND: u32 = 0x8032_0005;
const FWP_E_SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;
const FWP_E_ALREADY_EXISTS: u32 = 0x8032_0009;
const ERROR_ACCESS_DENIED: u32 = 5;

pub type Result<T> = std::result::Result<T, String>;

fn check(code: u32, what: &str) -> Result<()> {
    match code {
        0 => Ok(()),
        ERROR_ACCESS_DENIED => Err(format!("{what}: access denied (run as administrator)")),
        c => Err(format!(
            "{what} failed: {} (0x{c:08X})",
            windows::core::HRESULT(c as i32).message()
        )),
    }
}

/// Null-terminated UTF-16 string that stays alive as long as this value.
struct Wide(Vec<u16>);

impl Wide {
    fn new(s: &str) -> Self {
        Wide(s.encode_utf16().chain(std::iter::once(0)).collect())
    }
    fn pcwstr(&self) -> PCWSTR {
        PCWSTR(self.0.as_ptr())
    }
    /// WFP takes display strings as PWSTR but never writes to them.
    fn pwstr(&mut self) -> PWSTR {
        PWSTR(self.0.as_mut_ptr())
    }
}

/// An open session with the filter engine. Closed on drop. Objects added
/// through a dynamic session are deleted automatically when it closes,
/// including when the process exits or crashes.
pub struct Engine(HANDLE);

impl Engine {
    pub fn open(dynamic: bool) -> Result<Self> {
        let mut session: FWPM_SESSION0 = unsafe { zeroed() };
        if dynamic {
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        }
        let mut handle = HANDLE::default();
        let code = unsafe {
            FwpmEngineOpen0(
                PCWSTR::null(),
                RPC_C_AUTHN_WINNT,
                None,
                Some(&session),
                &mut handle,
            )
        };
        check(code, "Opening the Windows Filtering Platform")?;
        Ok(Engine(handle))
    }

    /// Whether WFP records dropped connections (needed for the log).
    pub fn net_event_collection(&self) -> Result<bool> {
        let mut value: *mut FWP_VALUE0 = null_mut();
        let code =
            unsafe { FwpmEngineGetOption0(self.0, FWPM_ENGINE_COLLECT_NET_EVENTS, &mut value) };
        check(code, "Reading the WFP event collection setting")?;
        if value.is_null() {
            return Err("Reading the WFP event collection setting returned nothing".into());
        }
        unsafe {
            let on = (*value).r#type == FWP_UINT32 && (*value).Anonymous.uint32 != 0;
            FwpmFreeMemory0(&mut value as *mut *mut FWP_VALUE0 as *mut *mut c_void);
            Ok(on)
        }
    }

    /// Turns WFP's recording of dropped connections on or off. This is a
    /// machine-wide setting, so WFP refuses it from a dynamic session: call
    /// it on an engine opened with `Engine::open(false)`.
    pub fn set_net_event_collection(&self, on: bool) -> Result<()> {
        let value = FWP_VALUE0 {
            r#type: FWP_UINT32,
            Anonymous: FWP_VALUE0_0 { uint32: on as u32 },
        };
        let code = unsafe { FwpmEngineSetOption0(self.0, FWPM_ENGINE_COLLECT_NET_EVENTS, &value) };
        check(code, "Changing the WFP event collection setting")
    }

    pub fn begin(&self) -> Result<Transaction<'_>> {
        check(
            unsafe { FwpmTransactionBegin0(self.0, 0) },
            "Starting a WFP transaction",
        )?;
        Ok(Transaction {
            engine: self,
            done: false,
        })
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        unsafe {
            FwpmEngineClose0(self.0);
        }
    }
}

/// All changes inside a transaction apply together or not at all. Dropping
/// it without `commit` rolls everything back.
pub struct Transaction<'a> {
    engine: &'a Engine,
    done: bool,
}

impl Transaction<'_> {
    pub fn commit(mut self) -> Result<()> {
        self.done = true;
        check(
            unsafe { FwpmTransactionCommit0(self.engine.0) },
            "Applying the WFP changes",
        )
    }
}

impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        if !self.done {
            unsafe {
                FwpmTransactionAbort0(self.engine.0);
            }
        }
    }
}

/// Returns WFP's app ID for a program path. The file must exist.
pub fn app_id(path: &str) -> Result<Vec<u8>> {
    // Windows reports a running program by its full long path, but
    // FwpmGetAppIdFromFileName0 keeps 8.3 short names such as `RUNNER~1`
    // as given, so a rule built from a short path would never match.
    // Resolve the path to its final long form first.
    let resolved = std::fs::canonicalize(path)
        .map(|p| crate::allowlist::normalize(&p.to_string_lossy()))
        .unwrap_or_else(|_| path.to_string());
    let path = resolved.as_str();
    let wide = Wide::new(path);
    let mut blob: *mut FWP_BYTE_BLOB = null_mut();
    let code = unsafe { FwpmGetAppIdFromFileName0(wide.pcwstr(), &mut blob) };
    check(code, &format!("Reading program identity of {path}"))?;
    if blob.is_null() {
        return Err(format!(
            "Reading program identity of {path} returned nothing"
        ));
    }
    let bytes = unsafe {
        let b = &*blob;
        let v = if b.data.is_null() || b.size == 0 {
            Vec::new()
        } else {
            std::slice::from_raw_parts(b.data, b.size as usize).to_vec()
        };
        FwpmFreeMemory0(&mut blob as *mut *mut FWP_BYTE_BLOB as *mut *mut c_void);
        v
    };
    if bytes.is_empty() {
        return Err(format!(
            "Reading program identity of {path} returned nothing"
        ));
    }
    Ok(bytes)
}

fn ensure_provider(engine: &Engine) -> Result<()> {
    let mut name = Wide::new("appwall");
    let mut desc = Wide::new("appwall per-app firewall");
    let mut provider: FWPM_PROVIDER0 = unsafe { zeroed() };
    provider.providerKey = PROVIDER_KEY;
    provider.displayData.name = name.pwstr();
    provider.displayData.description = desc.pwstr();
    provider.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
    let code = unsafe { FwpmProviderAdd0(engine.0, &provider, None) };
    if code == FWP_E_ALREADY_EXISTS {
        return Ok(());
    }
    check(code, "Registering the appwall provider")
}

fn ensure_sublayer(engine: &Engine, key: GUID, persistent: bool) -> Result<()> {
    let mut name = Wide::new("appwall");
    let mut desc = Wide::new("appwall default-deny rules");
    let mut provider_key = PROVIDER_KEY;
    let mut sublayer: FWPM_SUBLAYER0 = unsafe { zeroed() };
    sublayer.subLayerKey = key;
    sublayer.displayData.name = name.pwstr();
    sublayer.displayData.description = desc.pwstr();
    if persistent {
        sublayer.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
        sublayer.providerKey = &mut provider_key;
    }
    // Highest possible weight: evaluated before every other sublayer.
    sublayer.weight = 0xFFFF;
    let code = unsafe { FwpmSubLayerAdd0(engine.0, &sublayer, None) };
    if code == FWP_E_ALREADY_EXISTS {
        return Ok(());
    }
    check(code, "Creating the appwall sublayer")
}

fn layer_key(layer: Layer) -> GUID {
    match layer {
        Layer::ConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        Layer::ConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        Layer::RecvAcceptV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        Layer::RecvAcceptV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    }
}

pub fn layer_from_key(key: &GUID) -> Option<Layer> {
    rules::ALL_LAYERS
        .into_iter()
        .find(|l| layer_key(*l) == *key)
}

/// Adds one filter and returns its runtime ID.
fn add_filter(engine: &Engine, spec: &FilterSpec, sublayer: GUID, persistent: bool) -> Result<u64> {
    // Storage that the condition structs point into. Boxes keep each value
    // at a fixed address while the vectors grow.
    let mut blobs: Vec<Box<FWP_BYTE_BLOB>> = Vec::new();
    let mut ranges: Vec<Box<FWP_RANGE0>> = Vec::new();
    let mut conditions: Vec<FWPM_FILTER_CONDITION0> = Vec::new();

    for c in &spec.conditions {
        match c {
            Condition::AppId(bytes) => {
                let mut blob = Box::new(FWP_BYTE_BLOB {
                    size: bytes.len() as u32,
                    data: bytes.as_ptr() as *mut u8,
                });
                let ptr: *mut FWP_BYTE_BLOB = &mut *blob;
                blobs.push(blob);
                conditions.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_ALE_APP_ID,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_BYTE_BLOB_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: ptr },
                    },
                });
            }
            Condition::Loopback => conditions.push(FWPM_FILTER_CONDITION0 {
                fieldKey: FWPM_CONDITION_FLAGS,
                matchType: FWP_MATCH_FLAGS_ALL_SET,
                conditionValue: FWP_CONDITION_VALUE0 {
                    r#type: FWP_UINT32,
                    Anonymous: FWP_CONDITION_VALUE0_0 {
                        uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                    },
                },
            }),
            Condition::Icmpv6NeighborDiscovery => {
                conditions.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_PROTOCOL,
                    matchType: FWP_MATCH_EQUAL,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_UINT8,
                        Anonymous: FWP_CONDITION_VALUE0_0 {
                            uint8: rules::ICMPV6_PROTOCOL,
                        },
                    },
                });
                let mut range = Box::new(FWP_RANGE0 {
                    valueLow: FWP_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_VALUE0_0 {
                            uint16: rules::ND_TYPE_FIRST,
                        },
                    },
                    valueHigh: FWP_VALUE0 {
                        r#type: FWP_UINT16,
                        Anonymous: FWP_VALUE0_0 {
                            uint16: rules::ND_TYPE_LAST,
                        },
                    },
                });
                let ptr: *mut FWP_RANGE0 = &mut *range;
                ranges.push(range);
                // For ICMP, WFP stores the ICMP type in the local port field
                // (FWPM_CONDITION_ICMP_TYPE is defined as this same GUID).
                conditions.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: FWPM_CONDITION_IP_LOCAL_PORT,
                    matchType: FWP_MATCH_RANGE,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type: FWP_RANGE_TYPE,
                        Anonymous: FWP_CONDITION_VALUE0_0 { rangeValue: ptr },
                    },
                });
            }
        }
    }

    let mut name = Wide::new(&spec.name);
    let mut provider_key = PROVIDER_KEY;
    let mut filter: FWPM_FILTER0 = unsafe { zeroed() };
    // filterKey left as all zeros: WFP generates a unique key.
    filter.displayData.name = name.pwstr();
    filter.layerKey = layer_key(spec.layer);
    filter.subLayerKey = sublayer;
    filter.weight = FWP_VALUE0 {
        r#type: FWP_UINT8,
        Anonymous: FWP_VALUE0_0 { uint8: spec.weight },
    };
    filter.numFilterConditions = conditions.len() as u32;
    filter.filterCondition = if conditions.is_empty() {
        null_mut()
    } else {
        conditions.as_mut_ptr()
    };
    let mut flags = FWPM_FILTER_FLAGS(0);
    if persistent {
        flags |= FWPM_FILTER_FLAG_PERSISTENT;
        filter.providerKey = &mut provider_key;
    }
    match spec.action {
        Action::Permit => filter.action.r#type = FWP_ACTION_PERMIT,
        Action::Block => {
            filter.action.r#type = FWP_ACTION_BLOCK;
            // Hard block: lower sublayers cannot override it.
            flags |= FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;
        }
    }
    filter.flags = flags;

    let mut id = 0u64;
    let code = unsafe { FwpmFilterAdd0(engine.0, &filter, None, Some(&mut id)) };
    // Keep the storage alive until after the call.
    drop((blobs, ranges, conditions, name));
    check(code, &format!("Adding filter \"{}\"", spec.name))?;
    Ok(id)
}

/// (key, runtime id) of every filter in `sublayer`.
fn filters_in_sublayer(engine: &Engine, sublayer: GUID) -> Result<Vec<(GUID, u64)>> {
    let mut enum_handle = HANDLE::default();
    check(
        unsafe { FwpmFilterCreateEnumHandle0(engine.0, None, &mut enum_handle) },
        "Listing WFP filters",
    )?;
    let mut found = Vec::new();
    let result = loop {
        const BATCH: u32 = 512;
        let mut entries: *mut *mut FWPM_FILTER0 = null_mut();
        let mut count = 0u32;
        let code =
            unsafe { FwpmFilterEnum0(engine.0, enum_handle, BATCH, &mut entries, &mut count) };
        if let Err(e) = check(code, "Listing WFP filters") {
            break Err(e);
        }
        if !entries.is_null() {
            unsafe {
                for i in 0..count as usize {
                    let f = *entries.add(i);
                    if !f.is_null() && (*f).subLayerKey == sublayer {
                        found.push(((*f).filterKey, (*f).filterId));
                    }
                }
                FwpmFreeMemory0(&mut entries as *mut *mut *mut FWPM_FILTER0 as *mut *mut c_void);
            }
        }
        if count < BATCH {
            break Ok(());
        }
    };
    unsafe {
        FwpmFilterDestroyEnumHandle0(engine.0, enum_handle);
    }
    result.map(|_| found)
}

fn delete_filters(engine: &Engine, sublayer: GUID) -> Result<()> {
    for (key, _) in filters_in_sublayer(engine, sublayer)? {
        let code = unsafe { FwpmFilterDeleteByKey0(engine.0, &key) };
        if code != FWP_E_FILTER_NOT_FOUND {
            check(code, "Removing an old appwall filter")?;
        }
    }
    Ok(())
}

/// Number of appwall filters currently installed (0 means appwall is off).
pub fn installed_filter_count() -> Result<usize> {
    let engine = Engine::open(false)?;
    Ok(filters_in_sublayer(&engine, SUBLAYER_KEY)?.len())
}

pub struct SyncReport {
    pub allowed: usize,
    /// Allowlist entries that could not be applied, with the reason.
    pub skipped: Vec<Skipped>,
    pub filters: usize,
}

/// Resolves app IDs for the allowlist. Entries whose file is missing are
/// reported and skipped rather than failing the whole update.
pub fn resolve_apps(paths: &[String]) -> (Vec<App>, Vec<Skipped>) {
    let mut apps = Vec::new();
    let mut skipped = Vec::new();
    for p in paths {
        match app_id(p) {
            Ok(id) => apps.push((p.clone(), id)),
            Err(e) => skipped.push((p.clone(), e)),
        }
    }
    (apps, skipped)
}

/// Replaces appwall's persistent filters with ones built from `paths`, in
/// one transaction. Persistent filters stay in force across reboots and do
/// not depend on any appwall process running.
pub fn apply(paths: &[String]) -> Result<SyncReport> {
    let (apps, skipped) = resolve_apps(paths);
    let specs = rules::build(&apps);
    let engine = Engine::open(false)?;
    let txn = engine.begin()?;
    ensure_provider(&engine)?;
    ensure_sublayer(&engine, SUBLAYER_KEY, true)?;
    delete_filters(&engine, SUBLAYER_KEY)?;
    for spec in &specs {
        add_filter(&engine, spec, SUBLAYER_KEY, true)?;
    }
    txn.commit()?;
    Ok(SyncReport {
        allowed: apps.len(),
        skipped,
        filters: specs.len(),
    })
}

/// Removes every appwall filter, the sublayer and the provider.
pub fn remove_all() -> Result<()> {
    let engine = Engine::open(false)?;
    let txn = engine.begin()?;
    delete_filters(&engine, SUBLAYER_KEY)?;
    let code = unsafe { FwpmSubLayerDeleteByKey0(engine.0, &SUBLAYER_KEY) };
    if code != FWP_E_SUBLAYER_NOT_FOUND {
        check(code, "Removing the appwall sublayer")?;
    }
    let code = unsafe { FwpmProviderDeleteByKey0(engine.0, &PROVIDER_KEY) };
    if code != FWP_E_PROVIDER_NOT_FOUND {
        check(code, "Removing the appwall provider")?;
    }
    txn.commit()
}

/// Installs the rules in a dynamic session for `selftest`. They disappear
/// when the returned engine is dropped or the process exits. Returns the
/// filter IDs.
pub fn apply_temporary(engine: &Engine, apps: &[App]) -> Result<Vec<(u64, Layer)>> {
    let txn = engine.begin()?;
    ensure_sublayer(engine, TEST_SUBLAYER_KEY, false)?;
    let mut ids = Vec::new();
    for spec in rules::build(apps) {
        ids.push((
            add_filter(engine, &spec, TEST_SUBLAYER_KEY, false)?,
            spec.layer,
        ));
    }
    txn.commit()?;
    Ok(ids)
}

/// Sublayer and layer of a filter, looked up by runtime ID.
pub fn filter_location(engine: &Engine, id: u64) -> Option<(GUID, GUID)> {
    let mut f: *mut FWPM_FILTER0 = null_mut();
    let code = unsafe { FwpmFilterGetById0(engine.0, id, &mut f) };
    if code != 0 || f.is_null() {
        return None;
    }
    unsafe {
        let loc = ((*f).subLayerKey, (*f).layerKey);
        FwpmFreeMemory0(&mut f as *mut *mut FWPM_FILTER0 as *mut *mut c_void);
        Some(loc)
    }
}

/// A drop event straight from WFP, before deciding whether it was ours.
pub struct RawDrop {
    pub filter_id: u64,
    pub event: Blocked,
}

/// Live subscription to WFP drop events. Unsubscribes on drop.
pub struct Subscription {
    engine: Engine,
    handle: HANDLE,
}

impl Drop for Subscription {
    fn drop(&mut self) {
        unsafe {
            FwpmNetEventUnsubscribe0(self.engine.0, self.handle);
        }
    }
}

/// Sends every classify-drop event WFP reports to `tx`.
pub fn subscribe(tx: Sender<RawDrop>) -> Result<Subscription> {
    let engine = Engine::open(false)?;
    // Leaked on purpose: WFP may still be inside the callback for a moment
    // after unsubscribing, so the context must outlive the subscription.
    // This happens once per process.
    let context: *const Sender<RawDrop> = Box::into_raw(Box::new(tx));
    let subscription: FWPM_NET_EVENT_SUBSCRIPTION0 = unsafe { zeroed() };
    let mut handle = HANDLE::default();
    let code = unsafe {
        FwpmNetEventSubscribe0(
            engine.0,
            &subscription,
            Some(on_net_event),
            Some(context as *const c_void),
            &mut handle,
        )
    };
    check(code, "Subscribing to WFP events")?;
    Ok(Subscription { engine, handle })
}

unsafe extern "system" fn on_net_event(context: *mut c_void, event: *const FWPM_NET_EVENT1) {
    if context.is_null() || event.is_null() {
        return;
    }
    let event = unsafe { &*event };
    if event.r#type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP {
        return;
    }
    let drop_info = unsafe { event.Anonymous.classifyDrop };
    if drop_info.is_null() {
        return;
    }
    let filter_id = unsafe { (*drop_info).filterId };
    let h = &event.header;
    let flag = |f: u32| h.flags & f != 0;
    let is_v6 = flag(FWPM_NET_EVENT_FLAG_IP_VERSION_SET) && h.ipVersion == FWP_IP_VERSION_V6;
    let local_ip = if flag(FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET) {
        Some(unsafe {
            if is_v6 {
                IpAddr::V6(Ipv6Addr::from(h.Anonymous1.localAddrV6.byteArray16))
            } else {
                IpAddr::V4(Ipv4Addr::from(h.Anonymous1.localAddrV4))
            }
        })
    } else {
        None
    };
    let remote_ip = if flag(FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET) {
        Some(unsafe {
            if is_v6 {
                IpAddr::V6(Ipv6Addr::from(h.Anonymous2.remoteAddrV6.byteArray16))
            } else {
                IpAddr::V4(Ipv4Addr::from(h.Anonymous2.remoteAddrV4))
            }
        })
    } else {
        None
    };
    let local_port = if flag(FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET) {
        h.localPort
    } else {
        0
    };
    let remote_port = if flag(FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET) {
        h.remotePort
    } else {
        0
    };
    let app = if flag(FWPM_NET_EVENT_FLAG_APP_ID_SET) && !h.appId.data.is_null() && h.appId.size > 0
    {
        let bytes = unsafe { std::slice::from_raw_parts(h.appId.data, h.appId.size as usize) };
        Some(decode_app_id(bytes))
    } else {
        None
    };
    let filetime = ((h.timeStamp.dwHighDateTime as u64) << 32) | h.timeStamp.dwLowDateTime as u64;
    let blocked = Blocked {
        filetime,
        direction: "?",
        protocol: if flag(FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET) {
            Some(h.ipProtocol)
        } else {
            None
        },
        app,
        local: local_ip.map(|ip| (ip, local_port)),
        remote: remote_ip.map(|ip| (ip, remote_port)),
    };
    let tx = unsafe { &*(context as *const Sender<RawDrop>) };
    // If the receiver is gone the service is stopping; nothing to do.
    let _ = tx.send(RawDrop {
        filter_id,
        event: blocked,
    });
}
