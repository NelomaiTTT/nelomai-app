use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, Thread};
use windows_sys::Win32::Foundation::{HANDLE, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, NotifyIpInterfaceChange, NotifyRouteChange2,
    NotifyUnicastIpAddressChange, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
    MIB_UNICASTIPADDRESS_ROW,
};
use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

struct Signal {
    changed: AtomicBool,
    thread: Thread,
}

pub(super) struct LanWatch {
    signal: Arc<Signal>,
    handles: [HANDLE; 3],
    polling: bool,
}

impl LanWatch {
    /// Call on the broker thread. Callback storage stays pinned until all
    /// registrations have completed their native cancellation.
    pub(super) fn start() -> Self {
        let signal = Arc::new(Signal {
            changed: AtomicBool::new(true),
            thread: thread::current(),
        });
        let context = Arc::as_ptr(&signal).cast::<c_void>();
        let mut handles = [ptr::null_mut(); 3];
        let statuses = unsafe {
            [
                NotifyRouteChange2(
                    AF_UNSPEC,
                    Some(route_changed),
                    context,
                    false,
                    &mut handles[0],
                ),
                NotifyUnicastIpAddressChange(
                    AF_UNSPEC,
                    Some(address_changed),
                    context,
                    false,
                    &mut handles[1],
                ),
                NotifyIpInterfaceChange(
                    AF_UNSPEC,
                    Some(interface_changed),
                    context,
                    false,
                    &mut handles[2],
                ),
            ]
        };
        let polling = statuses.into_iter().any(|status| status != NO_ERROR)
            || handles.iter().any(|handle| handle.is_null());
        Self {
            signal,
            handles,
            polling,
        }
    }

    pub(super) fn needs_readback(&self, periodic: bool) -> bool {
        self.signal.changed.load(Ordering::Acquire) || (periodic && self.polling)
    }

    pub(super) fn begin_readback(&self) {
        self.signal.changed.swap(false, Ordering::AcqRel);
    }

    pub(super) fn changed_during_readback(&self) -> bool {
        self.signal.changed.load(Ordering::Acquire)
    }

    pub(super) fn retry(&self) {
        self.signal.changed.store(true, Ordering::Release);
    }
}

impl Drop for LanWatch {
    fn drop(&mut self) {
        let mut failed = false;
        for &handle in self.handles.iter().filter(|handle| !handle.is_null()) {
            failed |= (unsafe { CancelMibChangeNotify2(handle) }) != NO_ERROR;
        }
        if failed {
            // A failed cancellation gives no guarantee that the OS no longer
            // holds the context. Retain its allocation until process exit.
            std::mem::forget(Arc::clone(&self.signal));
        }
    }
}

fn wake(context: *const c_void) {
    if let Some(signal) = unsafe { context.cast::<Signal>().as_ref() } {
        signal.changed.store(true, Ordering::Release);
        signal.thread.unpark();
    }
}

unsafe extern "system" fn route_changed(
    context: *const c_void,
    _: *const MIB_IPFORWARD_ROW2,
    _: MIB_NOTIFICATION_TYPE,
) {
    wake(context);
}

unsafe extern "system" fn address_changed(
    context: *const c_void,
    _: *const MIB_UNICASTIPADDRESS_ROW,
    _: MIB_NOTIFICATION_TYPE,
) {
    wake(context);
}

unsafe extern "system" fn interface_changed(
    context: *const c_void,
    _: *const MIB_IPINTERFACE_ROW,
    _: MIB_NOTIFICATION_TYPE,
) {
    wake(context);
}
