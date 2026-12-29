//! A Start crosses two serial dispatchers. Stop must reach its current
//! owner without queueing another request or dropping the outstanding reply.
use super::SessionScope;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use windows_sys::Win32::{
    Foundation::{GetLastError, ERROR_ALREADY_EXISTS, WAIT_OBJECT_0},
    System::Threading::{
        CreateEventW, OpenEventW, SetEvent, WaitForSingleObject, SYNCHRONIZATION_SYNCHRONIZE,
    },
};

fn name(scope: &SessionScope) -> Vec<u16> {
    format!(
        "Global\\Nelomai.Start.{:?}.{}.{}.{}\0",
        scope.runtime, scope.runtime_generation, scope.session_id, scope.connection_generation,
    )
    .encode_utf16()
    .collect()
}

/// Only the runtime creates and signals the event. The engine is a read-only
/// observer. A missing event (e.g. older runtime) retains synchronous Start.
pub struct StartCancellation(Option<OwnedHandle>);

impl StartCancellation {
    pub fn create(scope: &SessionScope) -> Self {
        let name = name(scope);
        // Default object ACL, non-inheritable, manual reset. A Stop sent
        // before the engine opens the event must remain observable.
        let raw = unsafe { CreateEventW(std::ptr::null(), 1, 0, name.as_ptr()) };
        if raw.is_null() {
            return Self(None);
        }
        let existing = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        let handle = unsafe { OwnedHandle::from_raw_handle(raw) };
        Self((!existing).then_some(handle))
    }

    pub fn open(scope: &SessionScope) -> Self {
        let raw = unsafe { OpenEventW(SYNCHRONIZATION_SYNCHRONIZE, 0, name(scope).as_ptr()) };
        Self((!raw.is_null()).then(|| unsafe { OwnedHandle::from_raw_handle(raw) }))
    }

    pub fn signal(&self) {
        if let Some(event) = &self.0 {
            // The core still drains the IPC and closes this scope on failure.
            unsafe { SetEvent(event.as_raw_handle()) };
        }
    }

    pub fn check(&self) -> io::Result<()> {
        if let Some(event) = &self.0 {
            if unsafe { WaitForSingleObject(event.as_raw_handle(), 0) } == WAIT_OBJECT_0 {
                return Err(io::ErrorKind::Interrupted.into());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nelomai_contracts::RuntimeSlot;

    #[test]
    fn early_stop_is_sticky_and_limited_to_the_attempt() {
        let mut scope = SessionScope {
            runtime: RuntimeSlot::Latest,
            runtime_generation: 1,
            session_id: format!("{:08x}-0000-4000-8000-012345678901", std::process::id()),
            connection_generation: 7,
        };
        let sender = StartCancellation::create(&scope);
        sender.signal();
        let listener = StartCancellation::open(&scope);
        drop(sender);
        for _ in 0..2 {
            assert_eq!(
                listener.check().unwrap_err().kind(),
                io::ErrorKind::Interrupted
            );
        }
        scope.connection_generation += 1;
        let next = StartCancellation::create(&scope);
        let fresh = StartCancellation::open(&scope);
        fresh.check().unwrap();
        next.signal();
        assert_eq!(
            fresh.check().unwrap_err().kind(),
            io::ErrorKind::Interrupted
        );
        scope.runtime = RuntimeSlot::Stable;
        StartCancellation::open(&scope).check().unwrap();
    }
}
