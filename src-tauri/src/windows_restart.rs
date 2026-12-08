use std::{
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    process::{self, Command},
};
use windows_sys::Win32::{
    Foundation::{ERROR_INVALID_PARAMETER, FILETIME, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT},
    System::Threading::{
        GetCurrentProcess, GetProcessTimes, OpenProcess, WaitForSingleObject,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    },
};

const WAIT_FOR_OWNER: &str = "--wait-for-restart-owner";
const RESTART_WAIT_MS: u32 = 30_000;

pub(crate) fn spawn_after_exit() -> io::Result<()> {
    let created = creation_time(unsafe { GetCurrentProcess() })?;
    Command::new(std::env::current_exe()?)
        .arg(WAIT_FOR_OWNER)
        .arg(process::id().to_string())
        .arg(created.to_string())
        .spawn()?;
    Ok(())
}

pub(crate) fn wait_for_restart_owner() -> io::Result<()> {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(std::ffi::OsStr::new(WAIT_FOR_OWNER)) {
        return Ok(());
    }
    let pid = args
        .next()
        .and_then(|value| value.to_str()?.parse::<u32>().ok())
        .filter(|&pid| pid != 0 && pid != process::id())
        .ok_or(io::ErrorKind::InvalidInput)?;
    let created = args
        .next()
        .and_then(|value| value.to_str()?.parse::<u64>().ok())
        .filter(|&created| created != 0 && args.next().is_none())
        .ok_or(io::ErrorKind::InvalidInput)?;
    wait_for_owner(pid, created, RESTART_WAIT_MS)
}

fn wait_for_owner(pid: u32, created: u64, wait_ms: u32) -> io::Result<()> {
    let handle = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    };
    if handle.is_null() {
        let error = io::Error::last_os_error();
        return if error.raw_os_error() == Some(ERROR_INVALID_PARAMETER as i32) {
            Ok(())
        } else {
            Err(error)
        };
    }
    // SAFETY: OpenProcess returned an owned process handle.
    let owner = unsafe { OwnedHandle::from_raw_handle(handle) };
    if creation_time(owner.as_raw_handle())? != created {
        // The PID has already been reused. The previous owner has exited.
        return Ok(());
    }
    match unsafe { WaitForSingleObject(owner.as_raw_handle(), wait_ms) } {
        WAIT_OBJECT_0 => Ok(()),
        WAIT_TIMEOUT => Err(io::ErrorKind::TimedOut.into()),
        _ => Err(io::Error::last_os_error()),
    }
}

fn creation_time(process: HANDLE) -> io::Result<u64> {
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    if unsafe { GetProcessTimes(process, &mut creation, &mut exit, &mut kernel, &mut user) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::process::Stdio;

    const OWNER_CHILD_TEST: &str = "NELOMAI_WINDOWS_RESTART_OWNER_CHILD";

    #[test]
    fn native_restart_owner_child() {
        if std::env::var_os(OWNER_CHILD_TEST).is_some() {
            io::stdin().read_exact(&mut [0]).unwrap();
        }
    }

    #[test]
    fn replacement_waits_until_the_native_owner_process_exits() {
        let (_, module) = module_path!().split_once("::").unwrap();
        let mut owner = Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg(format!("{module}::native_restart_owner_child"))
            .env(OWNER_CHILD_TEST, "1")
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let created = creation_time(owner.as_raw_handle()).unwrap();
        assert_eq!(
            wait_for_owner(owner.id(), created, 0).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        owner.stdin.take().unwrap().write_all(b"\n").unwrap();
        wait_for_owner(owner.id(), created, RESTART_WAIT_MS).unwrap();
        assert!(owner.wait().unwrap().success());
    }

    #[test]
    fn a_live_predecessor_cannot_be_treated_as_exited() {
        let created = creation_time(unsafe { GetCurrentProcess() }).unwrap();
        assert_eq!(
            wait_for_owner(process::id(), created, 0)
                .unwrap_err()
                .kind(),
            io::ErrorKind::TimedOut
        );
    }

    #[test]
    fn a_reused_pid_does_not_delay_restart() {
        let created = creation_time(unsafe { GetCurrentProcess() }).unwrap();
        wait_for_owner(process::id(), created ^ 1, 0).unwrap();
    }
}
