//! Read-only platform input for resolving device motion preferences.

/// `None` means this host cannot provide a reduced-motion observation.
#[cfg(all(target_os = "macos", not(test)))]
pub fn reduces_motion() -> Option<bool> {
    use objc2::runtime::AnyObject;
    use objc2::{class, msg_send};

    // NSWorkspace exposes the current Accessibility → Display choice. Called
    // from the iced GUI thread at startup and on its existing one-second tick.
    unsafe {
        let workspace: *mut AnyObject = msg_send![class!(NSWorkspace), sharedWorkspace];
        (!workspace.is_null()).then(|| msg_send![workspace, accessibilityDisplayShouldReduceMotion])
    }
}

#[cfg(any(not(target_os = "macos"), test))]
pub fn reduces_motion() -> Option<bool> {
    None
}

/// Observe only whether the current fixture-only QA app is foreground.
#[cfg(all(target_os = "macos", feature = "integration-tests"))]
pub(crate) fn owns_foreground() -> bool {
    use objc2::runtime::AnyObject;
    use objc2::{class, msg_send, MainThreadMarker};
    use std::convert::TryFrom;

    if MainThreadMarker::new().is_none() {
        return false;
    }
    // AppKit provides the foreground process on the native UI thread. Never
    // emit information about other processes or ask them for accessibility data.
    unsafe {
        let workspace: *mut AnyObject = msg_send![class!(NSWorkspace), sharedWorkspace];
        if workspace.is_null() {
            return false;
        }
        let running: *mut AnyObject = msg_send![workspace, frontmostApplication];
        if running.is_null() {
            return false;
        }
        let pid: libc::pid_t = msg_send![running, processIdentifier];
        u32::try_from(pid) == Ok(std::process::id())
    }
}
