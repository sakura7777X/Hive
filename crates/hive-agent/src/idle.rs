//! Evidence for silent updates (plan 13.2). Only real sampler ticks count, never
//! status requests that happen to repeat cached metrics.

use std::time::{Duration, Instant};

use crate::agent::Agent;

const MAX_GAP: Duration = Duration::from_secs(hive_proto::limits::HEARTBEAT_SECS + 15);

#[derive(Default)]
pub(crate) struct Calm {
    samples: Option<(Instant, Instant)>,
}

impl Calm {
    pub fn record(&mut self, now: Instant, cpu: Option<f32>) {
        if !cpu.is_some_and(|v| (0.0..30.0).contains(&v)) {
            self.samples = None;
            return;
        }
        let start = self
            .samples
            .filter(|(_, last)| now.duration_since(*last) <= MAX_GAP)
            .map_or(now, |(start, _)| start);
        self.samples = Some((start, now));
    }

    fn ready(&self, now: Instant) -> bool {
        self.samples.is_some_and(|(start, last)| {
            now.duration_since(last) <= MAX_GAP
                && last.duration_since(start) >= Duration::from_secs(300)
        })
    }
}

fn desktop_ready(window: Option<(u8, u8)>, hour: Option<u8>, idle: Option<u64>) -> bool {
    if idle.is_some_and(|s| s >= 600) {
        return true;
    }
    let (Some((start, end)), Some(hour)) = (window, hour) else {
        return false;
    };
    start < 24
        && end <= 24
        && if start <= end {
            (start..end).contains(&hour)
        } else {
            hour >= start || hour < end
        }
}

/// Some cloud sandboxes set these variables to nothing: that is no desktop.
fn names_a_screen(var: Option<std::ffi::OsString>) -> bool {
    var.is_some_and(|v| !v.is_empty())
}

pub(crate) fn eligible(agent: &Agent) -> bool {
    if !agent
        .calm
        .lock()
        .is_ok_and(|calm| calm.ready(Instant::now()))
    {
        return false;
    }
    let desktop = cfg!(any(windows, target_os = "macos"))
        || names_a_screen(std::env::var_os("DISPLAY"))
        || names_a_screen(std::env::var_os("WAYLAND_DISPLAY"))
        || agent
            .ui_subscribers
            .load(std::sync::atomic::Ordering::Relaxed)
            > 0;
    !desktop
        || desktop_ready(
            agent.settings().update_window,
            local_hour(),
            user_idle_secs(),
        )
}

#[cfg(windows)]
fn local_hour() -> Option<u8> {
    let mut time = windows_sys::Win32::Foundation::SYSTEMTIME::default();
    // SAFETY: GetLocalTime initializes the caller-provided SYSTEMTIME.
    unsafe { windows_sys::Win32::System::SystemInformation::GetLocalTime(&mut time) };
    Some(time.wHour as u8)
}

#[cfg(unix)]
fn local_hour() -> Option<u8> {
    // libc deprecates `time_t` on musl for the 1.2.0 64-bit transition,
    // while `localtime_r` still takes `*const libc::time_t`.
    #[allow(deprecated)]
    let t = crate::now() as libc::time_t;
    let mut local = std::mem::MaybeUninit::uninit();
    // SAFETY: localtime_r initializes the supplied tm on success.
    unsafe {
        if libc::localtime_r(&t, local.as_mut_ptr()).is_null() {
            return None;
        }
        Some(local.assume_init().tm_hour as u8)
    }
}

#[cfg(windows)]
pub(crate) fn user_idle_secs() -> Option<u64> {
    use windows_sys::Win32::System::RemoteDesktop::{
        WTS_CURRENT_SERVER_HANDLE, WTSActive, WTSEnumerateSessionsW, WTSFreeMemory, WTSINFOW,
        WTSQuerySessionInformationW, WTSSessionInfo,
    };
    // GetLastInputInfo in a Windows service measures session 0, not the user.
    // Use the least idle active session; unknown input time is not evidence of idle.
    let mut sessions = std::ptr::null_mut();
    let mut count = 0;
    // SAFETY: WTS allocates both buffers. Read only successful, size-checked
    // results and release each with WTSFreeMemory before returning.
    unsafe {
        if WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut sessions, &mut count) == 0
            || sessions.is_null()
        {
            return None;
        }
        let mut idle = None;
        for session in std::slice::from_raw_parts(sessions, count as usize) {
            if session.State != WTSActive {
                continue;
            }
            let mut buf = std::ptr::null_mut();
            let mut len = 0;
            if WTSQuerySessionInformationW(
                WTS_CURRENT_SERVER_HANDLE,
                session.SessionId,
                WTSSessionInfo,
                &mut buf,
                &mut len,
            ) == 0
                || buf.is_null()
            {
                idle = None;
                break;
            }
            let info = (len as usize >= size_of::<WTSINFOW>())
                .then(|| buf.cast::<WTSINFOW>().read_unaligned());
            WTSFreeMemory(buf.cast());
            let Some(info) =
                info.filter(|i| i.LastInputTime > 0 && i.CurrentTime >= i.LastInputTime)
            else {
                idle = None;
                break;
            };
            let secs = (info.CurrentTime - info.LastInputTime) as u64 / 10_000_000;
            idle = Some(secs.min(idle.unwrap_or(secs)));
        }
        WTSFreeMemory(sessions.cast());
        idle
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn user_idle_secs() -> Option<u64> {
    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGEventSourceSecondsSinceLastEventType(state: i32, event: u32) -> f64;
    }
    // SAFETY: combined session state, any input event; no pointers are passed.
    let secs = unsafe { CGEventSourceSecondsSinceLastEventType(0, u32::MAX) };
    (secs.is_finite() && secs >= 0.0).then_some(secs as u64)
}

#[cfg(not(any(windows, target_os = "macos")))]
pub(crate) fn user_idle_secs() -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::BusyCounters;

    #[test]
    fn an_empty_display_variable_is_no_desktop() {
        assert!(names_a_screen(Some(":0".into())));
        assert!(!names_a_screen(Some("".into())));
        assert!(!names_a_screen(None));
    }

    #[test]
    fn idle_requires_continuous_samples_and_desktop_permission() {
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let mut calm = Calm::default();
        assert!(!calm.ready(start));
        for s in (0..300).step_by(30) {
            calm.record(at(s), Some(29.9));
            assert!(!calm.ready(at(s)));
        }
        calm.record(at(300), Some(0.0));
        assert!(calm.ready(at(300)));
        assert!(!calm.ready(at(360)));
        calm.record(at(360), Some(0.0));
        assert!(!calm.ready(at(360)));
        for cpu in [Some(30.0), None, Some(f32::NAN)] {
            calm.record(at(390), cpu);
            assert!(!calm.ready(at(390)));
        }
        assert!(!desktop_ready(Some((3, 5)), Some(12), None));
        assert!(!desktop_ready(Some((3, 5)), Some(5), Some(599)));
        assert!(desktop_ready(Some((3, 5)), Some(3), None));
        assert!(desktop_ready(Some((23, 2)), Some(1), Some(5)));
        assert!(desktop_ready(None, None, Some(600)));
    }

    #[tokio::test]
    async fn stream_and_late_work_block_activation_until_drop() {
        let busy = BusyCounters::default();
        assert!(busy.reserve().is_some());
        let response = busy
            .transfer()
            .await
            .until_sent(axum::body::Body::from("file"));
        assert_eq!(busy.snapshot().transfers, 1);
        assert!(busy.reserve().is_none());
        drop(response);
        let job = busy.exec().await;
        assert!(busy.reserve().is_none());
        drop(job);
        let swapping = busy.reserve().unwrap();
        let incoming = busy.transfer();
        tokio::pin!(incoming);
        assert!(futures::poll!(&mut incoming).is_pending());
        drop(swapping);
        assert!(futures::poll!(&mut incoming).is_ready());
    }
}
