//! COM initialisation.
//!
//! Every thread that touches WMI, the firewall or Windows Update needs COM. Calling this more than
//! once on a thread is harmless (`S_FALSE`), so each worker thread simply calls it before starting.
use windows::Win32::System::Com::{CoInitializeEx, COINIT_MULTITHREADED};

pub fn init_thread() {
    unsafe {
        let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
    }
}
