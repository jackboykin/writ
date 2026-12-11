//! A lease's grant, shared by the grant command and the PAM module, which
//! lets sudo take a lease where polkit is not there to ask.

pub mod grant;
pub mod ssh;

use std::ffi::{c_char, c_int, c_void};

const PAM_SUCCESS: c_int = 0;
const PAM_IGNORE: c_int = 25;

/// # Safety
/// Called by PAM, which owns every argument; none is read.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_sm_authenticate(
    _: *mut c_void,
    _: c_int,
    _: c_int,
    _: *const *const c_char,
) -> c_int {
    match grant::valid(std::process::id()) {
        true => PAM_SUCCESS,
        false => PAM_IGNORE,
    }
}

/// # Safety
/// As above.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn pam_sm_setcred(
    _: *mut c_void,
    _: c_int,
    _: c_int,
    _: *const *const c_char,
) -> c_int {
    PAM_SUCCESS
}
