#![no_std]
#![allow(unused_imports)]

pub mod policy;
pub mod totp;

#[cfg(target_arch = "wasm32")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

const IO_CAP: usize = 16384;

static mut IO_IN: [u8; IO_CAP] = [0; IO_CAP];
static mut IO_OUT: [u8; IO_CAP] = [0; IO_CAP];

#[unsafe(no_mangle)]
pub extern "C" fn in_buf_ptr() -> *mut u8 {
    core::ptr::addr_of_mut!(IO_IN) as *mut u8
}

#[unsafe(no_mangle)]
pub extern "C" fn in_buf_cap() -> u32 {
    IO_CAP as u32
}

#[unsafe(no_mangle)]
pub extern "C" fn out_buf_ptr() -> *const u8 {
    core::ptr::addr_of!(IO_OUT) as *const u8
}

#[unsafe(no_mangle)]
pub extern "C" fn out_buf_cap() -> u32 {
    IO_CAP as u32
}

#[unsafe(no_mangle)]
pub extern "C" fn wasm_base32_decode(in_len: u32) -> i32 {
    let n = in_len as usize;
    if n > totp::MAX_B32_DECODE_INPUT || n > IO_CAP {
        return -1;
    }
    unsafe {
        let input = core::slice::from_raw_parts(core::ptr::addr_of!(IO_IN) as *const u8, n);
        let output = core::slice::from_raw_parts_mut(core::ptr::addr_of_mut!(IO_OUT) as *mut u8, IO_CAP);
        match totp::base32_decode(input, output) {
            Some(len) => len as i32,
            None => -1,
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn wasm_base32_encode(in_len: u32) -> i32 {
    let n = in_len as usize;
    if n > totp::MAX_B32_ENCODE_INPUT || n > IO_CAP {
        return -1;
    }
    unsafe {
        let input = core::slice::from_raw_parts(core::ptr::addr_of!(IO_IN) as *const u8, n);
        let output = core::slice::from_raw_parts_mut(core::ptr::addr_of_mut!(IO_OUT) as *mut u8, IO_CAP);
        totp::base32_encode(input, output) as i32
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn wasm_hotp_code(mac_len: u32, digits: u32) -> i32 {
    let n = mac_len as usize;
    if n > IO_CAP {
        return -1;
    }
    unsafe {
        let mac = core::slice::from_raw_parts(core::ptr::addr_of!(IO_IN) as *const u8, n);
        let output = core::slice::from_raw_parts_mut(core::ptr::addr_of_mut!(IO_OUT) as *mut u8, IO_CAP);
        let len = totp::hotp_code_from_mac(mac, digits, output);
        if len == 0 { -1 } else { len as i32 }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn wasm_totp_counter(now_ms: i64, period: u32) -> i64 {
    match totp::totp_counter(now_ms, period) {
        Some(c) if c <= i64::MAX as u64 => c as i64,
        _ => -1,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn wasm_validate_totp_params(key_len: u32, alg_id: u32, digits: u32, period: u32) -> u32 {
    if totp::validate_totp_params(key_len as usize, alg_id, digits, period) { 1 } else { 0 }
}

#[unsafe(no_mangle)]
pub extern "C" fn wasm_check_strong_requirement(flags: u32, issued_at: i64, expires_at: i64) -> u32 {
    policy::check_strong_requirement(
        (flags & 1) != 0,
        (flags & 2) != 0,
        (flags & 4) != 0,
        (flags & 8) != 0,
        issued_at,
        expires_at,
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn wasm_check_grant_creation(flags: u32, kind: u32, issued_at: i64, until: i64) -> u32 {
    let ok = policy::check_grant_creation(
        (flags & 1) != 0,
        kind,
        (flags & 2) != 0,
        (flags & 4) != 0,
        (flags & 8) != 0,
        (flags & 16) != 0,
        (flags & 32) != 0,
        issued_at,
        until,
        (flags & 64) != 0,
    );
    if ok { 1 } else { 0 }
}

#[unsafe(no_mangle)]
pub extern "C" fn wasm_check_grant_use(
    now: i64,
    grant_until: i64,
    issued_at: i64,
    expires_at: i64,
    flags: u32,
) -> u32 {
    policy::check_grant_use(
        now,
        grant_until,
        issued_at,
        expires_at,
        (flags & 1) != 0,
        (flags & 2) != 0,
        (flags & 4) != 0,
        (flags & 8) != 0,
        (flags & 16) != 0,
        (flags & 32) != 0,
        (flags & 64) != 0,
        (flags & 128) != 0,
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn wasm_host_matches_risk_entry(host_len: u32, entry_len: u32) -> u32 {
    let h = host_len as usize;
    let e = entry_len as usize;
    if h > IO_CAP || e > IO_CAP - h {
        return 1;
    }
    unsafe {
        let base = core::ptr::addr_of!(IO_IN) as *const u8;
        let host = core::slice::from_raw_parts(base, h);
        let entry = core::slice::from_raw_parts(base.add(h), e);
        if policy::host_matches_risk_entry(host, entry) { 1 } else { 0 }
    }
}
