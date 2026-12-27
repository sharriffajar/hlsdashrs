//! Minimal zero-dependency WASM exports for the HLS/DASH inspector UI.

use std::cell::RefCell;
use std::slice;

use hlsdashrs::{error_to_json, inspect_manifest_bytes, parse_iso8601_duration, summary_to_json};

thread_local! {
    static RESULT_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

fn store_result(s: String) {
    RESULT_BUF.with(|buf| {
        *buf.borrow_mut() = s.into_bytes();
    });
}

#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    let mut buf = Vec::<u8>::with_capacity(len);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

/// Frees a buffer previously allocated by [`alloc`].
///
/// # Safety
/// `ptr` must be null or a pointer returned by [`alloc`] with matching `len`.
#[no_mangle]
pub unsafe extern "C" fn dealloc(ptr: *mut u8, len: usize) {
    if !ptr.is_null() {
        drop(unsafe { Vec::from_raw_parts(ptr, 0, len) });
    }
}

#[no_mangle]
pub extern "C" fn result_ptr() -> *const u8 {
    RESULT_BUF.with(|buf| buf.borrow().as_ptr())
}

#[no_mangle]
pub extern "C" fn result_len() -> usize {
    RESULT_BUF.with(|buf| buf.borrow().len())
}

/// Parses and validates the manifest at `[ptr, ptr + len)` and stores JSON in the result buffer.
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes, or null.
#[no_mangle]
pub unsafe extern "C" fn inspect_manifest_json(ptr: *const u8, len: usize) -> i32 {
    if ptr.is_null() || len == 0 {
        store_result("{\"error\":\"empty input\",\"kind\":\"Syntax\"}".to_string());
        return -1;
    }
    let bytes = unsafe { slice::from_raw_parts(ptr, len) };
    match inspect_manifest_bytes(bytes) {
        Ok((_manifest, summary)) => {
            store_result(summary_to_json(&summary));
            0
        }
        Err(err) => {
            store_result(error_to_json(&err));
            -1
        }
    }
}

/// Parses the manifest at `[ptr, ptr + len)` and stores canonical M3U8/MPD output in the result buffer.
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes, or null.
#[no_mangle]
pub unsafe extern "C" fn emit_canonical(ptr: *const u8, len: usize) -> i32 {
    if ptr.is_null() || len == 0 {
        store_result(String::new());
        return -1;
    }
    let bytes = unsafe { slice::from_raw_parts(ptr, len) };
    match inspect_manifest_bytes(bytes) {
        Ok((manifest, _summary)) => {
            store_result(manifest.emit());
            0
        }
        Err(err) => {
            store_result(err.to_string());
            -1
        }
    }
}

/// Parses an ISO-8601 duration string at `[ptr, ptr + len)` into seconds (`NaN` on error).
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes, or null.
#[no_mangle]
pub unsafe extern "C" fn parse_iso_duration(ptr: *const u8, len: usize) -> f64 {
    if ptr.is_null() || len == 0 {
        return f64::NAN;
    }
    let bytes = unsafe { slice::from_raw_parts(ptr, len) };
    let Ok(s) = std::str::from_utf8(bytes) else {
        return f64::NAN;
    };
    parse_iso8601_duration(s).unwrap_or(f64::NAN)
}
