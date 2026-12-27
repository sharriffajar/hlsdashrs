//! Locked C ABI shared library (`libhlsdashrs.so.0`) with `catch_unwind` and null guards.

use std::cell::RefCell;
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;
use std::slice;

use hlsdashrs::{
    detect_format, expand_segment_url, inspect_manifest_bytes, parse_iso8601_duration,
    summary_to_json, Format, Manifest, SegmentUrlVars, Summary,
};

const VERSION_CSTR: &[u8] = concat!(env!("CARGO_PKG_VERSION"), "\0").as_bytes();
const MAX_CAPI_INPUT: usize = 16 * 1024 * 1024;

thread_local! {
    static LAST_ERROR: RefCell<CString> = RefCell::new(CString::new("").unwrap_or_default());
}

fn set_last_error(msg: impl Into<String>) {
    let cleaned = msg.into().replace('\0', " ");
    let cs = CString::new(cleaned)
        .unwrap_or_else(|_| CString::new("internal error").unwrap_or_default());
    LAST_ERROR.with(|slot| {
        *slot.borrow_mut() = cs;
    });
}

fn clear_last_error() {
    LAST_ERROR.with(|slot| {
        *slot.borrow_mut() = CString::new("").unwrap_or_default();
    });
}

fn into_c_string(s: String) -> *mut c_char {
    match CString::new(s) {
        Ok(cs) => cs.into_raw(),
        Err(_) => {
            set_last_error("string contains interior NUL byte");
            ptr::null_mut()
        }
    }
}

/// Opaque document handle exposed to C callers.
pub struct HlsDashDoc {
    manifest: Manifest,
    summary: Summary,
}

#[no_mangle]
pub extern "C" fn hlsdashrs_version() -> *const c_char {
    VERSION_CSTR.as_ptr().cast::<c_char>()
}

#[no_mangle]
pub extern "C" fn hlsdashrs_last_error() -> *const c_char {
    LAST_ERROR.with(|slot| slot.borrow().as_ptr())
}

/// Detects manifest format: 0 = unknown, 1 = HLS, 2 = DASH.
///
/// # Safety
/// `data` must be null or valid for reads of `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn hlsdashrs_detect_format(data: *const u8, len: usize) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        if data.is_null() || len == 0 || len > MAX_CAPI_INPUT {
            return 0;
        }
        let bytes = unsafe { slice::from_raw_parts(data, len) };
        match detect_format(bytes) {
            Some(Format::Hls) => 1,
            Some(Format::Dash) => 2,
            None => 0,
        }
    }))
    .unwrap_or(0)
}

/// Parses an HLS or DASH manifest buffer.
///
/// # Safety
/// `data` must be null or valid for reads of `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn hlsdashrs_parse(data: *const u8, len: usize) -> *mut HlsDashDoc {
    catch_unwind(AssertUnwindSafe(|| {
        clear_last_error();
        if data.is_null() {
            set_last_error("null input pointer");
            return ptr::null_mut();
        }
        if len == 0 || len > MAX_CAPI_INPUT {
            set_last_error("invalid input length");
            return ptr::null_mut();
        }
        let bytes = unsafe { slice::from_raw_parts(data, len) };
        match inspect_manifest_bytes(bytes) {
            Ok((manifest, summary)) => Box::into_raw(Box::new(HlsDashDoc { manifest, summary })),
            Err(e) => {
                set_last_error(e.to_string());
                ptr::null_mut()
            }
        }
    }))
    .unwrap_or_else(|_| {
        set_last_error("panic caught in hlsdashrs_parse");
        ptr::null_mut()
    })
}

/// Frees a document handle returned by [`hlsdashrs_parse`].
///
/// # Safety
/// `doc` must be null or a live pointer returned by [`hlsdashrs_parse`].
#[no_mangle]
pub unsafe extern "C" fn hlsdashrs_doc_free(doc: *mut HlsDashDoc) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !doc.is_null() {
            drop(unsafe { Box::from_raw(doc) });
        }
    }));
}

/// Frees a C string allocated by this library.
///
/// # Safety
/// `ptr` must be null or a live pointer returned by a `hlsdashrs_*` string function.
#[no_mangle]
pub unsafe extern "C" fn hlsdashrs_string_free(ptr: *mut c_char) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !ptr.is_null() {
            drop(unsafe { CString::from_raw(ptr) });
        }
    }));
}

/// Returns the document format (1 = HLS, 2 = DASH, 0 = null/invalid).
///
/// # Safety
/// `doc` must be null or a valid pointer to [`HlsDashDoc`].
#[no_mangle]
pub unsafe extern "C" fn hlsdashrs_doc_format(doc: *const HlsDashDoc) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(d) = (unsafe { doc.as_ref() }) else {
            return 0;
        };
        match d.summary.format {
            Format::Hls => 1,
            Format::Dash => 2,
        }
    }))
    .unwrap_or(0)
}

/// Returns 1 if the document is an HLS master playlist, 0 otherwise.
///
/// # Safety
/// `doc` must be null or a valid pointer to [`HlsDashDoc`].
#[no_mangle]
pub unsafe extern "C" fn hlsdashrs_doc_is_master(doc: *const HlsDashDoc) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        unsafe { doc.as_ref() }.map_or(0, |d| i32::from(d.summary.is_master))
    }))
    .unwrap_or(0)
}

/// Returns 1 if the document is a live manifest, 0 otherwise.
///
/// # Safety
/// `doc` must be null or a valid pointer to [`HlsDashDoc`].
#[no_mangle]
pub unsafe extern "C" fn hlsdashrs_doc_is_live(doc: *const HlsDashDoc) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        unsafe { doc.as_ref() }.map_or(0, |d| i32::from(d.summary.is_live))
    }))
    .unwrap_or(0)
}

/// Returns the segment count reported by the document summary.
///
/// # Safety
/// `doc` must be null or a valid pointer to [`HlsDashDoc`].
#[no_mangle]
pub unsafe extern "C" fn hlsdashrs_doc_segment_count(doc: *const HlsDashDoc) -> usize {
    catch_unwind(AssertUnwindSafe(|| {
        unsafe { doc.as_ref() }.map_or(0, |d| d.summary.segment_count)
    }))
    .unwrap_or(0)
}

/// Returns the variant/representation count reported by the document summary.
///
/// # Safety
/// `doc` must be null or a valid pointer to [`HlsDashDoc`].
#[no_mangle]
pub unsafe extern "C" fn hlsdashrs_doc_variant_count(doc: *const HlsDashDoc) -> usize {
    catch_unwind(AssertUnwindSafe(|| {
        unsafe { doc.as_ref() }.map_or(0, |d| d.summary.variant_count)
    }))
    .unwrap_or(0)
}

/// Returns the total duration in seconds.
///
/// # Safety
/// `doc` must be null or a valid pointer to [`HlsDashDoc`].
#[no_mangle]
pub unsafe extern "C" fn hlsdashrs_doc_total_duration(doc: *const HlsDashDoc) -> f64 {
    catch_unwind(AssertUnwindSafe(|| {
        unsafe { doc.as_ref() }.map_or(0.0, |d| d.summary.total_duration)
    }))
    .unwrap_or(0.0)
}

/// Returns the target duration or `minBufferTime` in seconds.
///
/// # Safety
/// `doc` must be null or a valid pointer to [`HlsDashDoc`].
#[no_mangle]
pub unsafe extern "C" fn hlsdashrs_doc_target_duration(doc: *const HlsDashDoc) -> f64 {
    catch_unwind(AssertUnwindSafe(|| {
        unsafe { doc.as_ref() }
            .and_then(|d| d.summary.target_duration)
            .unwrap_or(0.0)
    }))
    .unwrap_or(0.0)
}

/// Returns the number of validation issues recorded on the document.
///
/// # Safety
/// `doc` must be null or a valid pointer to [`HlsDashDoc`].
#[no_mangle]
pub unsafe extern "C" fn hlsdashrs_doc_issue_count(doc: *const HlsDashDoc) -> usize {
    catch_unwind(AssertUnwindSafe(|| {
        unsafe { doc.as_ref() }.map_or(0, |d| d.summary.issues.len())
    }))
    .unwrap_or(0)
}

/// Emits the document as canonical M3U8 or MPD XML.
///
/// # Safety
/// `doc` must be null or a valid pointer to [`HlsDashDoc`].
#[no_mangle]
pub unsafe extern "C" fn hlsdashrs_doc_to_string(doc: *const HlsDashDoc) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(d) = (unsafe { doc.as_ref() }) else {
            set_last_error("null doc pointer");
            return ptr::null_mut();
        };
        into_c_string(d.manifest.emit())
    }))
    .unwrap_or_else(|_| {
        set_last_error("panic caught in hlsdashrs_doc_to_string");
        ptr::null_mut()
    })
}

/// Emits the document summary as compact JSON.
///
/// # Safety
/// `doc` must be null or a valid pointer to [`HlsDashDoc`].
#[no_mangle]
pub unsafe extern "C" fn hlsdashrs_doc_summary_json(doc: *const HlsDashDoc) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        let Some(d) = (unsafe { doc.as_ref() }) else {
            set_last_error("null doc pointer");
            return ptr::null_mut();
        };
        into_c_string(summary_to_json(&d.summary))
    }))
    .unwrap_or_else(|_| {
        set_last_error("panic caught in hlsdashrs_doc_summary_json");
        ptr::null_mut()
    })
}

/// Parses an ISO-8601 duration C string into seconds. Returns 0 on success, -1 on error.
///
/// # Safety
/// `input` must be null or a valid NUL-terminated C string; `out_seconds` must be null or writable.
#[no_mangle]
pub unsafe extern "C" fn hlsdashrs_parse_iso8601_duration(
    input: *const c_char,
    out_seconds: *mut f64,
) -> c_int {
    catch_unwind(AssertUnwindSafe(|| {
        clear_last_error();
        if input.is_null() || out_seconds.is_null() {
            set_last_error("null pointer argument");
            return -1;
        }
        let Ok(s) = (unsafe { CStr::from_ptr(input) }).to_str() else {
            set_last_error("invalid UTF-8 duration string");
            return -1;
        };
        match parse_iso8601_duration(s) {
            Ok(val) => {
                unsafe { *out_seconds = val };
                0
            }
            Err(e) => {
                set_last_error(e.to_string());
                -1
            }
        }
    }))
    .unwrap_or(-1)
}

/// Expands a DASH segment URL template using the provided values.
///
/// # Safety
/// `tmpl` and `rep_id` must be null or valid NUL-terminated C strings.
#[no_mangle]
pub unsafe extern "C" fn hlsdashrs_expand_segment_url(
    tmpl: *const c_char,
    rep_id: *const c_char,
    number: u64,
    time: u64,
    bandwidth: u64,
    sub_number: u64,
) -> *mut c_char {
    catch_unwind(AssertUnwindSafe(|| {
        clear_last_error();
        if tmpl.is_null() || rep_id.is_null() {
            set_last_error("null pointer argument");
            return ptr::null_mut();
        }
        let (Ok(t), Ok(r)) = (
            unsafe { CStr::from_ptr(tmpl) }.to_str(),
            unsafe { CStr::from_ptr(rep_id) }.to_str(),
        ) else {
            set_last_error("invalid UTF-8 template argument");
            return ptr::null_mut();
        };
        let vars = SegmentUrlVars {
            representation_id: r,
            number,
            time,
            bandwidth,
            sub_number,
        };
        match expand_segment_url(t, vars) {
            Ok(url) => into_c_string(url),
            Err(e) => {
                set_last_error(e.to_string());
                ptr::null_mut()
            }
        }
    }))
    .unwrap_or_else(|_| {
        set_last_error("panic caught in hlsdashrs_expand_segment_url");
        ptr::null_mut()
    })
}
