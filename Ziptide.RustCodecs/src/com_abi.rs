// PROJECT:    Ziptide
// FILE:       com_abi.rs
// PURPOSE:    Exact Windows 64-bit 7-Zip COM ABI definitions (IInArchive, IInStream, PROPVARIANT)
// LICENSE:    The MIT License

#![allow(non_snake_case, non_camel_case_types, dead_code)]

use std::ffi::c_void;
use std::ptr;

pub type HRESULT = i32;
pub type PROPID = u32;
pub type VARTYPE = u16;
pub type BSTR = *mut u16;

pub const S_OK: HRESULT = 0;
pub const S_FALSE: HRESULT = 1;
pub const E_NOTIMPL: HRESULT = 0x8000_4001u32 as HRESULT;
pub const E_NOINTERFACE: HRESULT = 0x8000_4002u32 as HRESULT;
pub const E_POINTER: HRESULT = 0x8000_4003u32 as HRESULT;
pub const E_ABORT: HRESULT = 0x8000_4004u32 as HRESULT;
pub const E_FAIL: HRESULT = 0x8000_4005u32 as HRESULT;
pub const E_ACCESSDENIED: HRESULT = 0x8007_0005u32 as HRESULT;
pub const E_INVALIDARG: HRESULT = 0x8007_0057u32 as HRESULT;
pub const E_OUTOFMEMORY: HRESULT = 0x8007_000Eu32 as HRESULT;

/// Returned by Open() when a valid archive uses a legacy/exotic feature not handled
/// by the pure-Rust parser (e.g., encrypted ZIP, Deflate64, GNU sparse TAR).
/// In RustParsersMode=Prefer, the broker transparently falls back to the LPAC 7-Zip worker.
/// In RustParsersMode=StrictOnly, the broker fails closed with E_ACCESSDENIED.
pub const ZIPTIDE_E_RUST_UNSUPPORTED: HRESULT = 0x8004_7A01u32 as HRESULT;

pub const STREAM_SEEK_SET: u32 = 0;
pub const STREAM_SEEK_CUR: u32 = 1;
pub const STREAM_SEEK_END: u32 = 2;

// PROPVARIANT VARTYPE constants
pub const VT_EMPTY: VARTYPE = 0;
pub const VT_BSTR: VARTYPE = 8;
pub const VT_BOOL: VARTYPE = 11;
pub const VT_UI4: VARTYPE = 19;
pub const VT_I8: VARTYPE = 20;
pub const VT_UI8: VARTYPE = 21;
pub const VT_FILETIME: VARTYPE = 64;

pub const VARIANT_TRUE: i16 = -1;
pub const VARIANT_FALSE: i16 = 0;

// 7-Zip Archive PROPID constants (matching NanaZip.Specification.SevenZip.h)
pub const KPID_NO_PROPERTY: PROPID = 0;
pub const KPID_MAIN_SUBFILE: PROPID = 1;
pub const KPID_PATH: PROPID = 3;
pub const KPID_IS_DIR: PROPID = 6;
pub const KPID_SIZE: PROPID = 7;
pub const KPID_PACK_SIZE: PROPID = 8;
pub const KPID_ATTRIB: PROPID = 9;
pub const KPID_CTIME: PROPID = 10;
pub const KPID_ATIME: PROPID = 11;
pub const KPID_MTIME: PROPID = 12;
pub const KPID_ENCRYPTED: PROPID = 15;
pub const KPID_CRC: PROPID = 19;
pub const KPID_METHOD: PROPID = 22;
pub const KPID_HOST_OS: PROPID = 23;
pub const KPID_COMMENT: PROPID = 28;
pub const KPID_OFFSET: PROPID = 36;
pub const KPID_TIME_TYPE: PROPID = 40;
pub const KPID_PHY_SIZE: PROPID = 44;
pub const KPID_POSIX_ATTRIB: PROPID = 53;
pub const KPID_SYM_LINK: PROPID = 54;
pub const KPID_HARD_LINK: PROPID = 88;

// 7-Zip PROPVARIANT FILETIME precision levels (wReserved1, matching 7zTypes.h)
pub const TIME_PREC_UNIX: u16 = 1;
pub const TIME_PREC_DOS: u16 = 2;
pub const TIME_PREC_100NS: u16 = 23; // k_PropVar_TimePrec_Base (16) + 7

// 7-Zip NFileTimeType values (kpidTimeType, matching IArchive.h)
pub const FILE_TIME_TYPE_WINDOWS: u32 = 0;
pub const FILE_TIME_TYPE_UNIX: u32 = 1;
pub const FILE_TIME_TYPE_DOS: u32 = 2;

// 7-Zip Extract AskMode
pub const ASK_MODE_EXTRACT: i32 = 0;
pub const ASK_MODE_TEST: i32 = 1;
pub const ASK_MODE_SKIP: i32 = 2;

// 7-Zip Extract OperationResult
pub const OP_RES_OK: i32 = 0;
pub const OP_RES_UNSUPPORTED_METHOD: i32 = 1;
pub const OP_RES_DATA_ERROR: i32 = 2;
pub const OP_RES_CRC_ERROR: i32 = 3;
pub const OP_RES_UNEXPECTED_END: i32 = 5;

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct GUID {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

pub const IID_IUNKNOWN: GUID = GUID {
    data1: 0x0000_0000,
    data2: 0x0000,
    data3: 0x0000,
    data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};

pub const IID_ISEQUENTIAL_IN_STREAM: GUID = GUID {
    data1: 0x2317_0F69,
    data2: 0x40C1,
    data3: 0x278A,
    data4: [0x00, 0x00, 0x00, 0x03, 0x00, 0x01, 0x00, 0x00],
};

pub const IID_IIN_STREAM: GUID = GUID {
    data1: 0x2317_0F69,
    data2: 0x40C1,
    data3: 0x278A,
    data4: [0x00, 0x00, 0x00, 0x03, 0x00, 0x03, 0x00, 0x00],
};

pub const IID_IIN_ARCHIVE_GET_STREAM: GUID = GUID {
    data1: 0x2317_0F69,
    data2: 0x40C1,
    data3: 0x278A,
    data4: [0x00, 0x00, 0x00, 0x06, 0x00, 0x40, 0x00, 0x00],
};

pub const IID_IIN_ARCHIVE: GUID = GUID {
    data1: 0x2317_0F69,
    data2: 0x40C1,
    data3: 0x278A,
    data4: [0x00, 0x00, 0x00, 0x06, 0x00, 0x60, 0x00, 0x00],
};

#[repr(C)]
#[derive(Clone, Copy)]
pub struct PROPVARIANT {
    pub vt: u16,
    pub wReserved1: u16,
    pub wReserved2: u16,
    pub wReserved3: u16,
    pub data: [u64; 2],
}

const _: () = assert!(std::mem::size_of::<PROPVARIANT>() == 24);

#[repr(C)]
#[derive(Clone, Copy)]
struct WinFileTime {
    low_date_time: u32,
    high_date_time: u32,
}

#[link(name = "kernel32")]
extern "system" {
    fn LocalFileTimeToFileTime(
        lp_local_file_time: *const WinFileTime,
        lp_file_time: *mut WinFileTime,
    ) -> i32;
}

#[link(name = "ole32")]
extern "system" {
    pub fn PropVariantClear(pvar: *mut PROPVARIANT) -> HRESULT;
}

#[link(name = "oleaut32")]
extern "system" {
    pub fn SysAllocStringLen(str_in: *const u16, ui: u32) -> BSTR;
    pub fn SysFreeString(bstr: BSTR);
}

pub unsafe fn alloc_bstr_from_str(s: &str) -> BSTR {
    let utf16: Vec<u16> = s.encode_utf16().collect();
    if utf16.is_empty() {
        SysAllocStringLen(ptr::null(), 0)
    } else {
        SysAllocStringLen(utf16.as_ptr(), utf16.len() as u32)
    }
}

pub unsafe fn prop_clear(pv: *mut PROPVARIANT) {
    if !pv.is_null() {
        PropVariantClear(pv);
    }
}

pub unsafe fn prop_set_bstr(pv: *mut PROPVARIANT, s: &str) -> HRESULT {
    prop_clear(pv);
    let b = alloc_bstr_from_str(s);
    if b.is_null() {
        return E_OUTOFMEMORY;
    }
    (*pv).vt = VT_BSTR;
    (*pv).data[0] = b as usize as u64;
    S_OK
}

pub unsafe fn prop_set_bool(pv: *mut PROPVARIANT, v: bool) -> HRESULT {
    prop_clear(pv);
    (*pv).vt = VT_BOOL;
    (*pv).data[0] = if v { VARIANT_TRUE as u16 as u64 } else { VARIANT_FALSE as u16 as u64 };
    S_OK
}

pub unsafe fn prop_set_u32(pv: *mut PROPVARIANT, v: u32) -> HRESULT {
    prop_clear(pv);
    (*pv).vt = VT_UI4;
    (*pv).data[0] = v as u64;
    S_OK
}

pub unsafe fn prop_set_u64(pv: *mut PROPVARIANT, v: u64) -> HRESULT {
    prop_clear(pv);
    (*pv).vt = VT_UI8;
    (*pv).data[0] = v;
    S_OK
}

pub unsafe fn prop_set_filetime(pv: *mut PROPVARIANT, filetime_100ns: u64, precision_flag: u16) -> HRESULT {
    prop_clear(pv);
    (*pv).vt = VT_FILETIME;
    (*pv).wReserved1 = precision_flag;
    (*pv).wReserved2 = 0;
    (*pv).wReserved3 = 0;
    (*pv).data[0] = filetime_100ns;
    S_OK
}

/// Converts Unix epoch seconds (1970-01-01) to Windows FILETIME (100ns ticks since 1601-01-01).
pub fn unix_secs_to_filetime(unix_secs: i64) -> Option<u64> {
    const EPOCH_DIFF_SECS: i64 = 11_644_473_600;
    let total_secs = unix_secs.checked_add(EPOCH_DIFF_SECS)?;
    if total_secs < 0 {
        return None;
    }
    (total_secs as u64).checked_mul(10_000_000)
}

/// Converts a calendar date/time (year >= 1980) to raw Windows FILETIME ticks since 1601-01-01
/// without timezone adjustment.
pub fn dos_datetime_to_raw_filetime(
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
) -> Option<u64> {
    if year < 1980 || month == 0 || month > 12 || day == 0 || day > 31 {
        return None;
    }
    // Days from 1601-01-01 to YYYY-MM-DD using Howard Hinnant's civil-to-days formula
    let y = year as i64 - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days_since_epoch_0000 = era * 146_097 + doe as i64;
    // 1601-01-01 in the proleptic 0000-03-01 calendar: era=4, yoe=0, doy=306 -> 4*146097 + 306 = 584694
    const DAYS_1601_01_01: i64 = 584_694;
    let days_since_1601 = days_since_epoch_0000 - DAYS_1601_01_01;
    if days_since_1601 < 0 {
        return None;
    }
    let secs = (days_since_1601 as u64)
        .checked_mul(86_400)?
        .checked_add((hour as u64) * 3600 + (minute as u64) * 60 + (second as u64))?;
    secs.checked_mul(10_000_000)
}

/// Converts local DOS date/time (ZIP standard header) to UTC Windows FILETIME,
/// matching 7-Zip's PropVariant_SetFrom_DosTime (DosTime_To_FileTime + LocalFileTimeToFileTime).
pub fn dos_datetime_to_filetime(
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
) -> Option<u64> {
    let local_raw = dos_datetime_to_raw_filetime(year, month, day, hour, minute, second)?;
    let local_ft = WinFileTime {
        low_date_time: local_raw as u32,
        high_date_time: (local_raw >> 32) as u32,
    };
    let mut utc_ft = WinFileTime {
        low_date_time: 0,
        high_date_time: 0,
    };
    let ok = unsafe { LocalFileTimeToFileTime(&local_ft, &mut utc_ft) };
    if ok != 0 {
        Some(((utc_ft.high_date_time as u64) << 32) | (utc_ft.low_date_time as u64))
    } else {
        Some(local_raw)
    }
}

// =============================================================================
// External COM interface wrappers (caller-provided objects)
// =============================================================================

#[repr(C)]
pub struct IUnknownVtbl {
    pub QueryInterface: unsafe extern "system" fn(*mut c_void, *const GUID, *mut *mut c_void) -> HRESULT,
    pub AddRef: unsafe extern "system" fn(*mut c_void) -> u32,
    pub Release: unsafe extern "system" fn(*mut c_void) -> u32,
}

#[repr(C)]
pub struct ISequentialInStreamVtbl {
    pub base: IUnknownVtbl,
    pub Read: unsafe extern "system" fn(*mut c_void, *mut c_void, u32, *mut u32) -> HRESULT,
}

#[repr(C)]
pub struct IInStreamVtbl {
    pub base: ISequentialInStreamVtbl,
    pub Seek: unsafe extern "system" fn(*mut c_void, i64, u32, *mut u64) -> HRESULT,
}

#[repr(C)]
pub struct ISequentialOutStreamVtbl {
    pub base: IUnknownVtbl,
    pub Write: unsafe extern "system" fn(*mut c_void, *const c_void, u32, *mut u32) -> HRESULT,
}

#[repr(C)]
pub struct IProgressVtbl {
    pub base: IUnknownVtbl,
    pub SetTotal: unsafe extern "system" fn(*mut c_void, u64) -> HRESULT,
    pub SetCompleted: unsafe extern "system" fn(*mut c_void, *const u64) -> HRESULT,
}

#[repr(C)]
pub struct IArchiveExtractCallbackVtbl {
    pub base: IProgressVtbl,
    pub GetStream: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void, i32) -> HRESULT,
    pub PrepareOperation: unsafe extern "system" fn(*mut c_void, i32) -> HRESULT,
    pub SetOperationResult: unsafe extern "system" fn(*mut c_void, i32) -> HRESULT,
}

#[repr(C)]
pub struct IInArchiveVtbl {
    pub base: IUnknownVtbl,
    pub Open: unsafe extern "system" fn(*mut c_void, *mut c_void, *const u64, *mut c_void) -> HRESULT,
    pub Close: unsafe extern "system" fn(*mut c_void) -> HRESULT,
    pub GetNumberOfItems: unsafe extern "system" fn(*mut c_void, *mut u32) -> HRESULT,
    pub GetProperty: unsafe extern "system" fn(*mut c_void, u32, PROPID, *mut PROPVARIANT) -> HRESULT,
    pub Extract: unsafe extern "system" fn(*mut c_void, *const u32, u32, i32, *mut c_void) -> HRESULT,
    pub GetArchiveProperty: unsafe extern "system" fn(*mut c_void, PROPID, *mut PROPVARIANT) -> HRESULT,
    pub GetNumberOfProperties: unsafe extern "system" fn(*mut c_void, *mut u32) -> HRESULT,
    pub GetPropertyInfo: unsafe extern "system" fn(*mut c_void, u32, *mut BSTR, *mut PROPID, *mut VARTYPE) -> HRESULT,
    pub GetNumberOfArchiveProperties: unsafe extern "system" fn(*mut c_void, *mut u32) -> HRESULT,
    pub GetArchivePropertyInfo: unsafe extern "system" fn(*mut c_void, u32, *mut BSTR, *mut PROPID, *mut VARTYPE) -> HRESULT,
}

#[repr(C)]
pub struct IInArchiveGetStreamVtbl {
    pub base: IUnknownVtbl,
    pub GetStream: unsafe extern "system" fn(*mut c_void, u32, *mut *mut c_void) -> HRESULT,
}

pub unsafe fn com_add_ref(obj: *mut c_void) {
    if !obj.is_null() {
        let vtbl = *(obj as *const *const IUnknownVtbl);
        ((*vtbl).AddRef)(obj);
    }
}

pub unsafe fn com_release(obj: *mut c_void) {
    if !obj.is_null() {
        let vtbl = *(obj as *const *const IUnknownVtbl);
        ((*vtbl).Release)(obj);
    }
}

pub unsafe fn write_all_to_out_stream(out_stream: *mut c_void, mut data: &[u8]) -> HRESULT {
    if out_stream.is_null() {
        return S_OK;
    }
    let vtbl = *(out_stream as *const *const ISequentialOutStreamVtbl);
    while !data.is_empty() {
        let chunk = data.len().min(256 * 1024) as u32;
        let mut processed: u32 = 0;
        let hr = ((*vtbl).Write)(out_stream, data.as_ptr() as *const c_void, chunk, &mut processed);
        if hr < 0 {
            return hr;
        }
        if processed == 0 {
            return E_FAIL;
        }
        let step = (processed as usize).min(data.len());
        data = &data[step..];
    }
    S_OK
}
