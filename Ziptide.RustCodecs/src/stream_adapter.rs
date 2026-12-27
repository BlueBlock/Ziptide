// PROJECT:    Ziptide
// FILE:       stream_adapter.rs
// PURPOSE:    Safe Rust Read+Seek adapter over COM IInStream and COM ISequentialInStream wrapper
// LICENSE:    The MIT License

use std::ffi::c_void;
use std::io::{self, Read, Seek, SeekFrom};
use std::sync::atomic::{AtomicU32, Ordering};

use crate::com_abi::*;

/// Safe Rust `Read + Seek` wrapper around a reference-counted 7-Zip `IInStream*`.
pub struct ComInStream {
    ptr: *mut c_void,
}

// 7-Zip guarantees single-threaded access per IInArchive instance.
unsafe impl Send for ComInStream {}

impl ComInStream {
    /// Takes a new AddRef'd reference to `raw`.
    pub unsafe fn from_raw_addref(raw: *mut c_void) -> Option<Self> {
        if raw.is_null() {
            return None;
        }
        com_add_ref(raw);
        Some(Self { ptr: raw })
    }

    pub fn clone_ref(&self) -> Self {
        unsafe {
            com_add_ref(self.ptr);
        }
        Self { ptr: self.ptr }
    }

    pub fn stream_len_and_restore(&mut self) -> io::Result<u64> {
        let cur = self.stream_position()?;
        let end = self.seek(SeekFrom::End(0))?;
        self.seek(SeekFrom::Start(cur))?;
        Ok(end)
    }
}

impl Drop for ComInStream {
    fn drop(&mut self) {
        unsafe {
            com_release(self.ptr);
        }
    }
}

impl Read for ComInStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let to_read = buf.len().min(256 * 1024) as u32;
        let mut processed: u32 = 0;
        let hr = unsafe {
            let vtbl = *(self.ptr as *const *const IInStreamVtbl);
            ((*vtbl).base.Read)(
                self.ptr,
                buf.as_mut_ptr() as *mut c_void,
                to_read,
                &mut processed,
            )
        };
        if hr < 0 {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("IInStream::Read failed (HRESULT 0x{:08X})", hr as u32),
            ));
        }
        Ok((processed as usize).min(buf.len()))
    }
}

impl Seek for ComInStream {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let (offset, origin) = match pos {
            SeekFrom::Start(n) => {
                if n > i64::MAX as u64 {
                    return Err(io::Error::new(io::ErrorKind::InvalidInput, "Seek offset overflow"));
                }
                (n as i64, STREAM_SEEK_SET)
            }
            SeekFrom::Current(n) => (n, STREAM_SEEK_CUR),
            SeekFrom::End(n) => (n, STREAM_SEEK_END),
        };
        let mut new_pos: u64 = 0;
        let hr = unsafe {
            let vtbl = *(self.ptr as *const *const IInStreamVtbl);
            ((*vtbl).Seek)(self.ptr, offset, origin, &mut new_pos)
        };
        if hr < 0 {
            return Err(io::Error::new(
                io::ErrorKind::Other,
                format!("IInStream::Seek failed (HRESULT 0x{:08X})", hr as u32),
            ));
        }
        Ok(new_pos)
    }
}

/// Exposes any boxed Rust `Read` implementation as a COM `ISequentialInStream*`
/// (used for `IInArchiveGetStream::GetStream` on single-stream formats like `.gz` and `.zst`).
#[repr(C)]
pub struct RustSequentialInStream {
    vtbl: *const ISequentialInStreamVtbl,
    ref_count: AtomicU32,
    reader: Box<dyn Read + Send>,
}

static RUST_SEQ_IN_STREAM_VTBL: ISequentialInStreamVtbl = ISequentialInStreamVtbl {
    base: IUnknownVtbl {
        QueryInterface: seq_query_interface,
        AddRef: seq_add_ref,
        Release: seq_release,
    },
    Read: seq_read,
};

impl RustSequentialInStream {
    pub fn into_raw(reader: Box<dyn Read + Send>) -> *mut c_void {
        let obj = Box::new(Self {
            vtbl: &RUST_SEQ_IN_STREAM_VTBL,
            ref_count: AtomicU32::new(1),
            reader,
        });
        Box::into_raw(obj) as *mut c_void
    }
}

unsafe extern "system" fn seq_query_interface(
    this: *mut c_void,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    if ppv.is_null() {
        return E_POINTER;
    }
    *ppv = std::ptr::null_mut();
    if riid.is_null() {
        return E_INVALIDARG;
    }
    let id = *riid;
    if id == IID_IUNKNOWN || id == IID_ISEQUENTIAL_IN_STREAM {
        *ppv = this;
        seq_add_ref(this);
        S_OK
    } else {
        E_NOINTERFACE
    }
}

unsafe extern "system" fn seq_add_ref(this: *mut c_void) -> u32 {
    let me = &*(this as *const RustSequentialInStream);
    me.ref_count.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "system" fn seq_release(this: *mut c_void) -> u32 {
    let me = &*(this as *const RustSequentialInStream);
    let prev = me.ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        drop(Box::from_raw(this as *mut RustSequentialInStream));
        0
    } else {
        prev - 1
    }
}

unsafe extern "system" fn seq_read(
    this: *mut c_void,
    data: *mut c_void,
    size: u32,
    processed_size: *mut u32,
) -> HRESULT {
    if !processed_size.is_null() {
        *processed_size = 0;
    }
    if size == 0 {
        return S_OK;
    }
    if data.is_null() {
        return E_POINTER;
    }
    let me = &mut *(this as *mut RustSequentialInStream);
    let slice = std::slice::from_raw_parts_mut(data as *mut u8, size as usize);
    match me.reader.read(slice) {
        Ok(n) => {
            if !processed_size.is_null() {
                *processed_size = n as u32;
            }
            S_OK
        }
        Err(_) => E_FAIL,
    }
}
