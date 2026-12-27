// PROJECT:    Ziptide
// FILE:       lib.rs
// PURPOSE:    Ziptide.RustCodecs.dll C ABI exports and dual-interface COM IInArchive wrapper
// LICENSE:    The MIT License

mod com_abi;
mod handler_gzip;
mod handler_tar;
mod handler_zip;
mod handler_zstd;
mod stream_adapter;

use std::ffi::c_void;
use std::ptr;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::com_abi::*;
use crate::handler_gzip::GzipHandler;
use crate::handler_tar::TarHandler;
use crate::handler_zip::ZipHandler;
use crate::handler_zstd::ZstdHandler;
use crate::stream_adapter::ComInStream;

pub trait RustArchiveHandler: Send {
    fn open(&mut self, stream: ComInStream, max_check: Option<u64>) -> HRESULT;
    fn close(&mut self);
    fn num_items(&self) -> u32;
    unsafe fn get_property(&self, index: u32, prop_id: PROPID, value: *mut PROPVARIANT) -> HRESULT;
    unsafe fn get_archive_property(&self, prop_id: PROPID, value: *mut PROPVARIANT) -> HRESULT;
    fn item_properties(&self) -> &'static [(PROPID, VARTYPE)];
    fn archive_properties(&self) -> &'static [(PROPID, VARTYPE)];
    unsafe fn extract(
        &mut self,
        indices: *const u32,
        num_items: u32,
        test_mode: bool,
        callback: *mut c_void,
    ) -> HRESULT;
    unsafe fn get_sub_stream(&mut self, _index: u32, _out_stream: *mut *mut c_void) -> HRESULT {
        E_NOTIMPL
    }
}

/// Dual-interface COM object implementing `IInArchive` (primary vtable at offset 0)
/// and `IInArchiveGetStream` (secondary vtable at offset 8 on 64-bit).
#[repr(C)]
struct ComRustArchive {
    in_archive_vtbl: *const IInArchiveVtbl,
    get_stream_vtbl: *const IInArchiveGetStreamVtbl,
    ref_count: AtomicU32,
    supports_get_stream: bool,
    handler: Box<dyn RustArchiveHandler>,
}

static IN_ARCHIVE_VTBL: IInArchiveVtbl = IInArchiveVtbl {
    base: IUnknownVtbl {
        QueryInterface: arc_query_interface,
        AddRef: arc_add_ref,
        Release: arc_release,
    },
    Open: arc_open,
    Close: arc_close,
    GetNumberOfItems: arc_get_number_of_items,
    GetProperty: arc_get_property,
    Extract: arc_extract,
    GetArchiveProperty: arc_get_archive_property,
    GetNumberOfProperties: arc_get_number_of_properties,
    GetPropertyInfo: arc_get_property_info,
    GetNumberOfArchiveProperties: arc_get_number_of_archive_properties,
    GetArchivePropertyInfo: arc_get_archive_property_info,
};

static GET_STREAM_VTBL: IInArchiveGetStreamVtbl = IInArchiveGetStreamVtbl {
    base: IUnknownVtbl {
        QueryInterface: gs_query_interface,
        AddRef: gs_add_ref,
        Release: gs_release,
    },
    GetStream: gs_get_stream,
};

impl ComRustArchive {
    fn into_raw(handler: Box<dyn RustArchiveHandler>, supports_get_stream: bool) -> *mut c_void {
        let obj = Box::new(Self {
            in_archive_vtbl: &IN_ARCHIVE_VTBL,
            get_stream_vtbl: &GET_STREAM_VTBL,
            ref_count: AtomicU32::new(1),
            supports_get_stream,
            handler,
        });
        Box::into_raw(obj) as *mut c_void
    }

    #[inline]
    unsafe fn from_get_stream_ptr(this: *mut c_void) -> *mut Self {
        (this as *mut *const c_void).sub(1) as *mut Self
    }
}

unsafe extern "system" fn arc_query_interface(
    this: *mut c_void,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    if ppv.is_null() {
        return E_POINTER;
    }
    *ppv = ptr::null_mut();
    if riid.is_null() {
        return E_INVALIDARG;
    }
    let me = &*(this as *const ComRustArchive);
    let id = *riid;
    if id == IID_IUNKNOWN || id == IID_IIN_ARCHIVE {
        *ppv = this;
        arc_add_ref(this);
        S_OK
    } else if me.supports_get_stream && id == IID_IIN_ARCHIVE_GET_STREAM {
        *ppv = &me.get_stream_vtbl as *const _ as *mut c_void;
        arc_add_ref(this);
        S_OK
    } else {
        E_NOINTERFACE
    }
}

unsafe extern "system" fn arc_add_ref(this: *mut c_void) -> u32 {
    let me = &*(this as *const ComRustArchive);
    me.ref_count.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "system" fn arc_release(this: *mut c_void) -> u32 {
    let me = &*(this as *const ComRustArchive);
    let prev = me.ref_count.fetch_sub(1, Ordering::AcqRel);
    if prev == 1 {
        drop(Box::from_raw(this as *mut ComRustArchive));
        0
    } else {
        prev - 1
    }
}

unsafe extern "system" fn gs_query_interface(
    this: *mut c_void,
    riid: *const GUID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    arc_query_interface(ComRustArchive::from_get_stream_ptr(this) as *mut c_void, riid, ppv)
}

unsafe extern "system" fn gs_add_ref(this: *mut c_void) -> u32 {
    arc_add_ref(ComRustArchive::from_get_stream_ptr(this) as *mut c_void)
}

unsafe extern "system" fn gs_release(this: *mut c_void) -> u32 {
    arc_release(ComRustArchive::from_get_stream_ptr(this) as *mut c_void)
}

unsafe extern "system" fn gs_get_stream(
    this: *mut c_void,
    index: u32,
    out_stream: *mut *mut c_void,
) -> HRESULT {
    let me = &mut *ComRustArchive::from_get_stream_ptr(this);
    me.handler.get_sub_stream(index, out_stream)
}

unsafe extern "system" fn arc_open(
    this: *mut c_void,
    stream: *mut c_void,
    max_check_start_position: *const u64,
    _open_callback: *mut c_void,
) -> HRESULT {
    let Some(com_stream) = ComInStream::from_raw_addref(stream) else {
        return E_INVALIDARG;
    };
    let max_check = if max_check_start_position.is_null() {
        None
    } else {
        Some(*max_check_start_position)
    };
    let me = &mut *(this as *mut ComRustArchive);
    me.handler.open(com_stream, max_check)
}

unsafe extern "system" fn arc_close(this: *mut c_void) -> HRESULT {
    let me = &mut *(this as *mut ComRustArchive);
    me.handler.close();
    S_OK
}

unsafe extern "system" fn arc_get_number_of_items(this: *mut c_void, num_items: *mut u32) -> HRESULT {
    if num_items.is_null() {
        return E_POINTER;
    }
    let me = &*(this as *const ComRustArchive);
    *num_items = me.handler.num_items();
    S_OK
}

unsafe extern "system" fn arc_get_property(
    this: *mut c_void,
    index: u32,
    prop_id: PROPID,
    value: *mut PROPVARIANT,
) -> HRESULT {
    if value.is_null() {
        return E_POINTER;
    }
    let me = &*(this as *const ComRustArchive);
    me.handler.get_property(index, prop_id, value)
}

unsafe extern "system" fn arc_extract(
    this: *mut c_void,
    indices: *const u32,
    num_items: u32,
    test_mode: i32,
    extract_callback: *mut c_void,
) -> HRESULT {
    let me = &mut *(this as *mut ComRustArchive);
    me.handler
        .extract(indices, num_items, test_mode != 0, extract_callback)
}

unsafe extern "system" fn arc_get_archive_property(
    this: *mut c_void,
    prop_id: PROPID,
    value: *mut PROPVARIANT,
) -> HRESULT {
    if value.is_null() {
        return E_POINTER;
    }
    let me = &*(this as *const ComRustArchive);
    me.handler.get_archive_property(prop_id, value)
}

unsafe extern "system" fn arc_get_number_of_properties(
    this: *mut c_void,
    num_props: *mut u32,
) -> HRESULT {
    if num_props.is_null() {
        return E_POINTER;
    }
    let me = &*(this as *const ComRustArchive);
    *num_props = me.handler.item_properties().len() as u32;
    S_OK
}

unsafe extern "system" fn arc_get_property_info(
    this: *mut c_void,
    index: u32,
    name: *mut BSTR,
    prop_id: *mut PROPID,
    var_type: *mut VARTYPE,
) -> HRESULT {
    if name.is_null() || prop_id.is_null() || var_type.is_null() {
        return E_POINTER;
    }
    let me = &*(this as *const ComRustArchive);
    let props = me.handler.item_properties();
    let Some(&(pid, vt)) = props.get(index as usize) else {
        return E_INVALIDARG;
    };
    *name = ptr::null_mut();
    *prop_id = pid;
    *var_type = vt;
    S_OK
}

unsafe extern "system" fn arc_get_number_of_archive_properties(
    this: *mut c_void,
    num_props: *mut u32,
) -> HRESULT {
    if num_props.is_null() {
        return E_POINTER;
    }
    let me = &*(this as *const ComRustArchive);
    *num_props = me.handler.archive_properties().len() as u32;
    S_OK
}

unsafe extern "system" fn arc_get_archive_property_info(
    this: *mut c_void,
    index: u32,
    name: *mut BSTR,
    prop_id: *mut PROPID,
    var_type: *mut VARTYPE,
) -> HRESULT {
    if name.is_null() || prop_id.is_null() || var_type.is_null() {
        return E_POINTER;
    }
    let me = &*(this as *const ComRustArchive);
    let props = me.handler.archive_properties();
    let Some(&(pid, vt)) = props.get(index as usize) else {
        return E_INVALIDARG;
    };
    *name = ptr::null_mut();
    *prop_id = pid;
    *var_type = vt;
    S_OK
}

unsafe fn utf16_ptr_to_lower_ascii(ptr_in: *const u16) -> Option<String> {
    if ptr_in.is_null() {
        return None;
    }
    let mut len = 0usize;
    while len < 64 && *ptr_in.add(len) != 0 {
        len += 1;
    }
    let slice = std::slice::from_raw_parts(ptr_in, len);
    Some(String::from_utf16_lossy(slice).to_ascii_lowercase())
}

// =============================================================================
// Exported C ABI (consumed by Ziptide.Sandbox.Broker.dll)
// =============================================================================

#[no_mangle]
pub unsafe extern "system" fn ZiptideRustIsFormatSupported(format_name: *const u16) -> i32 {
    match utf16_ptr_to_lower_ascii(format_name).as_deref() {
        Some("zip" | "tar" | "gzip" | "zstd") => 1,
        _ => 0,
    }
}

#[no_mangle]
pub unsafe extern "system" fn ZiptideRustGetSupportedFormats(
    buffer: *mut u16,
    buffer_chars: u32,
) -> u32 {
    let utf16: Vec<u16> = "zip, tar, gzip, zstd".encode_utf16().collect();
    let len = utf16.len() as u32;
    if !buffer.is_null() && buffer_chars > 0 {
        let copy = len.min(buffer_chars - 1) as usize;
        if copy > 0 {
            ptr::copy_nonoverlapping(utf16.as_ptr(), buffer, copy);
        }
        *buffer.add(copy) = 0;
    }
    len
}

#[no_mangle]
pub unsafe extern "system" fn ZiptideRustCreateInArchive(
    format_name: *const u16,
    out_archive: *mut *mut c_void,
) -> HRESULT {
    if out_archive.is_null() {
        return E_POINTER;
    }
    *out_archive = ptr::null_mut();
    let Some(fmt) = utf16_ptr_to_lower_ascii(format_name) else {
        return E_INVALIDARG;
    };

    let (handler, supports_substream): (Box<dyn RustArchiveHandler>, bool) = match fmt.as_str() {
        "zip" => (Box::new(ZipHandler::new()), false),
        "tar" => (Box::new(TarHandler::new()), false),
        "gzip" => (Box::new(GzipHandler::new()), true),
        "zstd" => (Box::new(ZstdHandler::new()), true),
        _ => return E_NOTIMPL,
    };

    *out_archive = ComRustArchive::into_raw(handler, supports_substream);
    S_OK
}

// =============================================================================
// Unit tests exercising full COM vtable ABI for zip, tar, gzip, and zstd
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::{Cursor, Read, Write};

    #[repr(C)]
    struct MemInStream {
        vtbl: *const IInStreamVtbl,
        ref_count: AtomicU32,
        cursor: Cursor<Vec<u8>>,
    }

    static MEM_IN_VTBL: IInStreamVtbl = IInStreamVtbl {
        base: ISequentialInStreamVtbl {
            base: IUnknownVtbl {
                QueryInterface: mem_in_qi,
                AddRef: mem_in_addref,
                Release: mem_in_release,
            },
            Read: mem_in_read,
        },
        Seek: mem_in_seek,
    };

    impl MemInStream {
        fn into_raw(data: Vec<u8>) -> *mut c_void {
            Box::into_raw(Box::new(Self {
                vtbl: &MEM_IN_VTBL,
                ref_count: AtomicU32::new(1),
                cursor: Cursor::new(data),
            })) as *mut c_void
        }
    }

    unsafe extern "system" fn mem_in_qi(this: *mut c_void, riid: *const GUID, ppv: *mut *mut c_void) -> HRESULT {
        if *riid == IID_IUNKNOWN || *riid == IID_ISEQUENTIAL_IN_STREAM || *riid == IID_IIN_STREAM {
            *ppv = this;
            mem_in_addref(this);
            S_OK
        } else {
            *ppv = ptr::null_mut();
            E_NOINTERFACE
        }
    }
    unsafe extern "system" fn mem_in_addref(this: *mut c_void) -> u32 {
        (*(this as *const MemInStream)).ref_count.fetch_add(1, Ordering::Relaxed) + 1
    }
    unsafe extern "system" fn mem_in_release(this: *mut c_void) -> u32 {
        let prev = (*(this as *const MemInStream)).ref_count.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            drop(Box::from_raw(this as *mut MemInStream));
            0
        } else {
            prev - 1
        }
    }
    unsafe extern "system" fn mem_in_read(this: *mut c_void, data: *mut c_void, size: u32, processed: *mut u32) -> HRESULT {
        let me = &mut *(this as *mut MemInStream);
        let slice = std::slice::from_raw_parts_mut(data as *mut u8, size as usize);
        let n = me.cursor.read(slice).unwrap_or(0);
        if !processed.is_null() {
            *processed = n as u32;
        }
        S_OK
    }
    unsafe extern "system" fn mem_in_seek(this: *mut c_void, offset: i64, origin: u32, new_pos: *mut u64) -> HRESULT {
        use std::io::{Seek, SeekFrom};
        let me = &mut *(this as *mut MemInStream);
        let sf = match origin {
            STREAM_SEEK_SET => SeekFrom::Start(offset as u64),
            STREAM_SEEK_CUR => SeekFrom::Current(offset),
            STREAM_SEEK_END => SeekFrom::End(offset),
            _ => return E_INVALIDARG,
        };
        match me.cursor.seek(sf) {
            Ok(p) => {
                if !new_pos.is_null() {
                    *new_pos = p;
                }
                S_OK
            }
            Err(_) => E_FAIL,
        }
    }

    #[repr(C)]
    struct MemOutStream {
        vtbl: *const ISequentialOutStreamVtbl,
        ref_count: AtomicU32,
        target: *mut Vec<u8>,
    }
    static MEM_OUT_VTBL: ISequentialOutStreamVtbl = ISequentialOutStreamVtbl {
        base: IUnknownVtbl {
            QueryInterface: mem_out_qi,
            AddRef: mem_out_addref,
            Release: mem_out_release,
        },
        Write: mem_out_write,
    };
    unsafe extern "system" fn mem_out_qi(_: *mut c_void, _: *const GUID, ppv: *mut *mut c_void) -> HRESULT {
        *ppv = ptr::null_mut();
        E_NOINTERFACE
    }
    unsafe extern "system" fn mem_out_addref(this: *mut c_void) -> u32 {
        (*(this as *const MemOutStream)).ref_count.fetch_add(1, Ordering::Relaxed) + 1
    }
    unsafe extern "system" fn mem_out_release(this: *mut c_void) -> u32 {
        let prev = (*(this as *const MemOutStream)).ref_count.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            drop(Box::from_raw(this as *mut MemOutStream));
            0
        } else {
            prev - 1
        }
    }
    unsafe extern "system" fn mem_out_write(this: *mut c_void, data: *const c_void, size: u32, processed: *mut u32) -> HRESULT {
        let me = &mut *(this as *mut MemOutStream);
        let slice = std::slice::from_raw_parts(data as *const u8, size as usize);
        (*me.target).extend_from_slice(slice);
        if !processed.is_null() {
            *processed = size;
        }
        S_OK
    }

    #[repr(C)]
    struct TestExtractCb {
        vtbl: *const IArchiveExtractCallbackVtbl,
        ref_count: AtomicU32,
        outputs: HashMap<u32, Vec<u8>>,
        results: Vec<i32>,
    }
    static TEST_CB_VTBL: IArchiveExtractCallbackVtbl = IArchiveExtractCallbackVtbl {
        base: IProgressVtbl {
            base: IUnknownVtbl {
                QueryInterface: cb_qi,
                AddRef: cb_addref,
                Release: cb_release,
            },
            SetTotal: cb_set_total,
            SetCompleted: cb_set_completed,
        },
        GetStream: cb_get_stream,
        PrepareOperation: cb_prepare_op,
        SetOperationResult: cb_set_op_res,
    };
    unsafe extern "system" fn cb_qi(_: *mut c_void, _: *const GUID, ppv: *mut *mut c_void) -> HRESULT {
        *ppv = ptr::null_mut();
        E_NOINTERFACE
    }
    unsafe extern "system" fn cb_addref(this: *mut c_void) -> u32 {
        (*(this as *const TestExtractCb)).ref_count.fetch_add(1, Ordering::Relaxed) + 1
    }
    unsafe extern "system" fn cb_release(this: *mut c_void) -> u32 {
        let prev = (*(this as *const TestExtractCb)).ref_count.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            drop(Box::from_raw(this as *mut TestExtractCb));
            0
        } else {
            prev - 1
        }
    }
    unsafe extern "system" fn cb_set_total(_: *mut c_void, _: u64) -> HRESULT { S_OK }
    unsafe extern "system" fn cb_set_completed(_: *mut c_void, _: *const u64) -> HRESULT { S_OK }
    unsafe extern "system" fn cb_get_stream(this: *mut c_void, index: u32, out: *mut *mut c_void, _: i32) -> HRESULT {
        let me = &mut *(this as *mut TestExtractCb);
        let vec_ptr = me.outputs.entry(index).or_default() as *mut Vec<u8>;
        *out = Box::into_raw(Box::new(MemOutStream {
            vtbl: &MEM_OUT_VTBL,
            ref_count: AtomicU32::new(1),
            target: vec_ptr,
        })) as *mut c_void;
        S_OK
    }
    unsafe extern "system" fn cb_prepare_op(_: *mut c_void, _: i32) -> HRESULT { S_OK }
    unsafe extern "system" fn cb_set_op_res(this: *mut c_void, op_res: i32) -> HRESULT {
        let me = &mut *(this as *mut TestExtractCb);
        me.results.push(op_res);
        S_OK
    }

    fn utf16z(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    #[test]
    fn test_zip_roundtrip_and_polyglot_offset() {
        let mut cursor = Cursor::new(Vec::new());
        // Prepend 16 bytes to verify non-zero polyglot KPID_OFFSET reporting
        cursor.write_all(b"POLYGLOT_PREFIX!").unwrap();
        {
            let mut zw = zip::ZipWriter::new(&mut cursor);
            let opts = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            zw.start_file("hello.txt", opts).unwrap();
            zw.write_all(b"Hello from pure-Rust ZIP!").unwrap();
            let opts_store = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            zw.start_file("raw.bin", opts_store).unwrap();
            zw.write_all(&[1, 2, 3, 4, 5]).unwrap();
            zw.finish().unwrap();
        }
        let zip_bytes = cursor.into_inner();

        unsafe {
            let fmt = utf16z("zip");
            let mut arc: *mut c_void = ptr::null_mut();
            assert_eq!(ZiptideRustCreateInArchive(fmt.as_ptr(), &mut arc), S_OK);
            let vtbl = *(arc as *const *const IInArchiveVtbl);
            let stream = MemInStream::into_raw(zip_bytes);
            assert_eq!(((*vtbl).Open)(arc, stream, ptr::null(), ptr::null_mut()), S_OK);

            // Verify KPID_OFFSET == 16
            let mut pv: PROPVARIANT = std::mem::zeroed();
            assert_eq!(((*vtbl).GetArchiveProperty)(arc, KPID_OFFSET, &mut pv), S_OK);
            assert_eq!(pv.vt, VT_UI8);
            assert_eq!(pv.data[0], 16);
            prop_clear(&mut pv);

            let mut num = 0u32;
            assert_eq!(((*vtbl).GetNumberOfItems)(arc, &mut num), S_OK);
            assert_eq!(num, 2);

            let cb = Box::into_raw(Box::new(TestExtractCb {
                vtbl: &TEST_CB_VTBL,
                ref_count: AtomicU32::new(1),
                outputs: HashMap::new(),
                results: Vec::new(),
            }));
            assert_eq!(((*vtbl).Extract)(arc, ptr::null(), u32::MAX, 0, cb as *mut c_void), S_OK);
            assert_eq!((*cb).results, vec![OP_RES_OK, OP_RES_OK]);
            assert_eq!((*cb).outputs.get(&0).unwrap(), b"Hello from pure-Rust ZIP!");
            assert_eq!((*cb).outputs.get(&1).unwrap(), &[1, 2, 3, 4, 5]);

            com_release(cb as *mut c_void);
            com_release(stream);
            com_release(arc);
        }
    }

    #[test]
    fn test_tar_roundtrip_with_symlink() {
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            let payload = b"Tar payload inside pure Rust";
            let mut hdr = tar::Header::new_gnu();
            hdr.set_size(payload.len() as u64);
            hdr.set_mode(0o644);
            hdr.set_cksum();
            builder.append_data(&mut hdr, "dir/file.txt", &payload[..]).unwrap();

            let mut sym = tar::Header::new_gnu();
            sym.set_entry_type(tar::EntryType::Symlink);
            sym.set_size(0);
            sym.set_mode(0o777);
            builder.append_link(&mut sym, "evil_link", "../target.txt").unwrap();
            builder.finish().unwrap();
        }

        unsafe {
            let fmt = utf16z("tar");
            let mut arc: *mut c_void = ptr::null_mut();
            assert_eq!(ZiptideRustCreateInArchive(fmt.as_ptr(), &mut arc), S_OK);
            let vtbl = *(arc as *const *const IInArchiveVtbl);
            let stream = MemInStream::into_raw(tar_buf);
            assert_eq!(((*vtbl).Open)(arc, stream, ptr::null(), ptr::null_mut()), S_OK);

            let mut num = 0u32;
            assert_eq!(((*vtbl).GetNumberOfItems)(arc, &mut num), S_OK);
            assert_eq!(num, 2);

            // Entry 1 should report KPID_SYM_LINK
            let mut pv: PROPVARIANT = std::mem::zeroed();
            assert_eq!(((*vtbl).GetProperty)(arc, 1, KPID_SYM_LINK, &mut pv), S_OK);
            assert_eq!(pv.vt, VT_BSTR);
            prop_clear(&mut pv);

            let cb = Box::into_raw(Box::new(TestExtractCb {
                vtbl: &TEST_CB_VTBL,
                ref_count: AtomicU32::new(1),
                outputs: HashMap::new(),
                results: Vec::new(),
            }));
            assert_eq!(((*vtbl).Extract)(arc, ptr::null(), u32::MAX, 0, cb as *mut c_void), S_OK);
            assert_eq!((*cb).outputs.get(&0).unwrap(), b"Tar payload inside pure Rust");

            com_release(cb as *mut c_void);
            com_release(stream);
            com_release(arc);
        }
    }

    #[test]
    fn test_gzip_roundtrip_and_substream() {
        let mut gz_bytes = Vec::new();
        {
            let mut enc = flate2::GzBuilder::new()
                .filename("sample.txt")
                .mtime(1_700_000_000)
                .write(&mut gz_bytes, flate2::Compression::default());
            enc.write_all(b"Pure-Rust GZIP streaming works!").unwrap();
            enc.finish().unwrap();
        }

        unsafe {
            let fmt = utf16z("gzip");
            let mut arc: *mut c_void = ptr::null_mut();
            assert_eq!(ZiptideRustCreateInArchive(fmt.as_ptr(), &mut arc), S_OK);
            let vtbl = *(arc as *const *const IInArchiveVtbl);
            let stream = MemInStream::into_raw(gz_bytes);
            assert_eq!(((*vtbl).Open)(arc, stream, ptr::null(), ptr::null_mut()), S_OK);

            // Verify embedded filename property
            let mut pv: PROPVARIANT = std::mem::zeroed();
            assert_eq!(((*vtbl).GetProperty)(arc, 0, KPID_PATH, &mut pv), S_OK);
            assert_eq!(pv.vt, VT_BSTR);
            prop_clear(&mut pv);

            // Verify QueryInterface(IID_IIN_ARCHIVE_GET_STREAM) + streaming Read
            let mut gs_ptr: *mut c_void = ptr::null_mut();
            assert_eq!(
                ((*vtbl).base.QueryInterface)(arc, &IID_IIN_ARCHIVE_GET_STREAM, &mut gs_ptr),
                S_OK
            );
            let gs_vtbl = *(gs_ptr as *const *const IInArchiveGetStreamVtbl);
            let mut sub: *mut c_void = ptr::null_mut();
            assert_eq!(((*gs_vtbl).GetStream)(gs_ptr, 0, &mut sub), S_OK);
            let sub_vtbl = *(sub as *const *const ISequentialInStreamVtbl);
            let mut out = vec![0u8; 64];
            let mut got = 0u32;
            assert_eq!(((*sub_vtbl).Read)(sub, out.as_mut_ptr() as *mut c_void, 64, &mut got), S_OK);
            assert_eq!(&out[..got as usize], b"Pure-Rust GZIP streaming works!");

            com_release(sub);
            com_release(gs_ptr);
            com_release(stream);
            com_release(arc);
        }
    }

    #[test]
    fn test_zstd_raw_block_roundtrip() {
        // Minimal valid Zstd frame (magic 0xFD2FB528, single-segment FCS=11, raw block "Hello Zstd!")
        let mut zst = Vec::new();
        zst.extend_from_slice(&0xFD2F_B528u32.to_le_bytes()); // Magic
        zst.push(0b00_1_0_0_0_0_0); // FHD: FCS_Flag=0, Single_Segment=1 -> 1-byte FCS
        zst.push(11u8); // Frame_Content_Size = 11
        // Block header (3 bytes LE): Last_Block=1 (bit 0), Block_Type=0 (Raw, bits 1..2), Block_Size=11 (bits 3..23)
        let blk_hdr: u32 = 1u32 | (0u32 << 1) | (11u32 << 3);
        zst.extend_from_slice(&blk_hdr.to_le_bytes()[0..3]);
        zst.extend_from_slice(b"Hello Zstd!");

        unsafe {
            let fmt = utf16z("zstd");
            let mut arc: *mut c_void = ptr::null_mut();
            assert_eq!(ZiptideRustCreateInArchive(fmt.as_ptr(), &mut arc), S_OK);
            let vtbl = *(arc as *const *const IInArchiveVtbl);
            let stream = MemInStream::into_raw(zst);
            assert_eq!(((*vtbl).Open)(arc, stream, ptr::null(), ptr::null_mut()), S_OK);

            let cb = Box::into_raw(Box::new(TestExtractCb {
                vtbl: &TEST_CB_VTBL,
                ref_count: AtomicU32::new(1),
                outputs: HashMap::new(),
                results: Vec::new(),
            }));
            assert_eq!(((*vtbl).Extract)(arc, ptr::null(), u32::MAX, 0, cb as *mut c_void), S_OK);
            assert_eq!((*cb).results, vec![OP_RES_OK]);
            assert_eq!((*cb).outputs.get(&0).unwrap(), b"Hello Zstd!");

            com_release(cb as *mut c_void);
            com_release(stream);
            com_release(arc);
        }
    }

    #[test]
    fn test_dos_and_ntfs_zip_timestamps() {
        // Verify calendar epoch arithmetic matches Windows 1601-01-01 epoch exactly
        // 1980-01-01 00:00:00 UTC = Unix 315532800s -> FILETIME 119600064000000000
        assert_eq!(
            dos_datetime_to_raw_filetime(1980, 1, 1, 0, 0, 0),
            unix_secs_to_filetime(315_532_800)
        );
        assert_eq!(
            dos_datetime_to_raw_filetime(1980, 1, 1, 0, 0, 0),
            Some(119_600_064_000_000_000)
        );
        // 2026-12-27 05:00:00 UTC = Unix 1798347600s
        assert_eq!(
            dos_datetime_to_raw_filetime(2026, 12, 27, 5, 0, 0),
            unix_secs_to_filetime(1_798_347_600)
        );
        // Leap day 2024-02-29 12:34:56 UTC = Unix 1709210096s
        assert_eq!(
            dos_datetime_to_raw_filetime(2024, 2, 29, 12, 34, 56),
            unix_secs_to_filetime(1_709_210_096)
        );

        // Build a minimal valid ZIP containing an NTFS 0x000A extra field (100ns UTC precision)
        // matching the exact wire format written by 7-Zip/Windows.
        let expected_mtime: u64 = 134_112_852_002_791_970; // 100ns fractional ticks preserved!
        let expected_atime: u64 = 134_112_852_111_222_333;
        let expected_ctime: u64 = 134_112_850_000_000_000;
        let mut ntfs_extra = Vec::with_capacity(36);
        ntfs_extra.extend_from_slice(&0x000Au16.to_le_bytes()); // header ID: NTFS
        ntfs_extra.extend_from_slice(&32u16.to_le_bytes()); // data size
        ntfs_extra.extend_from_slice(&0u32.to_le_bytes()); // reserved
        ntfs_extra.extend_from_slice(&0x0001u16.to_le_bytes()); // tag 1 (timestamps)
        ntfs_extra.extend_from_slice(&24u16.to_le_bytes()); // attr size
        ntfs_extra.extend_from_slice(&expected_mtime.to_le_bytes());
        ntfs_extra.extend_from_slice(&expected_atime.to_le_bytes());
        ntfs_extra.extend_from_slice(&expected_ctime.to_le_bytes());

        let name = b"stamped.txt";
        let payload = b"NTFS sub-second timestamp check";
        let crc = crc32fast::hash(payload);
        let mut zip_bytes = Vec::new();
        // Local File Header
        zip_bytes.extend_from_slice(&0x0403_4B50u32.to_le_bytes());
        zip_bytes.extend_from_slice(&20u16.to_le_bytes()); // version needed
        zip_bytes.extend_from_slice(&0u16.to_le_bytes()); // flags
        zip_bytes.extend_from_slice(&0u16.to_le_bytes()); // method = Store
        zip_bytes.extend_from_slice(&0u16.to_le_bytes()); // mod time
        zip_bytes.extend_from_slice(&0x0021u16.to_le_bytes()); // mod date (1980-01-01)
        zip_bytes.extend_from_slice(&crc.to_le_bytes());
        zip_bytes.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        zip_bytes.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        zip_bytes.extend_from_slice(&(name.len() as u16).to_le_bytes());
        zip_bytes.extend_from_slice(&(ntfs_extra.len() as u16).to_le_bytes());
        zip_bytes.extend_from_slice(name);
        zip_bytes.extend_from_slice(&ntfs_extra);
        zip_bytes.extend_from_slice(payload);
        // Central Directory Header
        let cd_offset = zip_bytes.len() as u32;
        zip_bytes.extend_from_slice(&0x0201_4B50u32.to_le_bytes());
        zip_bytes.extend_from_slice(&20u16.to_le_bytes()); // version made by
        zip_bytes.extend_from_slice(&20u16.to_le_bytes()); // version needed
        zip_bytes.extend_from_slice(&0u16.to_le_bytes()); // flags
        zip_bytes.extend_from_slice(&0u16.to_le_bytes()); // method = Store
        zip_bytes.extend_from_slice(&0u16.to_le_bytes()); // mod time
        zip_bytes.extend_from_slice(&0x0021u16.to_le_bytes()); // mod date
        zip_bytes.extend_from_slice(&crc.to_le_bytes());
        zip_bytes.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        zip_bytes.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        zip_bytes.extend_from_slice(&(name.len() as u16).to_le_bytes());
        zip_bytes.extend_from_slice(&(ntfs_extra.len() as u16).to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes()); // comment len
        zip_bytes.extend_from_slice(&0u16.to_le_bytes()); // disk start
        zip_bytes.extend_from_slice(&0u16.to_le_bytes()); // internal attr
        zip_bytes.extend_from_slice(&0x20u32.to_le_bytes()); // external attr
        zip_bytes.extend_from_slice(&0u32.to_le_bytes()); // local header offset
        zip_bytes.extend_from_slice(name);
        zip_bytes.extend_from_slice(&ntfs_extra);
        let cd_size = (zip_bytes.len() as u32) - cd_offset;
        // End of Central Directory Record
        zip_bytes.extend_from_slice(&0x0605_4B50u32.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes()); // disk num
        zip_bytes.extend_from_slice(&0u16.to_le_bytes()); // cd disk
        zip_bytes.extend_from_slice(&1u16.to_le_bytes()); // entries on disk
        zip_bytes.extend_from_slice(&1u16.to_le_bytes()); // total entries
        zip_bytes.extend_from_slice(&cd_size.to_le_bytes());
        zip_bytes.extend_from_slice(&cd_offset.to_le_bytes());
        zip_bytes.extend_from_slice(&0u16.to_le_bytes()); // comment len

        unsafe {
            let fmt = utf16z("zip");
            let mut arc: *mut c_void = ptr::null_mut();
            assert_eq!(ZiptideRustCreateInArchive(fmt.as_ptr(), &mut arc), S_OK);
            let vtbl = *(arc as *const *const IInArchiveVtbl);
            let stream = MemInStream::into_raw(zip_bytes);
            assert_eq!(((*vtbl).Open)(arc, stream, ptr::null(), ptr::null_mut()), S_OK);

            let mut pv: PROPVARIANT = std::mem::zeroed();
            assert_eq!(((*vtbl).GetProperty)(arc, 0, KPID_MTIME, &mut pv), S_OK);
            assert_eq!(pv.vt, VT_FILETIME);
            assert_eq!(pv.wReserved1, TIME_PREC_100NS);
            assert_eq!(pv.data[0], expected_mtime);
            prop_clear(&mut pv);

            assert_eq!(((*vtbl).GetProperty)(arc, 0, KPID_ATIME, &mut pv), S_OK);
            assert_eq!(pv.vt, VT_FILETIME);
            assert_eq!(pv.data[0], expected_atime);
            prop_clear(&mut pv);

            assert_eq!(((*vtbl).GetProperty)(arc, 0, KPID_CTIME, &mut pv), S_OK);
            assert_eq!(pv.vt, VT_FILETIME);
            assert_eq!(pv.data[0], expected_ctime);
            prop_clear(&mut pv);

            assert_eq!(((*vtbl).GetProperty)(arc, 0, KPID_TIME_TYPE, &mut pv), S_OK);
            assert_eq!(pv.vt, VT_UI4);
            assert_eq!(pv.data[0] as u32, FILE_TIME_TYPE_WINDOWS);
            prop_clear(&mut pv);

            com_release(stream);
            com_release(arc);
        }
    }
}
