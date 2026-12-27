// PROJECT:    Ziptide
// FILE:       handler_gzip.rs
// PURPOSE:    Pure-Rust GZIP IInArchive handler (flate2 rust_backend / miniz_oxide)
// LICENSE:    The MIT License

use std::ffi::c_void;
use std::io::{BufReader, Read, Seek, SeekFrom};

use flate2::read::MultiGzDecoder;

use crate::com_abi::*;
use crate::stream_adapter::{ComInStream, RustSequentialInStream};
use crate::RustArchiveHandler;

pub struct GzipHandler {
    stream: Option<ComInStream>,
    pack_size: u64,
    unpack_size: Option<u64>,
    crc32: Option<u32>,
    mtime_ft: Option<u64>,
    embedded_name: Option<String>,
}

impl GzipHandler {
    pub fn new() -> Self {
        Self {
            stream: None,
            pack_size: 0,
            unpack_size: None,
            crc32: None,
            mtime_ft: None,
            embedded_name: None,
        }
    }

    fn read_c_string(stream: &mut ComInStream, limit: usize) -> Option<String> {
        let mut bytes = Vec::new();
        let mut b = [0u8; 1];
        while bytes.len() < limit {
            if stream.read_exact(&mut b).is_err() {
                return None;
            }
            if b[0] == 0 {
                return Some(String::from_utf8_lossy(&bytes).into_owned());
            }
            bytes.push(b[0]);
        }
        None
    }
}

impl RustArchiveHandler for GzipHandler {
    fn open(&mut self, mut stream: ComInStream, _max_check: Option<u64>) -> HRESULT {
        self.close();

        let total_len = match stream.stream_len_and_restore() {
            Ok(n) if n >= 18 => n,
            _ => return S_FALSE,
        };
        if stream.seek(SeekFrom::Start(0)).is_err() {
            return S_FALSE;
        }

        let mut hdr = [0u8; 10];
        if stream.read_exact(&mut hdr).is_err() {
            return S_FALSE;
        }
        // RFC 1952 magic + Deflate method (8), reserved flags bits 5..7 must be 0
        if hdr[0] != 0x1F || hdr[1] != 0x8B || hdr[2] != 0x08 || (hdr[3] & 0xE0) != 0 {
            return S_FALSE;
        }

        let flg = hdr[3];
        let mtime_secs = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
        let mtime_ft = if mtime_secs > 0 {
            unix_secs_to_filetime(mtime_secs as i64)
        } else {
            None
        };

        // FEXTRA (bit 2)
        if (flg & 0x04) != 0 {
            let mut xlen_buf = [0u8; 2];
            if stream.read_exact(&mut xlen_buf).is_err() {
                return S_FALSE;
            }
            let xlen = u16::from_le_bytes(xlen_buf) as i64;
            if stream.seek(SeekFrom::Current(xlen)).is_err() {
                return S_FALSE;
            }
        }

        // FNAME (bit 3)
        let embedded_name = if (flg & 0x08) != 0 {
            Self::read_c_string(&mut stream, 4096)
        } else {
            None
        };

        // FCOMMENT (bit 4)
        if (flg & 0x10) != 0 && Self::read_c_string(&mut stream, 65536).is_none() {
            return S_FALSE;
        }

        // FHCRC (bit 1)
        if (flg & 0x02) != 0 && stream.seek(SeekFrom::Current(2)).is_err() {
            return S_FALSE;
        }

        // Read RFC 1952 trailer (CRC32 + ISIZE) from EOF
        let mut crc32 = None;
        let mut unpack_size = None;
        if stream.seek(SeekFrom::End(-8)).is_ok() {
            let mut trailer = [0u8; 8];
            if stream.read_exact(&mut trailer).is_ok() {
                crc32 = Some(u32::from_le_bytes([
                    trailer[0], trailer[1], trailer[2], trailer[3],
                ]));
                unpack_size = Some(u32::from_le_bytes([
                    trailer[4], trailer[5], trailer[6], trailer[7],
                ]) as u64);
            }
        }
        let _ = stream.seek(SeekFrom::Start(0));

        self.stream = Some(stream);
        self.pack_size = total_len;
        self.unpack_size = unpack_size;
        self.crc32 = crc32;
        self.mtime_ft = mtime_ft;
        self.embedded_name = embedded_name;
        S_OK
    }

    fn close(&mut self) {
        self.stream = None;
        self.pack_size = 0;
        self.unpack_size = None;
        self.crc32 = None;
        self.mtime_ft = None;
        self.embedded_name = None;
    }

    fn num_items(&self) -> u32 {
        if self.stream.is_some() { 1 } else { 0 }
    }

    unsafe fn get_property(&self, index: u32, prop_id: PROPID, value: *mut PROPVARIANT) -> HRESULT {
        prop_clear(value);
        if index != 0 || self.stream.is_none() {
            return E_INVALIDARG;
        }
        match prop_id {
            KPID_PATH => {
                if let Some(ref name) = self.embedded_name {
                    prop_set_bstr(value, name)
                } else {
                    S_OK
                }
            }
            KPID_IS_DIR => prop_set_bool(value, false),
            KPID_PACK_SIZE => prop_set_u64(value, self.pack_size),
            KPID_SIZE => {
                if let Some(sz) = self.unpack_size {
                    prop_set_u64(value, sz)
                } else {
                    S_OK
                }
            }
            KPID_CRC => {
                if let Some(c) = self.crc32 {
                    prop_set_u32(value, c)
                } else {
                    S_OK
                }
            }
            KPID_MTIME => {
                if let Some(ft) = self.mtime_ft {
                    prop_set_filetime(value, ft, 1)
                } else {
                    S_OK
                }
            }
            KPID_METHOD => prop_set_bstr(value, "Deflate"),
            _ => S_OK,
        }
    }

    unsafe fn get_archive_property(&self, prop_id: PROPID, value: *mut PROPVARIANT) -> HRESULT {
        prop_clear(value);
        match prop_id {
            KPID_PHY_SIZE => prop_set_u64(value, self.pack_size),
            _ => S_OK,
        }
    }

    fn item_properties(&self) -> &'static [(PROPID, VARTYPE)] {
        &[
            (KPID_PATH, VT_BSTR),
            (KPID_SIZE, VT_UI8),
            (KPID_PACK_SIZE, VT_UI8),
            (KPID_MTIME, VT_FILETIME),
            (KPID_CRC, VT_UI4),
            (KPID_METHOD, VT_BSTR),
        ]
    }

    fn archive_properties(&self) -> &'static [(PROPID, VARTYPE)] {
        &[(KPID_PHY_SIZE, VT_UI8)]
    }

    unsafe fn extract(
        &mut self,
        indices: *const u32,
        num_items: u32,
        test_mode: bool,
        callback: *mut c_void,
    ) -> HRESULT {
        if callback.is_null() {
            return E_INVALIDARG;
        }
        let Some(ref mut stream) = self.stream else {
            return E_FAIL;
        };

        if num_items == 0 {
            return S_OK;
        }
        if num_items != u32::MAX {
            if indices.is_null() {
                return E_INVALIDARG;
            }
            if num_items > 1 || *indices != 0 {
                return E_INVALIDARG;
            }
        }

        let cb_vtbl = *(callback as *const *const IArchiveExtractCallbackVtbl);
        let hr = ((*cb_vtbl).base.SetTotal)(callback, self.pack_size);
        if hr < 0 {
            return hr;
        }

        let ask_mode = if test_mode {
            ASK_MODE_TEST
        } else {
            ASK_MODE_EXTRACT
        };

        let mut out_stream: *mut c_void = std::ptr::null_mut();
        let hr = ((*cb_vtbl).GetStream)(callback, 0, &mut out_stream, ask_mode);
        if hr < 0 {
            if !out_stream.is_null() {
                com_release(out_stream);
            }
            return hr;
        }
        if !test_mode && out_stream.is_null() {
            return S_OK;
        }

        let hr = ((*cb_vtbl).PrepareOperation)(callback, ask_mode);
        if hr < 0 {
            if !out_stream.is_null() {
                com_release(out_stream);
            }
            return hr;
        }

        let mut op_res = OP_RES_OK;
        let mut fatal_hr: Option<HRESULT> = None;

        if stream.seek(SeekFrom::Start(0)).is_err() {
            op_res = OP_RES_DATA_ERROR;
        } else {
            let mut decoder = MultiGzDecoder::new(BufReader::with_capacity(64 * 1024, stream.clone_ref()));
            let mut buf = vec![0u8; 64 * 1024];
            let mut total_out: u64 = 0;

            loop {
                match decoder.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if !test_mode && !out_stream.is_null() {
                            let whr = write_all_to_out_stream(out_stream, &buf[..n]);
                            if whr < 0 {
                                fatal_hr = Some(whr);
                                break;
                            }
                        }
                        total_out = total_out.saturating_add(n as u64);
                        let cur_in = total_out.min(self.pack_size);
                        let phr = ((*cb_vtbl).base.SetCompleted)(callback, &cur_in);
                        if phr < 0 {
                            fatal_hr = Some(phr);
                            break;
                        }
                    }
                    Err(e) => {
                        let msg = e.to_string().to_ascii_lowercase();
                        if msg.contains("crc") || msg.contains("checksum") {
                            op_res = OP_RES_CRC_ERROR;
                        } else if e.kind() == std::io::ErrorKind::UnexpectedEof {
                            op_res = OP_RES_UNEXPECTED_END;
                        } else {
                            op_res = OP_RES_DATA_ERROR;
                        }
                        break;
                    }
                }
            }
        }

        if !out_stream.is_null() {
            com_release(out_stream);
        }
        if let Some(err_hr) = fatal_hr {
            return err_hr;
        }
        ((*cb_vtbl).SetOperationResult)(callback, op_res)
    }

    unsafe fn get_sub_stream(&mut self, index: u32, out_stream: *mut *mut c_void) -> HRESULT {
        if out_stream.is_null() {
            return E_POINTER;
        }
        *out_stream = std::ptr::null_mut();
        if index != 0 {
            return E_INVALIDARG;
        }
        let Some(ref stream) = self.stream else {
            return E_FAIL;
        };
        let mut cloned = stream.clone_ref();
        if cloned.seek(SeekFrom::Start(0)).is_err() {
            return E_FAIL;
        }
        let decoder = MultiGzDecoder::new(BufReader::with_capacity(64 * 1024, cloned));
        *out_stream = RustSequentialInStream::into_raw(Box::new(decoder));
        S_OK
    }
}
