// PROJECT:    Ziptide
// FILE:       handler_zstd.rs
// PURPOSE:    Pure-Rust Zstandard IInArchive handler via ruzstd (zero C libzstd)
// LICENSE:    The MIT License

use std::ffi::c_void;
use std::io::{self, BufReader, Read, Seek, SeekFrom};

use ruzstd::decoding::{FrameDecoder, StreamingDecoder};

use crate::com_abi::*;
use crate::stream_adapter::{ComInStream, RustSequentialInStream};
use crate::RustArchiveHandler;

const ZSTD_MAGIC: u32 = 0xFD2F_B528;
const ZSTD_SKIPPABLE_MIN: u32 = 0x184D_2A50;
const ZSTD_SKIPPABLE_MAX: u32 = 0x184D_2A5F;

/// Multi-frame pure-Rust Zstandard reader supporting concatenated standard frames
/// and skippable frames over any `Read + Seek` input stream.
pub struct MultiFrameZstdReader<R: Read + Seek> {
    inner: Option<R>,
    decoder: Option<StreamingDecoder<BufReader<R>, ruzstd::decoding::FrameDecoder>>,
    eof: bool,
}

impl<R: Read + Seek> MultiFrameZstdReader<R> {
    pub fn new(reader: R) -> Self {
        Self {
            inner: Some(reader),
            decoder: None,
            eof: false,
        }
    }

    fn advance_next_frame(&mut self) -> io::Result<bool> {
        let mut reader = if let Some(dec) = self.decoder.take() {
            let br = dec.into_inner();
            let buffered = br.buffer().len() as i64;
            let mut r = br.into_inner();
            if buffered > 0 {
                r.seek(SeekFrom::Current(-buffered))?;
            }
            r
        } else if let Some(r) = self.inner.take() {
            r
        } else {
            return Ok(false);
        };

        loop {
            let mut magic_bytes = [0u8; 4];
            let mut read_total = 0usize;
            while read_total < 4 {
                match reader.read(&mut magic_bytes[read_total..])? {
                    0 => {
                        if read_total == 0 {
                            self.inner = Some(reader);
                            self.eof = true;
                            return Ok(false);
                        }
                        self.inner = Some(reader);
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "Truncated Zstandard frame magic",
                        ));
                    }
                    n => read_total += n,
                }
            }

            let magic = u32::from_le_bytes(magic_bytes);
            if (ZSTD_SKIPPABLE_MIN..=ZSTD_SKIPPABLE_MAX).contains(&magic) {
                let mut sz_bytes = [0u8; 4];
                reader.read_exact(&mut sz_bytes)?;
                let skip_len = u32::from_le_bytes(sz_bytes) as i64;
                reader.seek(SeekFrom::Current(skip_len))?;
                continue;
            }
            if magic != ZSTD_MAGIC {
                self.inner = Some(reader);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Invalid Zstandard frame magic",
                ));
            }

            // Rewind 4 bytes so StreamingDecoder reads the frame magic itself
            reader.seek(SeekFrom::Current(-4))?;
            let br = BufReader::with_capacity(64 * 1024, reader);
            match StreamingDecoder::new(br) {
                Ok(dec) => {
                    self.decoder = Some(dec);
                    return Ok(true);
                }
                Err(e) => {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, e.to_string()));
                }
            }
        }
    }
}

impl<R: Read + Seek> Read for MultiFrameZstdReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.eof {
            return Ok(0);
        }
        loop {
            if self.decoder.is_none() && !self.advance_next_frame()? {
                return Ok(0);
            }
            if let Some(ref mut dec) = self.decoder {
                let n = dec.read(buf)?;
                if n > 0 {
                    return Ok(n);
                }
                // Current frame ended; attempt next concatenated frame
                if !self.advance_next_frame()? {
                    return Ok(0);
                }
            }
        }
    }
}

pub struct ZstdHandler {
    stream: Option<ComInStream>,
    pack_size: u64,
    unpack_size: Option<u64>,
}

impl ZstdHandler {
    pub fn new() -> Self {
        Self {
            stream: None,
            pack_size: 0,
            unpack_size: None,
        }
    }
}

impl RustArchiveHandler for ZstdHandler {
    fn open(&mut self, mut stream: ComInStream, _max_check: Option<u64>) -> HRESULT {
        self.close();

        let total_len = match stream.stream_len_and_restore() {
            Ok(n) if n >= 8 => n,
            _ => return S_FALSE,
        };
        if stream.seek(SeekFrom::Start(0)).is_err() {
            return S_FALSE;
        }

        // Skip any leading skippable frames to inspect the first real Zstd frame header
        loop {
            let mut magic_bytes = [0u8; 4];
            if stream.read_exact(&mut magic_bytes).is_err() {
                return S_FALSE;
            }
            let magic = u32::from_le_bytes(magic_bytes);
            if (ZSTD_SKIPPABLE_MIN..=ZSTD_SKIPPABLE_MAX).contains(&magic) {
                let mut sz_bytes = [0u8; 4];
                if stream.read_exact(&mut sz_bytes).is_err() {
                    return S_FALSE;
                }
                let skip = u32::from_le_bytes(sz_bytes) as i64;
                if stream.seek(SeekFrom::Current(skip)).is_err() {
                    return S_FALSE;
                }
                continue;
            }
            if magic != ZSTD_MAGIC {
                return S_FALSE;
            }
            if stream.seek(SeekFrom::Current(-4)).is_err() {
                return S_FALSE;
            }
            break;
        }

        let mut fd = FrameDecoder::new();
        if fd.init(&mut stream).is_err() {
            return ZIPTIDE_E_RUST_UNSUPPORTED;
        }

        let sz = fd.content_size();
        let unpack_size = if sz > 0 { Some(sz) } else { None };
        let _ = stream.seek(SeekFrom::Start(0));

        self.stream = Some(stream);
        self.pack_size = total_len;
        self.unpack_size = unpack_size;
        S_OK
    }

    fn close(&mut self) {
        self.stream = None;
        self.pack_size = 0;
        self.unpack_size = None;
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
            KPID_IS_DIR => prop_set_bool(value, false),
            KPID_PACK_SIZE => prop_set_u64(value, self.pack_size),
            KPID_SIZE => {
                if let Some(sz) = self.unpack_size {
                    prop_set_u64(value, sz)
                } else {
                    S_OK
                }
            }
            KPID_METHOD => prop_set_bstr(value, "ZSTD"),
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
            (KPID_SIZE, VT_UI8),
            (KPID_PACK_SIZE, VT_UI8),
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
            if indices.is_null() || num_items > 1 || *indices != 0 {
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
            let mut decoder = MultiFrameZstdReader::new(stream.clone_ref());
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
                        let cur = total_out.min(self.pack_size);
                        let phr = ((*cb_vtbl).base.SetCompleted)(callback, &cur);
                        if phr < 0 {
                            fatal_hr = Some(phr);
                            break;
                        }
                    }
                    Err(e) => {
                        if e.kind() == io::ErrorKind::UnexpectedEof {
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
        let decoder = MultiFrameZstdReader::new(cloned);
        *out_stream = RustSequentialInStream::into_raw(Box::new(decoder));
        S_OK
    }
}
