// PROJECT:    Ziptide
// FILE:       handler_zip.rs
// PURPOSE:    Pure-Rust ZIP IInArchive handler (Store + Deflate via miniz_oxide)
// LICENSE:    The MIT License

use std::ffi::c_void;
use std::io::{Read, Seek, SeekFrom};

use zip::extra_fields::ExtraField;
use zip::CompressionMethod;
use zip::ZipArchive;

use crate::com_abi::*;
use crate::stream_adapter::ComInStream;
use crate::RustArchiveHandler;

struct ZipTimestamps {
    mtime: Option<(u64, u16)>,
    atime: Option<(u64, u16)>,
    ctime: Option<(u64, u16)>,
    time_type: u32,
}

fn parse_raw_extra_timestamps(extra: &[u8]) -> Option<ZipTimestamps> {
    let mut ntfs_ts: Option<ZipTimestamps> = None;
    let mut ut_ts: Option<ZipTimestamps> = None;
    let mut ux_ts: Option<ZipTimestamps> = None;

    let mut pos = 0usize;
    while pos + 4 <= extra.len() {
        let id = u16::from_le_bytes([extra[pos], extra[pos + 1]]);
        let sz = u16::from_le_bytes([extra[pos + 2], extra[pos + 3]]) as usize;
        pos += 4;
        if pos + sz > extra.len() {
            break;
        }
        let payload = &extra[pos..pos + sz];
        pos += sz;

        match id {
            // NTFS extra field (0x000A): 4-byte reserved + attribute sub-blocks
            0x000A if payload.len() >= 32 => {
                let mut sub = 4usize;
                while sub + 4 <= payload.len() {
                    let tag = u16::from_le_bytes([payload[sub], payload[sub + 1]]);
                    let attr_sz = u16::from_le_bytes([payload[sub + 2], payload[sub + 3]]) as usize;
                    sub += 4;
                    let avail = payload.len() - sub;
                    let take = attr_sz.min(avail);
                    if tag == 0x0001 && take >= 24 {
                        let m = u64::from_le_bytes(payload[sub..sub + 8].try_into().unwrap());
                        let a = u64::from_le_bytes(payload[sub + 8..sub + 16].try_into().unwrap());
                        let c = u64::from_le_bytes(payload[sub + 16..sub + 24].try_into().unwrap());
                        ntfs_ts = Some(ZipTimestamps {
                            mtime: (m != 0).then_some((m, TIME_PREC_100NS)),
                            atime: (a != 0).then_some((a, TIME_PREC_100NS)),
                            ctime: (c != 0).then_some((c, TIME_PREC_100NS)),
                            time_type: FILE_TIME_TYPE_WINDOWS,
                        });
                        break;
                    }
                    sub += take;
                }
            }
            // Extended Timestamp / UT (0x5455): 1-byte flags + present UTC u32 timestamps
            0x5455 if payload.len() >= 5 => {
                let flags = payload[0];
                let mut p = 1usize;
                let mut m = None;
                let mut a = None;
                let mut c = None;
                if (flags & 0x01) != 0 && p + 4 <= payload.len() {
                    let secs = u32::from_le_bytes(payload[p..p + 4].try_into().unwrap()) as i64;
                    m = unix_secs_to_filetime(secs).map(|ft| (ft, TIME_PREC_UNIX));
                    p += 4;
                }
                if (flags & 0x02) != 0 && p + 4 <= payload.len() {
                    let secs = u32::from_le_bytes(payload[p..p + 4].try_into().unwrap()) as i64;
                    a = unix_secs_to_filetime(secs).map(|ft| (ft, TIME_PREC_UNIX));
                    p += 4;
                }
                if (flags & 0x04) != 0 && p + 4 <= payload.len() {
                    let secs = u32::from_le_bytes(payload[p..p + 4].try_into().unwrap()) as i64;
                    c = unix_secs_to_filetime(secs).map(|ft| (ft, TIME_PREC_UNIX));
                }
                if m.is_some() || a.is_some() || c.is_some() {
                    ut_ts = Some(ZipTimestamps {
                        mtime: m,
                        atime: a,
                        ctime: c,
                        time_type: FILE_TIME_TYPE_UNIX,
                    });
                }
            }
            // Legacy Info-ZIP Unix0 (0x000D) / Unix1 (0x5855): atime u32 + mtime u32
            0x000D | 0x5855 if payload.len() >= 8 => {
                let a_secs = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as i64;
                let m_secs = u32::from_le_bytes(payload[4..8].try_into().unwrap()) as i64;
                ux_ts = Some(ZipTimestamps {
                    mtime: unix_secs_to_filetime(m_secs).map(|ft| (ft, TIME_PREC_UNIX)),
                    atime: unix_secs_to_filetime(a_secs).map(|ft| (ft, TIME_PREC_UNIX)),
                    ctime: None,
                    time_type: FILE_TIME_TYPE_UNIX,
                });
            }
            _ => {}
        }
    }

    ntfs_ts.or(ut_ts).or(ux_ts)
}

struct ZipEntryMeta {
    path: String,
    is_dir: bool,
    size: u64,
    pack_size: u64,
    crc32: u32,
    mtime_ft: Option<(u64, u16)>,
    atime_ft: Option<(u64, u16)>,
    ctime_ft: Option<(u64, u16)>,
    time_type: u32,
    method: &'static str,
    posix_attrib: Option<u32>,
    symlink_target: Option<String>,
}

pub struct ZipHandler {
    archive: Option<ZipArchive<ComInStream>>,
    entries: Vec<ZipEntryMeta>,
    archive_offset: u64,
    phy_size: u64,
}

impl ZipHandler {
    pub fn new() -> Self {
        Self {
            archive: None,
            entries: Vec::new(),
            archive_offset: 0,
            phy_size: 0,
        }
    }

    fn has_zip_signature(stream: &mut ComInStream, max_check: Option<u64>) -> bool {
        let Ok(cur) = stream.stream_position() else {
            return false;
        };
        let Ok(total_len) = stream.stream_len_and_restore() else {
            return false;
        };
        if total_len < 22 {
            return false;
        }
        // Check local header / empty EOCD at start first
        let mut head = [0u8; 4];
        if stream.read_exact(&mut head).is_ok() {
            let _ = stream.seek(SeekFrom::Start(cur));
            if head == *b"PK\x03\x04" || head == *b"PK\x05\x06" || head == *b"PK\x07\x08" {
                return true;
            }
        } else {
            let _ = stream.seek(SeekFrom::Start(cur));
            return false;
        }

        // If caller forbids scanning forward (max_check == Some(0)), require signature at start
        if max_check == Some(0) {
            return false;
        }

        // Scan tail (last 64 KiB + 22 bytes) for EOCD signature PK\x05\x06
        let tail_len = total_len.min(65_557) as usize;
        let start = total_len - tail_len as u64;
        if stream.seek(SeekFrom::Start(start)).is_err() {
            let _ = stream.seek(SeekFrom::Start(cur));
            return false;
        }
        let mut tail = vec![0u8; tail_len];
        let ok = stream.read_exact(&mut tail).is_ok();
        let _ = stream.seek(SeekFrom::Start(cur));
        if !ok {
            return false;
        }
        tail.windows(4).any(|w| w == b"PK\x05\x06")
    }
}

impl RustArchiveHandler for ZipHandler {
    fn open(&mut self, mut stream: ComInStream, max_check: Option<u64>) -> HRESULT {
        self.close();

        if !Self::has_zip_signature(&mut stream, max_check) {
            return S_FALSE;
        }

        let total_len = match stream.stream_len_and_restore() {
            Ok(n) => n,
            Err(_) => return S_FALSE,
        };

        let mut za = match ZipArchive::new(stream) {
            Ok(a) => a,
            Err(zip::result::ZipError::UnsupportedArchive(_)) => return ZIPTIDE_E_RUST_UNSUPPORTED,
            Err(_) => return ZIPTIDE_E_RUST_UNSUPPORTED,
        };

        let offset = za.offset();
        if let Some(limit) = max_check {
            if offset > limit {
                return S_FALSE;
            }
        }

        let count = za.len();
        let mut entries = Vec::with_capacity(count);
        let mut min_header_start: u64 = u64::MAX;

        for i in 0..count {
            let meta = {
                let raw = match za.by_index_raw(i) {
                    Ok(f) => f,
                    Err(_) => return ZIPTIDE_E_RUST_UNSUPPORTED,
                };
                if raw.header_start() < min_header_start {
                    min_header_start = raw.header_start();
                }
                if raw.encrypted() {
                    return ZIPTIDE_E_RUST_UNSUPPORTED;
                }
                let method = match raw.compression() {
                    CompressionMethod::Stored => "Store",
                    CompressionMethod::Deflated => "Deflate",
                    _ => return ZIPTIDE_E_RUST_UNSUPPORTED,
                };

                let raw_name = raw.name();
                let is_dir = raw.is_dir();
                let clean_path = if is_dir {
                    raw_name.trim_end_matches(&['/', '\\'][..]).to_string()
                } else {
                    raw_name.to_string()
                };

                // Resolve timestamps matching 7-Zip's ZipHandler.cpp precedence:
                // 1) NTFS 0x000A extra field (100ns UTC FILETIME)
                // 2) Extended Timestamp 0x5455 / Unix extra field (1s UTC)
                // 3) Standard DOS timestamp converted from local time to UTC (2s)
                let mut mtime_ft: Option<(u64, u16)> = None;
                let mut atime_ft: Option<(u64, u16)> = None;
                let mut ctime_ft: Option<(u64, u16)> = None;
                let mut time_type: u32 = FILE_TIME_TYPE_DOS;

                let mut found_ntfs = false;
                let mut found_ut = false;
                for ef in raw.extra_data_fields() {
                    match ef {
                        ExtraField::Ntfs(ntfs) => {
                            found_ntfs = true;
                            time_type = FILE_TIME_TYPE_WINDOWS;
                            if ntfs.mtime() != 0 {
                                mtime_ft = Some((ntfs.mtime(), TIME_PREC_100NS));
                            }
                            if ntfs.atime() != 0 {
                                atime_ft = Some((ntfs.atime(), TIME_PREC_100NS));
                            }
                            if ntfs.ctime() != 0 {
                                ctime_ft = Some((ntfs.ctime(), TIME_PREC_100NS));
                            }
                        }
                        ExtraField::ExtendedTimestamp(ut) if !found_ntfs => {
                            found_ut = true;
                            time_type = FILE_TIME_TYPE_UNIX;
                            if let Some(secs) = ut.mod_time() {
                                if let Some(ft) = unix_secs_to_filetime(secs as i64) {
                                    mtime_ft = Some((ft, TIME_PREC_UNIX));
                                }
                            }
                            if let Some(secs) = ut.ac_time() {
                                if let Some(ft) = unix_secs_to_filetime(secs as i64) {
                                    atime_ft = Some((ft, TIME_PREC_UNIX));
                                }
                            }
                            if let Some(secs) = ut.cr_time() {
                                if let Some(ft) = unix_secs_to_filetime(secs as i64) {
                                    ctime_ft = Some((ft, TIME_PREC_UNIX));
                                }
                            }
                        }
                        _ => {}
                    }
                }

                if !found_ntfs && !found_ut {
                    if let Some(extra_bytes) = raw.extra_data() {
                        if let Some(ts) = parse_raw_extra_timestamps(extra_bytes) {
                            mtime_ft = ts.mtime;
                            atime_ft = ts.atime;
                            ctime_ft = ts.ctime;
                            time_type = ts.time_type;
                        }
                    }
                }

                if mtime_ft.is_none() {
                    mtime_ft = raw
                        .last_modified()
                        .and_then(|dt| {
                            dos_datetime_to_filetime(
                                dt.year(),
                                dt.month(),
                                dt.day(),
                                dt.hour(),
                                dt.minute(),
                                dt.second(),
                            )
                        })
                        .map(|ft| (ft, TIME_PREC_DOS));
                }

                let unix_mode = raw.unix_mode();
                let is_symlink = unix_mode
                    .map(|m| (m & 0o170000) == 0o120000)
                    .unwrap_or(false);

                (
                    ZipEntryMeta {
                        path: clean_path,
                        is_dir,
                        size: raw.size(),
                        pack_size: raw.compressed_size(),
                        crc32: raw.crc32(),
                        mtime_ft,
                        atime_ft,
                        ctime_ft,
                        time_type,
                        method,
                        posix_attrib: unix_mode,
                        symlink_target: None,
                    },
                    is_symlink,
                )
            };

            let (mut entry_meta, is_symlink) = meta;
            if is_symlink && entry_meta.size <= 4096 {
                if let Ok(mut f) = za.by_index(i) {
                    let mut target_bytes = Vec::with_capacity(entry_meta.size as usize);
                    if f.read_to_end(&mut target_bytes).is_ok() {
                        entry_meta.symlink_target =
                            Some(String::from_utf8_lossy(&target_bytes).into_owned());
                    }
                }
            }

            entries.push(entry_meta);
        }

        let effective_offset = if offset > 0 {
            offset
        } else if min_header_start != u64::MAX {
            min_header_start
        } else {
            0
        };

        self.archive_offset = effective_offset;
        self.phy_size = total_len.saturating_sub(effective_offset);
        self.entries = entries;
        self.archive = Some(za);
        S_OK
    }

    fn close(&mut self) {
        self.archive = None;
        self.entries.clear();
        self.archive_offset = 0;
        self.phy_size = 0;
    }

    fn num_items(&self) -> u32 {
        self.entries.len() as u32
    }

    unsafe fn get_property(&self, index: u32, prop_id: PROPID, value: *mut PROPVARIANT) -> HRESULT {
        prop_clear(value);
        let Some(entry) = self.entries.get(index as usize) else {
            return E_INVALIDARG;
        };
        match prop_id {
            KPID_PATH => prop_set_bstr(value, &entry.path),
            KPID_IS_DIR => prop_set_bool(value, entry.is_dir),
            KPID_SIZE => prop_set_u64(value, entry.size),
            KPID_PACK_SIZE => prop_set_u64(value, entry.pack_size),
            KPID_CRC => prop_set_u32(value, entry.crc32),
            KPID_ENCRYPTED => prop_set_bool(value, false),
            KPID_METHOD => prop_set_bstr(value, entry.method),
            KPID_MTIME => {
                if let Some((ft, prec)) = entry.mtime_ft {
                    prop_set_filetime(value, ft, prec)
                } else {
                    S_OK
                }
            }
            KPID_ATIME => {
                if let Some((ft, prec)) = entry.atime_ft {
                    prop_set_filetime(value, ft, prec)
                } else {
                    S_OK
                }
            }
            KPID_CTIME => {
                if let Some((ft, prec)) = entry.ctime_ft {
                    prop_set_filetime(value, ft, prec)
                } else {
                    S_OK
                }
            }
            KPID_TIME_TYPE => prop_set_u32(value, entry.time_type),
            KPID_ATTRIB => {
                let win_attr: u32 = if entry.is_dir { 0x10 } else { 0x20 };
                prop_set_u32(value, win_attr)
            }
            KPID_POSIX_ATTRIB => {
                if let Some(m) = entry.posix_attrib {
                    prop_set_u32(value, m)
                } else {
                    S_OK
                }
            }
            KPID_SYM_LINK => {
                if let Some(ref target) = entry.symlink_target {
                    prop_set_bstr(value, target)
                } else {
                    S_OK
                }
            }
            _ => S_OK,
        }
    }

    unsafe fn get_archive_property(&self, prop_id: PROPID, value: *mut PROPVARIANT) -> HRESULT {
        prop_clear(value);
        match prop_id {
            KPID_OFFSET => {
                if self.archive_offset > 0 {
                    prop_set_u64(value, self.archive_offset)
                } else {
                    S_OK
                }
            }
            KPID_PHY_SIZE => prop_set_u64(value, self.phy_size),
            _ => S_OK,
        }
    }

    fn item_properties(&self) -> &'static [(PROPID, VARTYPE)] {
        &[
            (KPID_PATH, VT_BSTR),
            (KPID_IS_DIR, VT_BOOL),
            (KPID_SIZE, VT_UI8),
            (KPID_PACK_SIZE, VT_UI8),
            (KPID_MTIME, VT_FILETIME),
            (KPID_CTIME, VT_FILETIME),
            (KPID_ATIME, VT_FILETIME),
            (KPID_ATTRIB, VT_UI4),
            (KPID_CRC, VT_UI4),
            (KPID_ENCRYPTED, VT_BOOL),
            (KPID_METHOD, VT_BSTR),
        ]
    }

    fn archive_properties(&self) -> &'static [(PROPID, VARTYPE)] {
        &[(KPID_OFFSET, VT_UI8), (KPID_PHY_SIZE, VT_UI8)]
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
        let Some(ref mut za) = self.archive else {
            return E_FAIL;
        };

        let all = num_items == u32::MAX;
        let count = if all {
            self.entries.len()
        } else {
            if num_items > 0 && indices.is_null() {
                return E_INVALIDARG;
            }
            num_items as usize
        };

        let cb_vtbl = *(callback as *const *const IArchiveExtractCallbackVtbl);

        let mut total_size: u64 = 0;
        for i in 0..count {
            let idx = if all { i as u32 } else { *indices.add(i) };
            if let Some(meta) = self.entries.get(idx as usize) {
                total_size = total_size.saturating_add(meta.size);
            }
        }
        let hr = ((*cb_vtbl).base.SetTotal)(callback, total_size);
        if hr < 0 {
            return hr;
        }

        let ask_mode = if test_mode {
            ASK_MODE_TEST
        } else {
            ASK_MODE_EXTRACT
        };
        let mut completed: u64 = 0;
        let mut buf = vec![0u8; 64 * 1024];

        for i in 0..count {
            let idx = if all { i as u32 } else { *indices.add(i) };
            let Some(meta) = self.entries.get(idx as usize) else {
                return E_INVALIDARG;
            };
            let is_dir = meta.is_dir;

            let mut out_stream: *mut c_void = std::ptr::null_mut();
            let hr = ((*cb_vtbl).GetStream)(callback, idx, &mut out_stream, ask_mode);
            if hr < 0 {
                if !out_stream.is_null() {
                    com_release(out_stream);
                }
                return hr;
            }

            if !test_mode && out_stream.is_null() && !is_dir {
                continue;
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

            if !is_dir {
                match za.by_index(idx as usize) {
                    Ok(mut file) => {
                        let mut hasher = crc32fast::Hasher::new();
                        let expected_crc = file.crc32();
                        loop {
                            match file.read(&mut buf) {
                                Ok(0) => break,
                                Ok(n) => {
                                    hasher.update(&buf[..n]);
                                    if !test_mode && !out_stream.is_null() {
                                        let whr = write_all_to_out_stream(out_stream, &buf[..n]);
                                        if whr < 0 {
                                            fatal_hr = Some(whr);
                                            break;
                                        }
                                    }
                                    completed = completed.saturating_add(n as u64);
                                    let phr = ((*cb_vtbl).base.SetCompleted)(callback, &completed);
                                    if phr < 0 {
                                        fatal_hr = Some(phr);
                                        break;
                                    }
                                }
                                Err(e) => {
                                    if e.kind() == std::io::ErrorKind::UnexpectedEof {
                                        op_res = OP_RES_UNEXPECTED_END;
                                    } else {
                                        op_res = OP_RES_DATA_ERROR;
                                    }
                                    break;
                                }
                            }
                        }
                        if fatal_hr.is_none() && op_res == OP_RES_OK && hasher.finalize() != expected_crc {
                            op_res = OP_RES_CRC_ERROR;
                        }
                    }
                    Err(zip::result::ZipError::UnsupportedArchive(_)) => {
                        op_res = OP_RES_UNSUPPORTED_METHOD;
                    }
                    Err(_) => {
                        op_res = OP_RES_DATA_ERROR;
                    }
                }
            }

            if !out_stream.is_null() {
                com_release(out_stream);
            }

            if let Some(err_hr) = fatal_hr {
                return err_hr;
            }

            let hr = ((*cb_vtbl).SetOperationResult)(callback, op_res);
            if hr < 0 {
                return hr;
            }
        }

        S_OK
    }
}
