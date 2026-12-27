// PROJECT:    Ziptide
// FILE:       handler_tar.rs
// PURPOSE:    Pure-Rust TAR IInArchive handler (USTAR / PAX / GNU longname)
// LICENSE:    The MIT License

use std::ffi::c_void;
use std::io::{Read, Seek, SeekFrom};

use tar::{Archive, EntryType};

use crate::com_abi::*;
use crate::stream_adapter::ComInStream;
use crate::RustArchiveHandler;

struct TarEntryMeta {
    path: String,
    is_dir: bool,
    size: u64,
    data_offset: u64,
    mtime_ft: Option<u64>,
    posix_attrib: u32,
    symlink_target: Option<String>,
    hardlink_target: Option<String>,
}

pub struct TarHandler {
    stream: Option<ComInStream>,
    entries: Vec<TarEntryMeta>,
    phy_size: u64,
}

impl TarHandler {
    pub fn new() -> Self {
        Self {
            stream: None,
            entries: Vec::new(),
            phy_size: 0,
        }
    }

    fn verify_first_header_checksum(block: &[u8; 512]) -> bool {
        // Reject all-zero first block
        if block.iter().all(|&b| b == 0) {
            return false;
        }
        // Parse octal checksum field at bytes 148..156
        let chk_field = &block[148..156];
        let mut stored: u32 = 0;
        let mut saw_digit = false;
        for &b in chk_field {
            if b == 0 || b == b' ' {
                if saw_digit {
                    break;
                }
                continue;
            }
            if (b'0'..=b'7').contains(&b) {
                saw_digit = true;
                stored = stored.wrapping_mul(8).wrapping_add((b - b'0') as u32);
            } else {
                return false;
            }
        }
        if !saw_digit {
            return false;
        }

        let mut unsigned_sum: u32 = 0;
        let mut signed_sum: i32 = 0;
        for (idx, &b) in block.iter().enumerate() {
            let val = if (148..156).contains(&idx) { b' ' } else { b };
            unsigned_sum += val as u32;
            signed_sum += (val as i8) as i32;
        }
        stored == unsigned_sum || (signed_sum >= 0 && stored == signed_sum as u32)
    }
}

impl RustArchiveHandler for TarHandler {
    fn open(&mut self, mut stream: ComInStream, _max_check: Option<u64>) -> HRESULT {
        self.close();

        let total_len = match stream.stream_len_and_restore() {
            Ok(n) if n >= 512 => n,
            _ => return S_FALSE,
        };
        if stream.seek(SeekFrom::Start(0)).is_err() {
            return S_FALSE;
        }
        let mut first_block = [0u8; 512];
        if stream.read_exact(&mut first_block).is_err() {
            return S_FALSE;
        }
        if !Self::verify_first_header_checksum(&first_block) {
            return S_FALSE;
        }
        if stream.seek(SeekFrom::Start(0)).is_err() {
            return S_FALSE;
        }

        let stream_for_extract = stream.clone_ref();
        let mut tar_arc = Archive::new(stream);
        tar_arc.set_ignore_zeros(false);

        let iter = match tar_arc.entries() {
            Ok(it) => it,
            Err(_) => return S_FALSE,
        };

        let mut entries = Vec::new();
        for entry_res in iter {
            let entry = match entry_res {
                Ok(e) => e,
                Err(_) => return ZIPTIDE_E_RUST_UNSUPPORTED,
            };

            let etype = entry.header().entry_type();
            if matches!(etype, EntryType::GNUSparse) {
                return ZIPTIDE_E_RUST_UNSUPPORTED;
            }
            // Skip internal metadata pseudo-entries if any surfaced
            if matches!(
                etype,
                EntryType::XHeader
                    | EntryType::XGlobalHeader
                    | EntryType::GNULongName
                    | EntryType::GNULongLink
            ) {
                continue;
            }

            let path_str = match entry.path_bytes() {
                bytes => String::from_utf8_lossy(&bytes).into_owned(),
            };
            let is_dir = matches!(etype, EntryType::Directory);
            let clean_path = if is_dir {
                path_str.trim_end_matches(&['/', '\\'][..]).to_string()
            } else {
                path_str
            };

            let mut symlink_target = None;
            let mut hardlink_target = None;
            if matches!(etype, EntryType::Symlink) {
                if let Some(link) = entry.link_name_bytes() {
                    symlink_target = Some(String::from_utf8_lossy(&link).into_owned());
                } else {
                    symlink_target = Some(String::new());
                }
            } else if matches!(etype, EntryType::Link) {
                if let Some(link) = entry.link_name_bytes() {
                    hardlink_target = Some(String::from_utf8_lossy(&link).into_owned());
                } else {
                    hardlink_target = Some(String::new());
                }
            }

            let raw_mode = entry.header().mode().unwrap_or(0o644) & 0o7777;
            let type_bits: u32 = match etype {
                EntryType::Directory => 0o040000,
                EntryType::Symlink => 0o120000,
                EntryType::Char => 0o020000,
                EntryType::Block => 0o060000,
                EntryType::Fifo => 0o010000,
                _ => 0o100000,
            };
            let posix_attrib = type_bits | raw_mode;

            let mtime_ft = entry
                .header()
                .mtime()
                .ok()
                .and_then(|sec| unix_secs_to_filetime(sec as i64));

            let size = if is_dir || symlink_target.is_some() || hardlink_target.is_some() {
                0
            } else {
                entry.size()
            };
            let data_offset = entry.raw_file_position();

            entries.push(TarEntryMeta {
                path: clean_path,
                is_dir,
                size,
                data_offset,
                mtime_ft,
                posix_attrib,
                symlink_target,
                hardlink_target,
            });
        }

        if entries.is_empty() {
            return S_FALSE;
        }

        self.stream = Some(stream_for_extract);
        self.entries = entries;
        self.phy_size = total_len;
        S_OK
    }

    fn close(&mut self) {
        self.stream = None;
        self.entries.clear();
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
            KPID_SIZE | KPID_PACK_SIZE => prop_set_u64(value, entry.size),
            KPID_MTIME => {
                if let Some(ft) = entry.mtime_ft {
                    prop_set_filetime(value, ft, 1) // Unix 1-second precision
                } else {
                    S_OK
                }
            }
            KPID_POSIX_ATTRIB => prop_set_u32(value, entry.posix_attrib),
            KPID_ATTRIB => {
                let win_attr: u32 = if entry.is_dir { 0x10 } else { 0x20 };
                prop_set_u32(value, win_attr)
            }
            KPID_SYM_LINK => {
                if let Some(ref target) = entry.symlink_target {
                    prop_set_bstr(value, target)
                } else {
                    S_OK
                }
            }
            KPID_HARD_LINK => {
                if let Some(ref target) = entry.hardlink_target {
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
            (KPID_POSIX_ATTRIB, VT_UI4),
            (KPID_SYM_LINK, VT_BSTR),
            (KPID_HARD_LINK, VT_BSTR),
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
            let is_data_file =
                !meta.is_dir && meta.symlink_target.is_none() && meta.hardlink_target.is_none();

            let mut out_stream: *mut c_void = std::ptr::null_mut();
            let hr = ((*cb_vtbl).GetStream)(callback, idx, &mut out_stream, ask_mode);
            if hr < 0 {
                if !out_stream.is_null() {
                    com_release(out_stream);
                }
                return hr;
            }

            if !test_mode && out_stream.is_null() && is_data_file {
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

            if is_data_file && meta.size > 0 {
                if stream.seek(SeekFrom::Start(meta.data_offset)).is_err() {
                    op_res = OP_RES_DATA_ERROR;
                } else {
                    let mut remaining = meta.size;
                    while remaining > 0 {
                        let to_read = remaining.min(buf.len() as u64) as usize;
                        match stream.read(&mut buf[..to_read]) {
                            Ok(0) => {
                                op_res = OP_RES_UNEXPECTED_END;
                                break;
                            }
                            Ok(n) => {
                                remaining -= n as u64;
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
                            Err(_) => {
                                op_res = OP_RES_DATA_ERROR;
                                break;
                            }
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
            let hr = ((*cb_vtbl).SetOperationResult)(callback, op_res);
            if hr < 0 {
                return hr;
            }
        }

        S_OK
    }
}
