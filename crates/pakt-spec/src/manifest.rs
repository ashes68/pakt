//! Manifest minimal sections (M0 v0.4 §2.6): META, FILES, EXTENTS.

use alloc::vec::Vec;

use crate::consts::{SectionId, PAD_UNITS};
use crate::error::{ErrorCode, PaktError};
use crate::varint;

const META_FIXED_LEN: usize = 39; // 16 uuid + 8 created + 1 gen_len + 2 tier + 4 pad + 4 maxmem + 2 cover + 1 dedupe + 1 name_policy
const MAX_GENERATOR_LEN: usize = 255;
const MAX_PATH_LEN: usize = 4096;
const FILE_FLAG_HASHED: u8 = 0x01;
const FILE_ENTRY_FIXED_LEN: usize = 1 + 2 + 8 + 8 + 1; // kind + mode + mtime + size + flags

fn format_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Format, msg)
}

fn canon_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Canon, msg)
}

fn arg_err(msg: &'static str) -> PaktError {
    PaktError::new(ErrorCode::Arg, msg)
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], PaktError> {
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| PaktError::new(ErrorCode::Truncated, "manifest section truncated"))?;
        if end > self.data.len() {
            return Err(PaktError::new(
                ErrorCode::Truncated,
                "manifest section truncated",
            ));
        }
        let bytes = &self.data[self.pos..end];
        self.pos = end;
        Ok(bytes)
    }

    fn u8(&mut self) -> Result<u8, PaktError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, PaktError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, PaktError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> Result<u64, PaktError> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn i64(&mut self) -> Result<i64, PaktError> {
        let b = self.take(8)?;
        Ok(i64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn varint(&mut self) -> Result<u64, PaktError> {
        let (value, used) = varint::decode(&self.data[self.pos..])?;
        self.pos += used;
        Ok(value)
    }
}

fn put_u16(out: &mut [u8], pos: &mut usize, value: u16) {
    out[*pos..*pos + 2].copy_from_slice(&value.to_le_bytes());
    *pos += 2;
}

fn put_u32(out: &mut [u8], pos: &mut usize, value: u32) {
    out[*pos..*pos + 4].copy_from_slice(&value.to_le_bytes());
    *pos += 4;
}

fn put_u64(out: &mut [u8], pos: &mut usize, value: u64) {
    out[*pos..*pos + 8].copy_from_slice(&value.to_le_bytes());
    *pos += 8;
}

fn put_i64(out: &mut [u8], pos: &mut usize, value: i64) {
    out[*pos..*pos + 8].copy_from_slice(&value.to_le_bytes());
    *pos += 8;
}

fn put_bytes(out: &mut [u8], pos: &mut usize, bytes: &[u8]) {
    out[*pos..*pos + bytes.len()].copy_from_slice(bytes);
    *pos += bytes.len();
}

fn put_varint(out: &mut [u8], pos: &mut usize, value: u64) -> Result<(), PaktError> {
    let used = varint::encode(value, &mut out[*pos..])?;
    *pos += used;
    Ok(())
}

// ---- META ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Meta<'a> {
    pub archive_uuid: [u8; 16],
    pub created_ns: i64,
    pub generator: &'a str,
    pub tier_id: u16,
    pub pad_unit: u32,
    pub max_decoder_mem_kib: u32,
    pub cover_ratio_bp: u16,
    pub dedupe_id: u8,
    pub name_policy: u8,
}

impl Meta<'_> {
    fn validate(&self) -> Result<(), PaktError> {
        if self.generator.len() > MAX_GENERATOR_LEN {
            return Err(format_err("generator too long"));
        }
        if self.tier_id > 3 {
            return Err(format_err("tier_id out of range"));
        }
        if !PAD_UNITS.contains(&self.pad_unit) {
            return Err(format_err("pad_unit not allowed"));
        }
        if self.max_decoder_mem_kib == 0 {
            return Err(format_err("max_decoder_mem_kib must be non-zero"));
        }
        if self.cover_ratio_bp > 2000 {
            return Err(format_err("cover_ratio_bp out of range"));
        }
        if self.dedupe_id > 1 {
            return Err(format_err("dedupe_id must be 0 or 1"));
        }
        if self.name_policy > 1 {
            return Err(format_err("name_policy must be 0 or 1"));
        }
        Ok(())
    }

    pub const fn encoded_body_len(&self) -> usize {
        META_FIXED_LEN + self.generator.len()
    }
}

pub fn encode_meta(meta: &Meta<'_>, out: &mut [u8]) -> Result<usize, PaktError> {
    meta.validate()?;
    let needed = meta.encoded_body_len();
    if out.len() < needed {
        return Err(arg_err("meta output buffer too small"));
    }
    let mut pos = 0;
    put_bytes(out, &mut pos, &meta.archive_uuid);
    put_i64(out, &mut pos, meta.created_ns);
    out[pos] = meta.generator.len() as u8;
    pos += 1;
    put_bytes(out, &mut pos, meta.generator.as_bytes());
    put_u16(out, &mut pos, meta.tier_id);
    put_u32(out, &mut pos, meta.pad_unit);
    put_u32(out, &mut pos, meta.max_decoder_mem_kib);
    put_u16(out, &mut pos, meta.cover_ratio_bp);
    out[pos] = meta.dedupe_id;
    pos += 1;
    out[pos] = meta.name_policy;
    pos += 1;
    Ok(pos)
}

pub fn decode_meta(input: &[u8]) -> Result<(Meta<'_>, usize), PaktError> {
    let mut r = Reader::new(input);
    let uuid = r.take(16)?;
    let archive_uuid: [u8; 16] = [
        uuid[0], uuid[1], uuid[2], uuid[3], uuid[4], uuid[5], uuid[6], uuid[7], uuid[8], uuid[9],
        uuid[10], uuid[11], uuid[12], uuid[13], uuid[14], uuid[15],
    ];
    let created_ns = r.i64()?;
    let gen_len = r.u8()? as usize;
    let generator = r.take(gen_len)?;
    let generator =
        core::str::from_utf8(generator).map_err(|_| format_err("generator not UTF-8"))?;
    let tier_id = r.u16()?;
    let pad_unit = r.u32()?;
    let max_decoder_mem_kib = r.u32()?;
    let cover_ratio_bp = r.u16()?;
    let dedupe_id = r.u8()?;
    let name_policy = r.u8()?;
    let meta = Meta {
        archive_uuid,
        created_ns,
        generator,
        tier_id,
        pad_unit,
        max_decoder_mem_kib,
        cover_ratio_bp,
        dedupe_id,
        name_policy,
    };
    meta.validate()?;
    Ok((meta, r.pos))
}

// ---- FILES ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileEntry<'a> {
    pub kind: u8,
    pub path: &'a str,
    pub mode: u16,
    pub mtime_ns: i64,
    pub size: u64,
    pub flags: u8,
    pub content_hash: Option<&'a [u8; 32]>,
}

impl FileEntry<'_> {
    fn validate(&self) -> Result<(), PaktError> {
        if self.kind != 1 && self.kind != 2 {
            return Err(format_err("file kind must be 1 or 2"));
        }
        let path = self.path.as_bytes();
        if path.is_empty() || path.len() > MAX_PATH_LEN {
            return Err(format_err("file path length out of range"));
        }
        if path[0] == b'/' || path[path.len() - 1] == b'/' {
            return Err(format_err("file path must not have leading/trailing slash"));
        }
        if self.flags & !FILE_FLAG_HASHED != 0 {
            return Err(format_err("unknown file flags"));
        }
        let hashed = self.flags & FILE_FLAG_HASHED != 0;
        if hashed != self.content_hash.is_some() {
            return Err(format_err("file hash flag/content mismatch"));
        }
        Ok(())
    }

    const fn encoded_len(&self) -> usize {
        FILE_ENTRY_FIXED_LEN
            + varint::encoded_len(self.path.len() as u64)
            + self.path.len()
            + if self.content_hash.is_some() { 32 } else { 0 }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct FilesView<'a> {
    pub count: u64,
    data: &'a [u8],
}

impl<'a> FilesView<'a> {
    pub fn iter(&self) -> FilesIter<'a> {
        FilesIter {
            remaining: self.count,
            rest: self.data,
            prev_path: None,
        }
    }
}

pub struct FilesIter<'a> {
    remaining: u64,
    rest: &'a [u8],
    prev_path: Option<&'a [u8]>,
}

impl<'a> Iterator for FilesIter<'a> {
    type Item = Result<FileEntry<'a>, PaktError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let mut r = Reader::new(self.rest);
        let entry = match parse_file_entry(&mut r) {
            Ok(entry) => entry,
            Err(err) => {
                self.remaining = 0;
                return Some(Err(err));
            }
        };
        let path = entry.path.as_bytes();
        if let Some(prev) = self.prev_path {
            if prev >= path {
                self.remaining = 0;
                return Some(Err(canon_err("file entries not strictly sorted by path")));
            }
        }
        self.prev_path = Some(path);
        self.rest = &self.rest[r.pos..];
        self.remaining -= 1;
        Some(Ok(entry))
    }
}

fn parse_file_entry<'a>(r: &mut Reader<'a>) -> Result<FileEntry<'a>, PaktError> {
    let kind = r.u8()?;
    let path_len = usize::try_from(r.varint()?).map_err(|_| format_err("path_len overflow"))?;
    let path = r.take(path_len)?;
    let path = core::str::from_utf8(path).map_err(|_| format_err("file path not UTF-8"))?;
    let mode = r.u16()?;
    let mtime_ns = r.i64()?;
    let size = r.u64()?;
    let flags = r.u8()?;
    let content_hash = if flags & FILE_FLAG_HASHED != 0 {
        let hash: &'a [u8; 32] = r
            .take(32)?
            .try_into()
            .map_err(|_| format_err("content hash must be 32 bytes"))?;
        Some(hash)
    } else {
        None
    };
    let entry = FileEntry {
        kind,
        path,
        mode,
        mtime_ns,
        size,
        flags,
        content_hash,
    };
    entry.validate()?;
    Ok(entry)
}

fn files_body_len(entries: &[FileEntry<'_>]) -> Result<usize, PaktError> {
    let mut len = varint::encoded_len(entries.len() as u64);
    for entry in entries {
        entry.validate()?;
        len += entry.encoded_len();
    }
    Ok(len)
}

pub fn encode_files(entries: &[FileEntry<'_>], out: &mut [u8]) -> Result<usize, PaktError> {
    let needed = files_body_len(entries)?;
    if out.len() < needed {
        return Err(arg_err("files output buffer too small"));
    }
    let mut pos = 0;
    put_varint(out, &mut pos, entries.len() as u64)?;
    let mut prev: Option<&[u8]> = None;
    for entry in entries {
        let path = entry.path.as_bytes();
        if let Some(p) = prev {
            if p >= path {
                return Err(canon_err("file entries not strictly sorted by path"));
            }
        }
        prev = Some(path);
        out[pos] = entry.kind;
        pos += 1;
        put_varint(out, &mut pos, path.len() as u64)?;
        put_bytes(out, &mut pos, path);
        put_u16(out, &mut pos, entry.mode);
        put_i64(out, &mut pos, entry.mtime_ns);
        put_u64(out, &mut pos, entry.size);
        out[pos] = entry.flags;
        pos += 1;
        if let Some(hash) = entry.content_hash {
            put_bytes(out, &mut pos, hash);
        }
    }
    Ok(pos)
}

pub fn decode_files(input: &[u8]) -> Result<(FilesView<'_>, usize), PaktError> {
    let mut r = Reader::new(input);
    let count = r.varint()?;
    let body_start = r.pos;
    let mut prev: Option<&[u8]> = None;
    for _ in 0..count {
        let entry = parse_file_entry(&mut r)?;
        let path = entry.path.as_bytes();
        if let Some(p) = prev {
            if p >= path {
                return Err(canon_err("file entries not strictly sorted by path"));
            }
        }
        prev = Some(path);
    }
    let view = FilesView {
        count,
        data: &input[body_start..r.pos],
    };
    Ok((view, r.pos))
}

// ---- EXTENTS ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Extent {
    pub entry_index: u64,
    pub brick_index: u64,
    pub raw_offset: u64,
    pub length: u64,
}

fn validate_extent(extent: &Extent) -> Result<(), PaktError> {
    if extent.length == 0 {
        return Err(format_err("extent length must be non-zero"));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy)]
pub struct ExtentsView<'a> {
    pub count: u64,
    data: &'a [u8],
}

impl<'a> ExtentsView<'a> {
    pub fn iter(&self) -> ExtentsIter<'a> {
        ExtentsIter {
            remaining: self.count,
            rest: self.data,
            prev: None,
        }
    }
}

pub struct ExtentsIter<'a> {
    remaining: u64,
    rest: &'a [u8],
    prev: Option<(u64, u64, u64)>,
}

/// Canonical EXTENTS order: grouped by entry, then brick, then raw offset.
/// A file split across frames/bricks necessarily resets `raw_offset` to 0 in
/// its next brick, so brick_index is part of the strict ordering key.
fn extent_order_key(extent: &Extent) -> (u64, u64, u64) {
    (extent.entry_index, extent.brick_index, extent.raw_offset)
}

impl Iterator for ExtentsIter<'_> {
    type Item = Result<Extent, PaktError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let mut r = Reader::new(self.rest);
        let extent = match parse_extent(&mut r) {
            Ok(extent) => extent,
            Err(err) => {
                self.remaining = 0;
                return Some(Err(err));
            }
        };
        let key = extent_order_key(&extent);
        if let Some(prev) = self.prev {
            if prev >= key {
                self.remaining = 0;
                return Some(Err(canon_err("extents not strictly sorted")));
            }
        }
        self.prev = Some(key);
        self.rest = &self.rest[r.pos..];
        self.remaining -= 1;
        Some(Ok(extent))
    }
}

fn parse_extent(r: &mut Reader<'_>) -> Result<Extent, PaktError> {
    let extent = Extent {
        entry_index: r.varint()?,
        brick_index: r.varint()?,
        raw_offset: r.varint()?,
        length: r.varint()?,
    };
    validate_extent(&extent)?;
    Ok(extent)
}

fn extents_body_len(extents: &[Extent]) -> Result<usize, PaktError> {
    let mut len = varint::encoded_len(extents.len() as u64);
    for extent in extents {
        validate_extent(extent)?;
        len += varint::encoded_len(extent.entry_index)
            + varint::encoded_len(extent.brick_index)
            + varint::encoded_len(extent.raw_offset)
            + varint::encoded_len(extent.length);
    }
    Ok(len)
}

pub fn encode_extents(extents: &[Extent], out: &mut [u8]) -> Result<usize, PaktError> {
    let needed = extents_body_len(extents)?;
    if out.len() < needed {
        return Err(arg_err("extents output buffer too small"));
    }
    let mut pos = 0;
    put_varint(out, &mut pos, extents.len() as u64)?;
    let mut prev: Option<(u64, u64, u64)> = None;
    for extent in extents {
        let key = extent_order_key(extent);
        if let Some(prev) = prev {
            if prev >= key {
                return Err(canon_err("extents not strictly sorted"));
            }
        }
        prev = Some(key);
        put_varint(out, &mut pos, extent.entry_index)?;
        put_varint(out, &mut pos, extent.brick_index)?;
        put_varint(out, &mut pos, extent.raw_offset)?;
        put_varint(out, &mut pos, extent.length)?;
    }
    Ok(pos)
}

pub fn decode_extents(input: &[u8]) -> Result<(ExtentsView<'_>, usize), PaktError> {
    let mut r = Reader::new(input);
    let count = r.varint()?;
    let body_start = r.pos;
    let mut prev: Option<(u64, u64, u64)> = None;
    for _ in 0..count {
        let extent = parse_extent(&mut r)?;
        let key = extent_order_key(&extent);
        if let Some(prev) = prev {
            if prev >= key {
                return Err(canon_err("extents not strictly sorted"));
            }
        }
        prev = Some(key);
    }
    let view = ExtentsView {
        count,
        data: &input[body_start..r.pos],
    };
    Ok((view, r.pos))
}

// ---- SOLID ----

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SolidGroup {
    pub members: Vec<u64>,
    pub first_brick: u64,
    pub brick_count: u64,
}

fn validate_solid_group_shape(group: &SolidGroup) -> Result<(), PaktError> {
    if group.members.is_empty() {
        return Err(format_err("SOLID member_count must be at least 1"));
    }
    if group.brick_count == 0 {
        return Err(format_err("SOLID brick_count must be at least 1"));
    }
    let mut prev: Option<u64> = None;
    for &member in &group.members {
        if let Some(p) = prev {
            if p >= member {
                return Err(canon_err("SOLID members must be strictly ascending"));
            }
        }
        prev = Some(member);
    }
    Ok(())
}

fn solid_body_len(groups: &[SolidGroup]) -> Result<usize, PaktError> {
    let mut len = varint::encoded_len(groups.len() as u64);
    for group in groups {
        validate_solid_group_shape(group)?;
        len += varint::encoded_len(group.members.len() as u64);
        for &member in &group.members {
            len += varint::encoded_len(member);
        }
        len += varint::encoded_len(group.first_brick) + varint::encoded_len(group.brick_count);
    }
    Ok(len)
}

pub fn encode_solid(groups: &[SolidGroup], out: &mut [u8]) -> Result<usize, PaktError> {
    let needed = solid_body_len(groups)?;
    if out.len() < needed {
        return Err(arg_err("solid output buffer too small"));
    }
    let mut pos = 0;
    put_varint(out, &mut pos, groups.len() as u64)?;
    for group in groups {
        put_varint(out, &mut pos, group.members.len() as u64)?;
        for &member in &group.members {
            put_varint(out, &mut pos, member)?;
        }
        put_varint(out, &mut pos, group.first_brick)?;
        put_varint(out, &mut pos, group.brick_count)?;
    }
    Ok(pos)
}

pub fn decode_solid(input: &[u8]) -> Result<(Vec<SolidGroup>, usize), PaktError> {
    let mut r = Reader::new(input);
    let count = r.varint()?;
    let mut groups = Vec::new();
    let mut prev_first_brick: Option<u64> = None;
    for _ in 0..count {
        let member_count =
            usize::try_from(r.varint()?).map_err(|_| format_err("SOLID member_count overflow"))?;
        if member_count == 0 {
            return Err(format_err("SOLID member_count must be at least 1"));
        }
        let mut members = Vec::new();
        let mut prev: Option<u64> = None;
        for _ in 0..member_count {
            let member = r.varint()?;
            if let Some(p) = prev {
                if p >= member {
                    return Err(canon_err("SOLID members must be strictly ascending"));
                }
            }
            prev = Some(member);
            members.push(member);
        }
        let first_brick = r.varint()?;
        let brick_count = r.varint()?;
        if brick_count == 0 {
            return Err(format_err("SOLID brick_count must be at least 1"));
        }
        if let Some(prev) = prev_first_brick {
            if prev >= first_brick {
                return Err(canon_err(
                    "SOLID groups must be strictly sorted by first_brick",
                ));
            }
        }
        prev_first_brick = Some(first_brick);
        groups.push(SolidGroup {
            members,
            first_brick,
            brick_count,
        });
    }
    Ok((groups, r.pos))
}

// ---- DICTS ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DictEntry {
    pub codec_id: u8,
    pub brick_index: u64,
}

fn validate_dict_entry_shape(entry: &DictEntry) -> Result<(), PaktError> {
    if !matches!(entry.codec_id, 0x01 | 0x02 | 0x10) {
        return Err(format_err("DICTS codec_id must be 0x01, 0x02 or 0x10"));
    }
    Ok(())
}

fn dicts_body_len(entries: &[DictEntry]) -> Result<usize, PaktError> {
    let mut len = varint::encoded_len(entries.len() as u64);
    for (i, entry) in entries.iter().enumerate() {
        validate_dict_entry_shape(entry)?;
        if entries[..i]
            .iter()
            .any(|e| e.brick_index == entry.brick_index)
        {
            return Err(format_err("DICTS brick_index must be distinct"));
        }
        len += 1 + varint::encoded_len(entry.brick_index);
    }
    Ok(len)
}

pub fn encode_dicts(entries: &[DictEntry], out: &mut [u8]) -> Result<usize, PaktError> {
    let needed = dicts_body_len(entries)?;
    if out.len() < needed {
        return Err(arg_err("dicts output buffer too small"));
    }
    let mut pos = 0;
    put_varint(out, &mut pos, entries.len() as u64)?;
    for entry in entries {
        out[pos] = entry.codec_id;
        pos += 1;
        put_varint(out, &mut pos, entry.brick_index)?;
    }
    Ok(pos)
}

pub fn decode_dicts(input: &[u8]) -> Result<(Vec<DictEntry>, usize), PaktError> {
    let mut r = Reader::new(input);
    let count = r.varint()?;
    let mut entries: Vec<DictEntry> = Vec::new();
    for _ in 0..count {
        let codec_id = r.u8()?;
        let brick_index = r.varint()?;
        let entry = DictEntry {
            codec_id,
            brick_index,
        };
        validate_dict_entry_shape(&entry)?;
        if entries.iter().any(|e| e.brick_index == brick_index) {
            return Err(format_err("DICTS brick_index must be distinct"));
        }
        entries.push(entry);
    }
    Ok((entries, r.pos))
}

// ---- Minimal manifest (META + FILES + EXTENTS) ----

#[derive(Debug, Clone)]
pub struct ManifestView<'a> {
    pub meta: Meta<'a>,
    pub files: FilesView<'a>,
    pub extents: ExtentsView<'a>,
    pub solid_groups: Vec<SolidGroup>,
    pub dicts: Vec<DictEntry>,
}

fn section_overhead(body_len: usize) -> usize {
    1 + varint::encoded_len(body_len as u64) + body_len
}

/// Encode the M0 minimal manifest: sections 0x01 META, 0x02 FILES, 0x03 EXTENTS.
pub fn encode_manifest_min(
    meta: &Meta<'_>,
    files: &[FileEntry<'_>],
    extents: &[Extent],
    out: &mut [u8],
) -> Result<usize, PaktError> {
    meta.validate()?;
    let meta_len = meta.encoded_body_len();
    let files_len = files_body_len(files)?;
    let extents_len = extents_body_len(extents)?;
    let total =
        section_overhead(meta_len) + section_overhead(files_len) + section_overhead(extents_len);
    if out.len() < total {
        return Err(arg_err("manifest output buffer too small"));
    }
    let mut pos = 0;
    out[pos] = SectionId::Meta as u8;
    pos += 1;
    put_varint(out, &mut pos, meta_len as u64)?;
    let n = encode_meta(meta, &mut out[pos..])?;
    pos += n;

    out[pos] = SectionId::Files as u8;
    pos += 1;
    put_varint(out, &mut pos, files_len as u64)?;
    let n = encode_files(files, &mut out[pos..])?;
    pos += n;

    out[pos] = SectionId::Extents as u8;
    pos += 1;
    put_varint(out, &mut pos, extents_len as u64)?;
    let n = encode_extents(extents, &mut out[pos..])?;
    pos += n;
    Ok(pos)
}

/// Encode an M1/M2 manifest with optional SOLID (0x04) and DICTS (0x06)
/// sections in ascending section-ID order. Empty extension slices are omitted,
/// so no-extension archives remain byte-identical to `encode_manifest_min`.
pub fn encode_manifest_with_extensions(
    meta: &Meta<'_>,
    files: &[FileEntry<'_>],
    extents: &[Extent],
    solid_groups: &[SolidGroup],
    dicts: &[DictEntry],
    out: &mut [u8],
) -> Result<usize, PaktError> {
    if solid_groups.is_empty() && dicts.is_empty() {
        return encode_manifest_min(meta, files, extents, out);
    }
    meta.validate()?;
    let meta_len = meta.encoded_body_len();
    let files_len = files_body_len(files)?;
    let extents_len = extents_body_len(extents)?;
    let solid_len = solid_body_len(solid_groups)?;
    let dicts_len = dicts_body_len(dicts)?;
    let mut total =
        section_overhead(meta_len) + section_overhead(files_len) + section_overhead(extents_len);
    if !solid_groups.is_empty() {
        total += section_overhead(solid_len);
    }
    if !dicts.is_empty() {
        total += section_overhead(dicts_len);
    }
    if out.len() < total {
        return Err(arg_err("manifest output buffer too small"));
    }
    let mut pos = 0;
    for (id, body_len) in [
        (SectionId::Meta, meta_len),
        (SectionId::Files, files_len),
        (SectionId::Extents, extents_len),
    ] {
        out[pos] = id as u8;
        pos += 1;
        put_varint(out, &mut pos, body_len as u64)?;
        let n = match id {
            SectionId::Meta => encode_meta(meta, &mut out[pos..])?,
            SectionId::Files => encode_files(files, &mut out[pos..])?,
            SectionId::Extents => encode_extents(extents, &mut out[pos..])?,
            _ => unreachable!(),
        };
        pos += n;
    }
    if !solid_groups.is_empty() {
        out[pos] = SectionId::Solid as u8;
        pos += 1;
        put_varint(out, &mut pos, solid_len as u64)?;
        pos += encode_solid(solid_groups, &mut out[pos..])?;
    }
    if !dicts.is_empty() {
        out[pos] = SectionId::Dicts as u8;
        pos += 1;
        put_varint(out, &mut pos, dicts_len as u64)?;
        pos += encode_dicts(dicts, &mut out[pos..])?;
    }
    Ok(pos)
}

fn read_section<'a>(r: &mut Reader<'a>, expected: SectionId) -> Result<&'a [u8], PaktError> {
    let id = r.u8()?;
    let expected_id = expected as u8;
    if id < expected_id {
        return Err(canon_err("manifest sections out of order or duplicated"));
    }
    if id != expected_id {
        return Err(format_err("manifest section missing"));
    }
    let len = usize::try_from(r.varint()?).map_err(|_| format_err("section_len overflow"))?;
    r.take(len)
}

pub fn decode_manifest_min(input: &[u8]) -> Result<ManifestView<'_>, PaktError> {
    let mut r = Reader::new(input);

    let meta_body = read_section(&mut r, SectionId::Meta)?;
    let (meta, meta_used) = decode_meta(meta_body)?;
    if meta_used != meta_body.len() {
        return Err(format_err("META section has trailing bytes"));
    }

    let files_body = read_section(&mut r, SectionId::Files)?;
    let (files, files_used) = decode_files(files_body)?;
    if files_used != files_body.len() {
        return Err(format_err("FILES section has trailing bytes"));
    }

    let extents_body = read_section(&mut r, SectionId::Extents)?;
    let (extents, extents_used) = decode_extents(extents_body)?;
    if extents_used != extents_body.len() {
        return Err(format_err("EXTENTS section has trailing bytes"));
    }

    if r.pos != input.len() {
        return Err(format_err("manifest has trailing bytes or extra sections"));
    }
    Ok(ManifestView {
        meta,
        files,
        extents,
        solid_groups: Vec::new(),
        dicts: Vec::new(),
    })
}

/// Decode an M1 manifest stream: META/FILES/EXTENTS are required, unknown
/// sections are skipped by length, and section IDs must be strictly ascending
/// (duplicates or out-of-order sections are `E_CANON`).
pub fn decode_manifest(input: &[u8]) -> Result<ManifestView<'_>, PaktError> {
    let mut r = Reader::new(input);
    let mut prev_id: Option<u8> = None;
    let mut meta: Option<Meta<'_>> = None;
    let mut files: Option<FilesView<'_>> = None;
    let mut extents: Option<ExtentsView<'_>> = None;
    let mut solid_groups: Vec<SolidGroup> = Vec::new();
    let mut dicts: Vec<DictEntry> = Vec::new();
    while r.pos < input.len() {
        let id = r.u8()?;
        if let Some(prev) = prev_id {
            if id <= prev {
                return Err(canon_err(
                    "manifest section IDs must be strictly ascending without duplicates",
                ));
            }
        }
        prev_id = Some(id);
        let len = usize::try_from(r.varint()?).map_err(|_| format_err("section_len overflow"))?;
        let body = r.take(len)?;
        if id == SectionId::Meta as u8 {
            let (parsed, used) = decode_meta(body)?;
            if used != body.len() {
                return Err(format_err("META section has trailing bytes"));
            }
            meta = Some(parsed);
        } else if id == SectionId::Files as u8 {
            let (parsed, used) = decode_files(body)?;
            if used != body.len() {
                return Err(format_err("FILES section has trailing bytes"));
            }
            files = Some(parsed);
        } else if id == SectionId::Extents as u8 {
            let (parsed, used) = decode_extents(body)?;
            if used != body.len() {
                return Err(format_err("EXTENTS section has trailing bytes"));
            }
            extents = Some(parsed);
        } else if id == SectionId::Solid as u8 {
            let (parsed, used) = decode_solid(body)?;
            if used != body.len() {
                return Err(format_err("SOLID section has trailing bytes"));
            }
            solid_groups = parsed;
        } else if id == SectionId::Dicts as u8 {
            let (parsed, used) = decode_dicts(body)?;
            if used != body.len() {
                return Err(format_err("DICTS section has trailing bytes"));
            }
            dicts = parsed;
        }
        // Unknown sections (including 0x05/0x07 and future IDs) are skipped.
    }
    let meta = meta.ok_or_else(|| format_err("manifest META section missing"))?;
    let files = files.ok_or_else(|| format_err("manifest FILES section missing"))?;
    let extents = extents.ok_or_else(|| format_err("manifest EXTENTS section missing"))?;
    Ok(ManifestView {
        meta,
        files,
        extents,
        solid_groups,
        dicts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    const UUID: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];
    const TS: i64 = 1_700_000_000_000_000_000;

    fn m0_meta() -> Meta<'static> {
        Meta {
            archive_uuid: UUID,
            created_ns: TS,
            generator: "pakt-m0",
            tier_id: 0,
            pad_unit: 4096,
            max_decoder_mem_kib: 24576,
            cover_ratio_bp: 0,
            dedupe_id: 0,
            name_policy: 1,
        }
    }

    fn m0_files() -> [FileEntry<'static>; 1] {
        [FileEntry {
            kind: 1,
            path: "a.txt",
            mode: 0o644,
            mtime_ns: TS,
            size: 5,
            flags: 0,
            content_hash: None,
        }]
    }

    fn m0_extents() -> [Extent; 1] {
        [Extent {
            entry_index: 0,
            brick_index: 0,
            raw_offset: 0,
            length: 5,
        }]
    }

    #[test]
    fn meta_body_is_46_bytes_and_round_trips() {
        let meta = m0_meta();
        let mut buf = [0u8; 64];
        let len = encode_meta(&meta, &mut buf).expect("encode meta");
        assert_eq!(len, 46);
        let (decoded, used) = decode_meta(&buf[..len]).expect("decode meta");
        assert_eq!(used, 46);
        assert_eq!(decoded, meta);
    }

    #[test]
    fn files_body_is_27_bytes_and_round_trips() {
        let files = m0_files();
        let mut buf = [0u8; 64];
        let len = encode_files(&files, &mut buf).expect("encode files");
        assert_eq!(len, 27);
        // varint count=1, kind=1, path_len=5, "a.txt", mode=0o644, mtime, size=5, flags=0
        assert_eq!(buf[0], 0x01);
        assert_eq!(buf[1], 1);
        assert_eq!(buf[2], 5);
        assert_eq!(&buf[3..8], b"a.txt");
        let (view, used) = decode_files(&buf[..len]).expect("decode files");
        assert_eq!(used, len);
        assert_eq!(view.count, 1);
        let entries: [FileEntry<'_>; 1] = [view.iter().next().expect("one").expect("valid")];
        assert_eq!(entries, files);
    }

    #[test]
    fn extents_body_is_5_bytes_and_round_trips() {
        let extents = m0_extents();
        let mut buf = [0u8; 16];
        let len = encode_extents(&extents, &mut buf).expect("encode extents");
        assert_eq!(len, 5);
        assert_eq!(&buf[..len], &[0x01, 0x00, 0x00, 0x00, 0x05]);
        let (view, used) = decode_extents(&buf[..len]).expect("decode extents");
        assert_eq!(used, len);
        assert_eq!(view.count, 1);
        let decoded = view.iter().next().expect("one").expect("valid");
        assert_eq!(decoded, extents[0]);
    }

    #[test]
    fn minimal_manifest_is_84_bytes_and_round_trips() {
        let meta = m0_meta();
        let files = m0_files();
        let extents = m0_extents();
        let mut manifest = [0u8; 128];
        let len =
            encode_manifest_min(&meta, &files, &extents, &mut manifest).expect("encode manifest");
        assert_eq!(len, 84);
        // Section framing: 01 2e + 46 B, 02 1b + 27 B, 03 05 + 5 B.
        assert_eq!(&manifest[0..2], &[0x01, 0x2e]);
        assert_eq!(&manifest[48..50], &[0x02, 0x1b]);
        assert_eq!(&manifest[77..79], &[0x03, 0x05]);

        let view = decode_manifest_min(&manifest[..len]).expect("decode manifest");
        assert_eq!(view.meta, meta);
        assert_eq!(view.files.count, 1);
        assert_eq!(
            view.files.iter().next().expect("one").expect("valid"),
            files[0]
        );
        assert_eq!(view.extents.count, 1);
        assert_eq!(
            view.extents.iter().next().expect("one").expect("valid"),
            extents[0]
        );
    }

    #[test]
    fn manifest_decoder_rejects_bad_sections() {
        let meta = m0_meta();
        let files = m0_files();
        let extents = m0_extents();
        let mut manifest = [0u8; 128];
        let len = encode_manifest_min(&meta, &files, &extents, &mut manifest).unwrap();

        // Wrong first section id (FILES first).
        let mut bad = manifest;
        bad[0] = 0x02;
        assert_eq!(
            decode_manifest_min(&bad[..len]).unwrap_err().code,
            ErrorCode::Format
        );
        // Trailing garbage after three sections.
        manifest[len] = 0;
        assert_eq!(
            decode_manifest_min(&manifest[..len + 1]).unwrap_err().code,
            ErrorCode::Format
        );
        // Truncated section body.
        assert_eq!(
            decode_manifest_min(&manifest[..len - 1]).unwrap_err().code,
            ErrorCode::Truncated
        );
    }

    #[test]
    fn files_and_extents_reject_unsorted_tables() {
        let files = [
            FileEntry {
                kind: 1,
                path: "b.txt",
                mode: 0,
                mtime_ns: 0,
                size: 0,
                flags: 0,
                content_hash: None,
            },
            FileEntry {
                kind: 1,
                path: "a.txt",
                mode: 0,
                mtime_ns: 0,
                size: 0,
                flags: 0,
                content_hash: None,
            },
        ];
        let mut buf = [0u8; 128];
        assert_eq!(
            encode_files(&files, &mut buf).unwrap_err().code,
            ErrorCode::Canon
        );

        let extents = [
            Extent {
                entry_index: 1,
                brick_index: 0,
                raw_offset: 0,
                length: 1,
            },
            Extent {
                entry_index: 0,
                brick_index: 0,
                raw_offset: 0,
                length: 1,
            },
        ];
        assert_eq!(
            encode_extents(&extents, &mut buf).unwrap_err().code,
            ErrorCode::Canon
        );

        // A file crossing bricks resets raw_offset to 0 in the next brick;
        // canonical ordering is (entry_index, brick_index, raw_offset).
        let multi = [
            Extent {
                entry_index: 0,
                brick_index: 0,
                raw_offset: 5,
                length: 3,
            },
            Extent {
                entry_index: 0,
                brick_index: 1,
                raw_offset: 0,
                length: 3,
            },
            Extent {
                entry_index: 1,
                brick_index: 1,
                raw_offset: 3,
                length: 1,
            },
        ];
        let len = encode_extents(&multi, &mut buf).expect("multi-brick extents");
        let (view, used) = decode_extents(&buf[..len]).expect("decode multi-brick extents");
        assert_eq!(used, len);
        assert_eq!(view.count, 3);
        let decoded: std::vec::Vec<Extent> = view.iter().map(|e| e.expect("valid")).collect();
        assert_eq!(decoded, multi);

        let bad_same_brick = [
            Extent {
                entry_index: 0,
                brick_index: 1,
                raw_offset: 4,
                length: 1,
            },
            Extent {
                entry_index: 0,
                brick_index: 1,
                raw_offset: 4,
                length: 1,
            },
        ];
        assert_eq!(
            encode_extents(&bad_same_brick, &mut buf).unwrap_err().code,
            ErrorCode::Canon
        );
        let bad_brick = [
            Extent {
                entry_index: 0,
                brick_index: 1,
                raw_offset: 0,
                length: 1,
            },
            Extent {
                entry_index: 0,
                brick_index: 0,
                raw_offset: 9,
                length: 1,
            },
        ];
        assert_eq!(
            encode_extents(&bad_brick, &mut buf).unwrap_err().code,
            ErrorCode::Canon
        );
    }

    #[test]
    fn m1_general_manifest_skips_unknown_sections() {
        let mut manifest = [0u8; 128];
        let len =
            encode_manifest_min(&m0_meta(), &m0_files(), &m0_extents(), &mut manifest).unwrap();
        let original = manifest[..len].to_vec();

        // Append an unknown section 0x05 (CHUNKS placeholder) with a small opaque body.
        let mut extended = original.clone();
        extended.extend_from_slice(&[0x05, 0x03, 0xaa, 0xbb, 0xcc]);
        let view = decode_manifest(&extended).expect("unknown section must be skipped");
        assert_eq!(view.meta, m0_meta());
        assert_eq!(view.files.count, 1);
        assert_eq!(view.extents.count, 1);
        // The legacy M0 decoder still rejects extra sections.
        assert_eq!(
            decode_manifest_min(&extended).unwrap_err().code,
            ErrorCode::Format
        );

        // An unknown section with ID 0x00 before META is also skipped.
        let mut prefixed = [0x00, 0x02, 0xde, 0xad].to_vec();
        prefixed.extend_from_slice(&original);
        let view = decode_manifest(&prefixed).expect("unknown prefix section");
        assert_eq!(view.meta, m0_meta());
        assert_eq!(view.files.count, 1);
        assert_eq!(view.extents.count, 1);
    }

    #[test]
    fn m1_general_manifest_rejects_duplicates_unsorted_and_missing_sections() {
        let mut manifest = [0u8; 128];
        let len =
            encode_manifest_min(&m0_meta(), &m0_files(), &m0_extents(), &mut manifest).unwrap();
        let meta_sec = manifest[0..48].to_vec();
        let files_sec = manifest[48..77].to_vec();
        let extents_sec = manifest[77..len].to_vec();

        // Duplicate META section -> E_CANON.
        let mut dup = meta_sec.clone();
        dup.extend_from_slice(&meta_sec);
        dup.extend_from_slice(&files_sec);
        dup.extend_from_slice(&extents_sec);
        assert_eq!(decode_manifest(&dup).unwrap_err().code, ErrorCode::Canon);

        // EXTENTS before FILES -> non-ascending -> E_CANON.
        let mut unsorted = meta_sec.clone();
        unsorted.extend_from_slice(&extents_sec);
        unsorted.extend_from_slice(&files_sec);
        assert_eq!(
            decode_manifest(&unsorted).unwrap_err().code,
            ErrorCode::Canon
        );

        // Missing FILES -> E_FORMAT.
        let mut missing = meta_sec;
        missing.extend_from_slice(&extents_sec);
        assert_eq!(
            decode_manifest(&missing).unwrap_err().code,
            ErrorCode::Format
        );

        // Duplicate unknown section ID -> E_CANON as well.
        let mut dup_unknown = manifest[..len].to_vec();
        dup_unknown.extend_from_slice(&[0x05, 0x00, 0x05, 0x00]);
        assert_eq!(
            decode_manifest(&dup_unknown).unwrap_err().code,
            ErrorCode::Canon
        );
    }

    #[test]
    fn solid_and_dicts_extensions_roundtrip_and_reject_bad_shapes() {
        let solid = vec![SolidGroup {
            members: vec![0],
            first_brick: 3,
            brick_count: 1,
        }];
        let dicts = vec![DictEntry {
            codec_id: 0x01,
            brick_index: 0,
        }];
        let mut manifest = [0u8; 256];
        let len = encode_manifest_with_extensions(
            &m0_meta(),
            &m0_files(),
            &m0_extents(),
            &solid,
            &dicts,
            &mut manifest,
        )
        .unwrap();
        let view = decode_manifest(&manifest[..len]).unwrap();
        assert_eq!(view.solid_groups, solid);
        assert_eq!(view.dicts, dicts);
        // Section order emitted: META(1), FILES(2), EXTENTS(3), SOLID(4), DICTS(6).
        let ids: Vec<u8> = {
            let mut pos = 0usize;
            let mut ids = Vec::new();
            while pos < len {
                ids.push(manifest[pos]);
                pos += 1;
                let (body_len, used) = varint::decode(&manifest[pos..]).unwrap();
                pos += used + body_len as usize;
            }
            ids
        };
        assert_eq!(ids, vec![1, 2, 3, 4, 6]);
        // No extensions keeps the exact minimal manifest bytes.
        let mut plain = [0u8; 128];
        let plain_len =
            encode_manifest_min(&m0_meta(), &m0_files(), &m0_extents(), &mut plain).unwrap();
        let mut ext_plain = [0u8; 128];
        let ext_len = encode_manifest_with_extensions(
            &m0_meta(),
            &m0_files(),
            &m0_extents(),
            &[],
            &[],
            &mut ext_plain,
        )
        .unwrap();
        assert_eq!(&plain[..plain_len], &ext_plain[..ext_len]);

        // Unsorted SOLID members -> E_CANON; duplicate DICTS brick -> E_FORMAT;
        // bad DICTS codec -> E_FORMAT; zero member_count/brick_count -> E_FORMAT.
        let mut buf = [0u8; 32];
        let bad_members = [SolidGroup {
            members: vec![1, 1],
            first_brick: 0,
            brick_count: 1,
        }];
        assert_eq!(
            encode_solid(&bad_members, &mut buf).unwrap_err().code,
            ErrorCode::Canon
        );
        let zero_members = [SolidGroup {
            members: vec![],
            first_brick: 0,
            brick_count: 1,
        }];
        assert_eq!(
            encode_solid(&zero_members, &mut buf).unwrap_err().code,
            ErrorCode::Format
        );
        let zero_bricks = [SolidGroup {
            members: vec![0],
            first_brick: 0,
            brick_count: 0,
        }];
        assert_eq!(
            encode_solid(&zero_bricks, &mut buf).unwrap_err().code,
            ErrorCode::Format
        );
        let bad_codec = [DictEntry {
            codec_id: 0x11,
            brick_index: 0,
        }];
        assert_eq!(
            encode_dicts(&bad_codec, &mut buf).unwrap_err().code,
            ErrorCode::Format
        );
        let dup_bricks = [
            DictEntry {
                codec_id: 0x01,
                brick_index: 0,
            },
            DictEntry {
                codec_id: 0x10,
                brick_index: 0,
            },
        ];
        assert_eq!(
            encode_dicts(&dup_bricks, &mut buf[..16]).unwrap_err().code,
            ErrorCode::Format
        );
        // decode_solid rejects unsorted groups (first_brick not strictly ascending).
        let mut body = [0u8; 32];
        let groups = [
            SolidGroup {
                members: vec![0],
                first_brick: 2,
                brick_count: 1,
            },
            SolidGroup {
                members: vec![1],
                first_brick: 1,
                brick_count: 1,
            },
        ];
        // Bypass encoder validation by writing the two groups manually.
        let mut pos = 0usize;
        body[pos] = 2;
        pos += 1;
        for g in &groups {
            body[pos] = 1;
            pos += 1;
            body[pos] = g.members[0] as u8;
            pos += 1;
            body[pos] = g.first_brick as u8;
            pos += 1;
            body[pos] = g.brick_count as u8;
            pos += 1;
        }
        assert_eq!(
            decode_solid(&body[..pos]).unwrap_err().code,
            ErrorCode::Canon
        );
    }
}
