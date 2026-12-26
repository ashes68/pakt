//! Compile-checked developer integration sample for explicit concurrency and tuning.
//!
//! Run cargo check -p pakt-engine --example developer_integration to verify it.
#![allow(dead_code)]

use std::fs::File;
use std::io::BufWriter;
use std::path::{Path, PathBuf};

use pakt_engine::tuning::{
    plan_execution, DeviceProfile, ExecutionPolicy, StorageClass, WorkloadHint, WorkloadOperation,
};
use pakt_engine::{
    extract_archive, inspect_archive_source, pack_paths_with_control_and_write_options,
    verify_archive_source_with_options, ArchiveReader, Codec, EngineError, ExtractOptions,
    FileSource, OperationControl, PackEntry, PackOptions, PushArchiveWriter, ReadOptions, Secret,
};

fn pack_auto(
    out: &Path,
    inputs: &[PathBuf],
    total_input_bytes: u64,
    device: &DeviceProfile,
) -> Result<(), EngineError> {
    let pack_options = PackOptions {
        codec: Codec::PaktLz,
        ..PackOptions::default()
    };
    let workload = WorkloadHint::for_pack(&pack_options, Some(total_input_bytes));
    let plan = plan_execution(device, &workload, &ExecutionPolicy::auto())?;
    eprintln!("pack: {}", plan.explain());
    let _summary = pack_paths_with_control_and_write_options(
        out,
        inputs,
        Secret::Plaintext,
        &pack_options,
        plan.write(),
        OperationControl::default(),
    )?;
    Ok(())
}

fn extract_auto(archive: &Path, dest: &Path, device: &DeviceProfile) -> Result<(), EngineError> {
    let source = FileSource::open(archive)?;
    let len = source.len();
    let info = inspect_archive_source(&source, len)?;
    let data_bricks = info
        .superblock
        .total_bricks
        .saturating_sub(u64::from(info.superblock.manifest_brick_count));
    let workload = WorkloadHint::new(WorkloadOperation::Extract)
        .with_estimated_bricks(data_bricks)
        .with_input_bytes(len);
    let plan = plan_execution(device, &workload, &ExecutionPolicy::auto())?;
    extract_archive(
        archive,
        dest,
        Secret::Plaintext,
        &[],
        &ExtractOptions { read: plan.read() },
    )
    .map_err(|failure| failure.error)?;
    Ok(())
}

fn verify_auto(archive: &Path, device: &DeviceProfile) -> Result<(), EngineError> {
    let source = FileSource::open(archive)?;
    let len = source.len();
    let info = inspect_archive_source(&source, len)?;
    let data_bricks = info
        .superblock
        .total_bricks
        .saturating_sub(u64::from(info.superblock.manifest_brick_count));
    let workload = WorkloadHint::new(WorkloadOperation::Verify)
        .with_estimated_bricks(data_bricks)
        .with_input_bytes(len);
    let plan = plan_execution(device, &workload, &ExecutionPolicy::auto())?;
    let _summary =
        verify_archive_source_with_options(&source, len, Secret::Plaintext, None, plan.read())?;
    Ok(())
}

fn push_auto(out: &Path, payload: &[u8], device: &DeviceProfile) -> Result<(), EngineError> {
    let options = PackOptions {
        codec: Codec::Store,
        ..PackOptions::default()
    };
    let entries = [PackEntry {
        path: "payload.bin".to_string(),
        kind: 1,
        size: payload.len() as u64,
        mode: 0o644,
        mtime_ns: 0,
    }];
    let workload = WorkloadHint::for_pack(&options, Some(payload.len() as u64));
    let plan = plan_execution(device, &workload, &ExecutionPolicy::auto())?;
    let mut writer = PushArchiveWriter::new_with_write_options(
        BufWriter::new(File::create(out)?),
        &entries,
        Secret::Plaintext,
        &options,
        plan.write(),
    )?;
    writer.begin_file(0)?;
    writer.push_chunk(payload)?;
    writer.end_file()?;
    let _ = writer.finish()?;
    Ok(())
}

fn stream_member(archive: &Path, member: &str, read: ReadOptions) -> Result<Vec<u8>, EngineError> {
    let source = FileSource::open(archive)?;
    let len = source.len();
    let reader = ArchiveReader::open(source, len, Secret::Plaintext)?;
    let idx = reader
        .find_file(member)
        .ok_or_else(|| EngineError::arg(format!("missing member: {member}")))?;
    let mut out = Vec::new();
    reader.stream_file_with_options(idx, &mut out, read)?;
    Ok(out)
}

fn main() {
    let device = DeviceProfile::basic()
        .with_physical_cpus(6)
        .with_available_memory(8 * 1024 * 1024 * 1024)
        .with_reserve_cores(1)
        .with_storage_class(StorageClass::Nvme)
        // Set true when the host detects spun-down disks, first-touch media or
        // a freshly mounted network share; ignored for SSD/NVMe and Fixed plans.
        .with_cold_storage(false);
    let _ = device;
}
