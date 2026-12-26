use pakt_engine::tuning::{
    plan_execution, DeviceProfile, ExecutionPolicy, ExecutionRoute, WorkloadHint, WorkloadOperation,
};
use pakt_engine::{
    pack_paths_with_context, verify_archive_source_with_context, Codec, ExecutionRecorder,
    ExecutionReport, MemorySource, OperationContext, PackEntry, PackOptions, PushArchiveWriter,
    ReadOptions, Secret, WriteOptions,
};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

fn assert_value_traits<T: Send + Sync + Clone + Copy>() {}
fn assert_handle_traits<T: Send + Sync + Clone>() {}

fn unique_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir =
        std::env::temp_dir().join(format!("pakt-report-{tag}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn execution_report_public_surface_and_context_builders() {
    assert_value_traits::<ExecutionReport>();
    assert_handle_traits::<ExecutionRecorder>();

    let recorder = ExecutionRecorder::new();
    let context = OperationContext::new().with_recorder(&recorder);
    assert!(context.recorder().is_some());
    assert!(context.control().progress.is_none());
    assert!(context.control().cancel.is_none());
    assert!(recorder.report().is_none());
}

#[test]
fn pack_report_matches_plan_and_multiframe_peak() {
    let dir = unique_dir("pack");
    let payload: Vec<u8> = (0..1024 * 1024)
        .map(|i| ((i / 64 + i % 13) % 251) as u8)
        .collect();
    let mut inputs = Vec::new();
    for idx in 0..4 {
        let path = dir.join(format!("part-{idx}.bin"));
        fs::write(&path, &payload).unwrap();
        inputs.push(path);
    }
    let archive = dir.join("multi-frame.pakt");
    let options = PackOptions {
        codec: Codec::PaktLz,
        content_hash: false,
        ..PackOptions::default()
    };
    let write_options = WriteOptions::with_threads(4);
    let recorder = ExecutionRecorder::new();
    let context = OperationContext::new().with_recorder(&recorder);
    pack_paths_with_context(
        &archive,
        &inputs,
        Secret::Plaintext,
        &options,
        write_options,
        context,
    )
    .unwrap();

    let report = recorder.report().unwrap();
    assert_eq!(report.operation(), WorkloadOperation::Pack);
    assert_eq!(report.route(), ExecutionRoute::FrameParallel { slots: 4 });
    assert_eq!(report.requested_threads(), 4);
    assert_eq!(report.planned_slots(), 4);
    assert_eq!(report.task_reserve_kib(), 29_396);
    assert_eq!(report.window_budget_kib(), 262_144);
    assert_eq!(report.planned_peak_reserved_kib(), 4 * 29_396);
    assert_eq!(report.completed_tasks(), 4);
    assert_eq!(report.peak_in_flight_slots(), 4);
    assert_eq!(report.peak_reserved_kib(), 4 * 29_396);
    assert!(report.within_planned_peak());
    assert_eq!(report.budget_headroom_kib(), 262_144 - 4 * 29_396);

    let plan = plan_execution(
        &DeviceProfile::new(4).with_available_memory(4 * 1024 * 1024 * 1024),
        &WorkloadHint::for_pack(&options, Some((payload.len() * inputs.len()) as u64)),
        &ExecutionPolicy::fixed(4),
    )
    .unwrap();
    assert_eq!(plan.write(), write_options);
    assert_eq!(plan.route(), report.route());
    assert_eq!(plan.planned_slots(), report.planned_slots());
    assert_eq!(plan.task_reserve_kib(), report.task_reserve_kib());
    assert_eq!(plan.window_budget_kib(), report.window_budget_kib());

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn push_store_seal_report_and_verify_report_use_scheduler_accounting() {
    const SIZE: usize = 21 * 1024 * 1024;
    let entries = vec![PackEntry::file(
        "big.bin",
        SIZE as u64,
        1_700_000_000_000_000_000,
    )];
    let options = PackOptions {
        codec: Codec::Store,
        content_hash: false,
        ..PackOptions::default()
    };
    let pack_recorder = ExecutionRecorder::new();
    let push_context = OperationContext::new().with_recorder(&pack_recorder);
    let mut writer = PushArchiveWriter::new_with_context(
        Vec::new(),
        &entries,
        Secret::Plaintext,
        &options,
        WriteOptions::with_threads(4),
        push_context,
    )
    .unwrap();
    writer.begin_file(0).unwrap();
    let chunk = vec![0x5a_u8; 1024 * 1024];
    for _ in 0..21 {
        writer.push_chunk(&chunk).unwrap();
    }
    writer.end_file().unwrap();
    let (archive_bytes, summary) = writer.finish().unwrap();
    assert_eq!(summary.logical_input_bytes, SIZE as u64);

    let pack_report = pack_recorder.report().unwrap();
    assert_eq!(pack_report.operation(), WorkloadOperation::Pack);
    assert_eq!(
        pack_report.route(),
        ExecutionRoute::StoreSealParallel { slots: 4 }
    );
    assert_eq!(pack_report.planned_slots(), 4);
    assert_eq!(pack_report.task_reserve_kib(), 43_600);
    assert_eq!(pack_report.planned_peak_reserved_kib(), 4 * 43_600);
    assert_eq!(pack_report.completed_tasks(), summary.data_bricks);
    assert!(pack_report.completed_tasks() >= 2);
    assert_eq!(
        pack_report.peak_in_flight_slots(),
        pack_report.completed_tasks() as usize
    );
    assert_eq!(
        pack_report.peak_reserved_kib(),
        pack_report.peak_in_flight_slots() as u64 * 43_600
    );
    assert!(pack_report.within_planned_peak());

    // Two data bricks + manifest bricks give brick-level read parallelism;
    // the same verify with one data brick falls into the intra-brick route.
    let source = MemorySource::new(&archive_bytes);
    let verify_recorder = ExecutionRecorder::new();
    let verify_context = OperationContext::new().with_recorder(&verify_recorder);
    let _verified = verify_archive_source_with_context(
        &source,
        archive_bytes.len() as u64,
        Secret::Plaintext,
        None,
        ReadOptions::with_threads(4),
        verify_context,
    )
    .unwrap();
    let verify_report = verify_recorder.report().unwrap();
    let expected_slots = summary.data_bricks.min(4) as usize;
    assert!(expected_slots >= 2);
    assert_eq!(verify_report.operation(), WorkloadOperation::Verify);
    assert_eq!(
        verify_report.route(),
        ExecutionRoute::ReadBrickParallel {
            slots: expected_slots
        }
    );
    assert_eq!(verify_report.requested_threads(), 4);
    assert_eq!(verify_report.planned_slots(), expected_slots);
    assert_eq!(
        verify_report.planned_peak_reserved_kib(),
        expected_slots as u64 * verify_report.task_reserve_kib()
    );
    assert_eq!(verify_report.completed_tasks(), summary.total_bricks);
    assert_eq!(verify_report.peak_in_flight_slots(), expected_slots);
    assert_eq!(
        verify_report.peak_reserved_kib(),
        expected_slots as u64 * verify_report.task_reserve_kib()
    );
    assert!(verify_report.within_planned_peak());
}
