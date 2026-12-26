use pakt_engine::tuning::{
    plan_execution, ConcurrencyMode, DeviceProfile, ExecutionPlan, ExecutionPolicy, ExecutionRoute,
    PlanReason, StorageClass, WorkloadHint, WorkloadOperation,
};
use pakt_engine::{Codec, ErrorCode, PackOptions, PaktError, ReadOptions, WriteOptions, XzProfile};

fn assert_value_traits<T: Send + Sync + Clone + Copy>() {}

fn device(cpus: usize) -> DeviceProfile {
    DeviceProfile::new(cpus).with_available_memory(4 * 1024 * 1024 * 1024)
}

fn pack_hint(codec: Codec, bytes: u64) -> WorkloadHint {
    let options = PackOptions {
        codec,
        ..PackOptions::default()
    };
    WorkloadHint::for_pack(&options, Some(bytes))
}

fn read_hint(codec: Codec, bricks: u64, bytes: u64) -> WorkloadHint {
    WorkloadHint::new(WorkloadOperation::Verify)
        .with_codec(codec)
        .with_estimated_bricks(bricks)
        .with_input_bytes(bytes)
}

#[test]
fn tuning_public_surface_and_defaults() {
    assert_value_traits::<DeviceProfile>();
    assert_value_traits::<WorkloadHint>();
    assert_value_traits::<ExecutionPolicy>();
    assert_value_traits::<ExecutionPlan>();
    assert_value_traits::<ExecutionRoute>();
    assert_value_traits::<PlanReason>();
    assert_value_traits::<StorageClass>();
    assert_value_traits::<ConcurrencyMode>();

    assert_eq!(WriteOptions::default(), WriteOptions::sequential());
    assert_eq!(ExecutionPolicy::default(), ExecutionPolicy::auto());
    assert_eq!(ExecutionPolicy::auto().mode(), ConcurrencyMode::Auto);
    assert_eq!(ExecutionPolicy::off().mode(), ConcurrencyMode::Off);
    assert_eq!(
        ExecutionPolicy::fixed(4).mode(),
        ConcurrencyMode::Fixed {
            threads: 4,
            max_inflight_mem_kib: None,
        }
    );

    let profile = DeviceProfile::basic();
    assert!(profile.logical_cpus() >= 1);
    assert_eq!(profile.reserve_cores(), 0);
    assert_eq!(profile.storage_class(), StorageClass::Unknown);
    assert!(!profile.cold_storage());
    let cold = profile
        .with_cold_storage(true)
        .with_storage_class(StorageClass::Hdd);
    assert!(cold.cold_storage());
    assert_eq!(cold.storage_class(), StorageClass::Hdd);
    assert!(!profile.power_saver());
    assert!(!profile.thermal_limited());

    let read_only = ExecutionPlan::sequential(PlanReason::DisabledByPolicy);
    assert!(!read_only.multithreading());
    assert_eq!(read_only.read(), ReadOptions::sequential());
    assert_eq!(read_only.write(), WriteOptions::sequential());
    assert_eq!(read_only.suggested_xz_profile(), None);
    assert_eq!(read_only.route(), ExecutionRoute::Sequential);
    assert_eq!(read_only.planned_slots(), 1);
    // Bare constructor has no workload context; plan_execution fills these.
    assert_eq!(read_only.task_reserve_kib(), 0);
    assert_eq!(read_only.window_budget_kib(), 0);
    assert!(read_only.explain().contains("policy"));

    let options = PackOptions {
        codec: Codec::Xz,
        xz_profile: XzProfile::Balanced,
        compete: true,
        filters: vec![pakt_engine::FilterSpec::new(1, 0).unwrap()],
        ..PackOptions::default()
    };
    let hint = WorkloadHint::for_pack(&options, Some(16 * 1024 * 1024));
    assert_eq!(hint.operation(), WorkloadOperation::Pack);
    assert_eq!(hint.codec(), Some(Codec::Xz));
    assert!(hint.compete());
    assert_eq!(hint.xz_profile(), Some(XzProfile::Balanced));
    assert!(hint.has_filters());
    assert_eq!(hint.input_bytes(), Some(16 * 1024 * 1024));
    assert_eq!(hint.estimated_frames(), Some(4));
    assert_eq!(options.codec, Codec::Xz);
    assert_eq!(options.xz_profile, XzProfile::Balanced);
}

#[test]
fn invalid_arguments_return_arg_errors() {
    let hint = pack_hint(Codec::PaktLz, 64 * 1024 * 1024);
    let invalid = [
        (
            DeviceProfile::new(0),
            ExecutionPolicy::auto(),
            "logical_cpus",
        ),
        (
            DeviceProfile::new(4).with_physical_cpus(0),
            ExecutionPolicy::auto(),
            "physical_cpus",
        ),
        (device(4), ExecutionPolicy::fixed(0), "fixed threads"),
        (
            device(4),
            ExecutionPolicy::fixed_with_memory(4, 0),
            "fixed window memory",
        ),
        (
            device(4),
            ExecutionPolicy::auto().with_max_threads(0),
            "max_threads",
        ),
        (
            device(4),
            ExecutionPolicy::auto().with_max_memory_bytes(0),
            "max_memory_bytes",
        ),
    ];
    for (profile, policy, needle) in invalid {
        let err: PaktError = plan_execution(&profile, &hint, &policy).unwrap_err();
        assert_eq!(err.code, ErrorCode::Arg);
        assert!(
            err.context.contains(needle),
            "context `{}` missing `{needle}`",
            err.context
        );
    }
}

#[test]
fn auto_reason_priority_and_disable_branches() {
    let paktlz = pack_hint(Codec::PaktLz, 64 * 1024 * 1024);

    // Off beats everything, including an otherwise ineligible device.
    let off = plan_execution(
        &DeviceProfile::new(1)
            .with_power_saver(true)
            .with_available_memory(4 * 1024 * 1024 * 1024),
        &paktlz,
        &ExecutionPolicy::off(),
    )
    .unwrap();
    assert_eq!(off.reason(), PlanReason::DisabledByPolicy);
    assert!(!off.multithreading());
    assert_eq!(off.write(), WriteOptions::sequential());
    assert_eq!(off.route(), ExecutionRoute::Sequential);
    assert_eq!(off.task_reserve_kib(), 29_396);
    assert_eq!(off.window_budget_kib(), 262_144);

    // Policy hard cap 1 is reported before power/thermal/CPU branches.
    let policy_one = plan_execution(
        &DeviceProfile::new(1).with_power_saver(true),
        &paktlz,
        &ExecutionPolicy::auto().with_max_threads(1),
    )
    .unwrap();
    assert_eq!(policy_one.reason(), PlanReason::DisabledByPolicy);

    // Power/thermal precedes CPU/size/store branches.
    let power = plan_execution(
        &DeviceProfile::new(1)
            .with_thermal_limited(true)
            .with_available_memory(1),
        &WorkloadHint::for_pack(
            &PackOptions {
                codec: Codec::Store,
                ..PackOptions::default()
            },
            Some(1024),
        ),
        &ExecutionPolicy::auto(),
    )
    .unwrap();
    assert_eq!(power.reason(), PlanReason::DisabledByPowerOrThermal);

    // 2 logical CPUs with 1 reserved leaves 1 worker -> CPU disabled.
    let cpu = plan_execution(
        &device(2).with_reserve_cores(1),
        &paktlz,
        &ExecutionPolicy::auto(),
    )
    .unwrap();
    assert_eq!(cpu.reason(), PlanReason::DisabledByCpu);

    // Physical core hint caps compression concurrency conservatively.
    let physical = plan_execution(
        &device(8).with_physical_cpus(2),
        &paktlz,
        &ExecutionPolicy::auto(),
    )
    .unwrap();
    assert_eq!(physical.reason(), PlanReason::Enabled { threads: 2 });

    // Single task is checked before workload size.
    let one_frame = plan_execution(
        &device(8),
        &pack_hint(Codec::Xz, 4 * 1024 * 1024),
        &ExecutionPolicy::auto(),
    )
    .unwrap();
    assert_eq!(one_frame.reason(), PlanReason::DisabledBySingleTask);
    let one_brick = plan_execution(
        &device(8),
        &read_hint(Codec::Xz, 1, 64 * 1024 * 1024),
        &ExecutionPolicy::auto(),
    )
    .unwrap();
    assert_eq!(one_brick.reason(), PlanReason::DisabledBySingleTask);

    // Small workload: 2 PaktLZ frames but only 5 MiB total.
    let small = plan_execution(
        &device(8),
        &pack_hint(Codec::PaktLz, 5 * 1024 * 1024),
        &ExecutionPolicy::auto(),
    )
    .unwrap();
    assert_eq!(small.reason(), PlanReason::DisabledByWorkloadSize);
    let small_read = plan_execution(
        &device(8),
        &read_hint(Codec::PaktLz, 4, 5 * 1024 * 1024),
        &ExecutionPolicy::auto(),
    )
    .unwrap();
    assert_eq!(small_read.reason(), PlanReason::DisabledByWorkloadSize);

    // Pure STORE pack and non-competing STORE read depend on storage: auto
    // mode only enables them with an SSD/NVMe hint.
    let store_pack_hint = pack_hint(Codec::Store, 64 * 1024 * 1024);
    for storage in [
        StorageClass::Unknown,
        StorageClass::Hdd,
        StorageClass::Removable,
        StorageClass::Network,
    ] {
        let plan = plan_execution(
            &device(8).with_storage_class(storage),
            &store_pack_hint,
            &ExecutionPolicy::auto(),
        )
        .unwrap();
        assert_eq!(
            plan.reason(),
            PlanReason::DisabledByStorePack,
            "storage={storage:?}"
        );
    }
    for storage in [StorageClass::SataSsd, StorageClass::Nvme] {
        let plan = plan_execution(
            &device(8).with_storage_class(storage),
            &store_pack_hint,
            &ExecutionPolicy::auto(),
        )
        .unwrap();
        assert_eq!(plan.reason(), PlanReason::Enabled { threads: 6 });
        assert_eq!(plan.write().threads(), 6);
        assert_eq!(plan.write().max_inflight_mem_kib(), 262_144);
        assert_eq!(plan.read(), ReadOptions::sequential());
        assert_eq!(plan.route(), ExecutionRoute::StoreSealParallel { slots: 6 });
        assert_eq!(plan.task_reserve_kib(), 43_600);
    }
    let single_brick_store = plan_execution(
        &device(8).with_storage_class(StorageClass::Nvme),
        &pack_hint(Codec::Store, 10 * 1024 * 1024),
        &ExecutionPolicy::auto(),
    )
    .unwrap();
    assert_eq!(
        single_brick_store.reason(),
        PlanReason::DisabledBySingleTask
    );
    let store_read_hint = read_hint(Codec::Store, 4, 64 * 1024 * 1024);
    for storage in [
        StorageClass::Unknown,
        StorageClass::Hdd,
        StorageClass::Removable,
        StorageClass::Network,
    ] {
        let plan = plan_execution(
            &device(8).with_storage_class(storage),
            &store_read_hint,
            &ExecutionPolicy::auto(),
        )
        .unwrap();
        assert_eq!(
            plan.reason(),
            PlanReason::DisabledByStorePack,
            "storage={storage:?}"
        );
    }
    for storage in [StorageClass::SataSsd, StorageClass::Nvme] {
        let plan = plan_execution(
            &device(8).with_storage_class(storage),
            &store_read_hint,
            &ExecutionPolicy::auto(),
        )
        .unwrap();
        assert_eq!(plan.reason(), PlanReason::Enabled { threads: 4 });
        assert_eq!(plan.read().threads, 4);
        assert_eq!(plan.read().max_inflight_mem_kib, 98_304);
        assert_eq!(plan.route(), ExecutionRoute::ReadBrickParallel { slots: 4 });
        assert_eq!(plan.planned_slots(), 4);
        assert!(plan.task_reserve_kib() > 0);
        assert_eq!(plan.window_budget_kib(), 98_304);
    }
    // Compressed reads are CPU-bound on SSD/NVMe, but slow/removable storage
    // caps read concurrency and a cold cache on spinning/removable media keeps
    // reads sequential. Network/unknown get a latency-hiding cap.
    let compressed_read = read_hint(Codec::Xz, 4, 64 * 1024 * 1024);
    for storage in [StorageClass::SataSsd, StorageClass::Nvme] {
        for cold in [false, true] {
            let plan = plan_execution(
                &device(8)
                    .with_storage_class(storage)
                    .with_cold_storage(cold),
                &compressed_read,
                &ExecutionPolicy::auto(),
            )
            .unwrap();
            assert_eq!(plan.reason(), PlanReason::Enabled { threads: 4 });
        }
    }
    for (storage, cold, expected) in [
        (StorageClass::Unknown, false, Some(4)),
        (StorageClass::Unknown, true, Some(2)),
        (StorageClass::Hdd, false, Some(2)),
        (StorageClass::Hdd, true, None),
        (StorageClass::Removable, false, Some(2)),
        (StorageClass::Removable, true, None),
        (StorageClass::Network, false, Some(4)),
        (StorageClass::Network, true, Some(2)),
    ] {
        let plan = plan_execution(
            &device(8)
                .with_storage_class(storage)
                .with_cold_storage(cold),
            &compressed_read,
            &ExecutionPolicy::auto(),
        )
        .unwrap();
        match expected {
            Some(threads) => {
                assert_eq!(
                    plan.reason(),
                    PlanReason::Enabled { threads },
                    "storage={storage:?} cold={cold}"
                );
                assert_eq!(plan.read().threads, threads);
            }
            None => {
                assert_eq!(
                    plan.reason(),
                    PlanReason::DisabledByStorage,
                    "storage={storage:?} cold={cold}"
                );
                assert_eq!(plan.read(), ReadOptions::sequential());
                assert!(plan.explain().contains("storage"));
            }
        }
    }
    // Fixed overrides the storage cap, and compressed packing stays CPU-bound
    // on HDD (the STORE-only storage gate does not apply).
    let fixed_cold_hdd = plan_execution(
        &device(8)
            .with_storage_class(StorageClass::Hdd)
            .with_cold_storage(true),
        &compressed_read,
        &ExecutionPolicy::fixed(4),
    )
    .unwrap();
    assert_eq!(fixed_cold_hdd.reason(), PlanReason::Enabled { threads: 4 });
    let pack_on_hdd = plan_execution(
        &device(8).with_storage_class(StorageClass::Hdd),
        &pack_hint(Codec::PaktLz, 64 * 1024 * 1024),
        &ExecutionPolicy::auto(),
    )
    .unwrap();
    assert_eq!(pack_on_hdd.reason(), PlanReason::Enabled { threads: 8 });

    // Small available memory shrinks the write budget below two slots.
    let low_memory = plan_execution(
        &DeviceProfile::new(4).with_available_memory(128 * 1024 * 1024),
        &paktlz,
        &ExecutionPolicy::auto(),
    )
    .unwrap();
    assert_eq!(low_memory.reason(), PlanReason::DisabledByMemory);
    assert_eq!(low_memory.write(), WriteOptions::sequential());

    let enabled = plan_execution(&device(8), &paktlz, &ExecutionPolicy::auto()).unwrap();
    assert!(enabled.multithreading());
    assert_eq!(enabled.reason(), PlanReason::Enabled { threads: 8 });
    assert_eq!(enabled.write().threads(), 8);
    assert_eq!(enabled.write().max_inflight_mem_kib(), 262_144);
    assert_eq!(enabled.read(), ReadOptions::sequential());
    assert_eq!(enabled.route(), ExecutionRoute::FrameParallel { slots: 8 });
    assert_eq!(enabled.planned_slots(), 8);
    assert_eq!(enabled.task_reserve_kib(), 29_396);
    assert_eq!(enabled.window_budget_kib(), 262_144);
    assert!(enabled.explain().contains("enabled: 8 thread(s)"));
    assert_eq!(
        plan_execution(&device(8), &paktlz, &ExecutionPolicy::auto()).unwrap(),
        enabled
    );
}

#[test]
fn auto_plans_all_codecs_and_caps() {
    let dev = device(8);
    let xz = plan_execution(
        &dev,
        &pack_hint(Codec::Xz, 64 * 1024 * 1024),
        &ExecutionPolicy::auto(),
    )
    .unwrap();
    assert_eq!(xz.reason(), PlanReason::Enabled { threads: 2 });
    assert!(xz.suggested_xz_profile().is_none());

    let balanced_options = PackOptions {
        codec: Codec::Xz,
        xz_profile: XzProfile::Balanced,
        ..PackOptions::default()
    };
    let balanced = plan_execution(
        &dev,
        &WorkloadHint::for_pack(&balanced_options, Some(64 * 1024 * 1024)),
        &ExecutionPolicy::auto(),
    )
    .unwrap();
    assert_eq!(balanced.reason(), PlanReason::Enabled { threads: 3 });

    let fast_options = PackOptions {
        codec: Codec::Xz,
        xz_profile: XzProfile::Fast,
        ..PackOptions::default()
    };
    let fast = plan_execution(
        &dev,
        &WorkloadHint::for_pack(&fast_options, Some(64 * 1024 * 1024)),
        &ExecutionPolicy::auto().with_allow_encoder_tradeoff(true),
    )
    .unwrap();
    assert_eq!(fast.reason(), PlanReason::Enabled { threads: 3 });
    assert_eq!(fast.suggested_xz_profile(), None);

    let tradeoff_policy = ExecutionPolicy::auto().with_allow_encoder_tradeoff(true);
    let xz_suggestion = plan_execution(
        &dev,
        &pack_hint(Codec::Xz, 64 * 1024 * 1024),
        &tradeoff_policy,
    )
    .unwrap();
    assert_eq!(
        xz_suggestion.suggested_xz_profile(),
        Some(XzProfile::Balanced)
    );

    let compete = plan_execution(
        &dev,
        &WorkloadHint::new(WorkloadOperation::Pack)
            .with_codec(Codec::Store)
            .with_compete(true)
            .with_input_bytes(64 * 1024 * 1024),
        &ExecutionPolicy::auto(),
    )
    .unwrap();
    assert_eq!(compete.reason(), PlanReason::Enabled { threads: 4 });

    let capped_threads = plan_execution(
        &dev,
        &pack_hint(Codec::PaktLz, 64 * 1024 * 1024),
        &ExecutionPolicy::auto().with_max_threads(3),
    )
    .unwrap();
    assert_eq!(capped_threads.reason(), PlanReason::Enabled { threads: 3 });

    let capped_memory = plan_execution(
        &dev,
        &pack_hint(Codec::PaktLz, 64 * 1024 * 1024),
        &ExecutionPolicy::auto().with_max_memory_bytes(50 * 1024 * 1024),
    )
    .unwrap();
    // PaktLZ's recalibrated 4 MiB reserve is 29,396 KiB; 50 MiB fits only
    // one slot (2 * 29,396 > 51,200), so the route degrades to Sequential
    // and the planner reports DisabledByMemory while keeping the budget.
    assert_eq!(capped_memory.reason(), PlanReason::DisabledByMemory);
    assert_eq!(capped_memory.route(), ExecutionRoute::Sequential);
    assert_eq!(capped_memory.write(), WriteOptions::sequential());

    // Unknown hint fields still plan conservatively (worst-case XZ workspace).
    let unknown = plan_execution(
        &DeviceProfile::new(4),
        &WorkloadHint::new(WorkloadOperation::Pack),
        &ExecutionPolicy::auto(),
    )
    .unwrap();
    assert_eq!(unknown.reason(), PlanReason::Enabled { threads: 2 });
    let unknown_read = plan_execution(
        &DeviceProfile::new(4),
        &WorkloadHint::new(WorkloadOperation::List).with_estimated_bricks(4),
        &ExecutionPolicy::auto(),
    )
    .unwrap();
    assert_eq!(unknown_read.reason(), PlanReason::Enabled { threads: 4 });
    assert_eq!(unknown_read.write(), WriteOptions::sequential());
    assert_eq!(
        unknown_read.route(),
        ExecutionRoute::ReadBrickParallel { slots: 4 }
    );

    let single_brick_read = plan_execution(
        &DeviceProfile::new(4),
        &WorkloadHint::new(WorkloadOperation::Verify)
            .with_codec(Codec::PaktLz)
            .with_estimated_bricks(1),
        &ExecutionPolicy::fixed(3),
    )
    .unwrap();
    assert_eq!(
        single_brick_read.reason(),
        PlanReason::Enabled { threads: 3 }
    );
    assert_eq!(
        single_brick_read.route(),
        ExecutionRoute::ReadFrameParallel { slots: 3 }
    );
}

#[test]
fn fixed_mode_overrides_heuristics_but_respects_hard_caps() {
    let hostile = DeviceProfile::new(1)
        .with_power_saver(true)
        .with_thermal_limited(true)
        .with_reserve_cores(4);
    let paktlz = pack_hint(Codec::PaktLz, 16 * 1024);

    let fixed = plan_execution(&hostile, &paktlz, &ExecutionPolicy::fixed(4)).unwrap();
    assert_eq!(fixed.reason(), PlanReason::Enabled { threads: 4 });
    assert_eq!(fixed.write().threads(), 4);

    let hard_cap = plan_execution(
        &hostile,
        &paktlz,
        &ExecutionPolicy::fixed(4).with_max_threads(2),
    )
    .unwrap();
    assert_eq!(hard_cap.reason(), PlanReason::Enabled { threads: 2 });

    let fixed_one = plan_execution(&hostile, &paktlz, &ExecutionPolicy::fixed(1)).unwrap();
    assert_eq!(fixed_one.reason(), PlanReason::DisabledByPolicy);

    let memory_bound = plan_execution(
        &hostile,
        &paktlz,
        &ExecutionPolicy::fixed_with_memory(4, 65_536),
    )
    .unwrap();
    assert_eq!(memory_bound.reason(), PlanReason::Enabled { threads: 2 });
    assert_eq!(memory_bound.write().max_inflight_mem_kib(), 65_536);

    let too_small = plan_execution(
        &device(8),
        &pack_hint(Codec::Xz, 16 * 1024 * 1024),
        &ExecutionPolicy::fixed_with_memory(4, 128 * 1024),
    )
    .unwrap();
    assert_eq!(too_small.reason(), PlanReason::DisabledByMemory);

    let policy_memory = plan_execution(
        &device(8),
        &paktlz,
        &ExecutionPolicy::fixed(4).with_max_memory_bytes(32 * 1024 * 1024),
    )
    .unwrap();
    assert_eq!(policy_memory.reason(), PlanReason::DisabledByMemory);

    let store = plan_execution(
        &device(8),
        &pack_hint(Codec::Store, 64 * 1024 * 1024),
        &ExecutionPolicy::fixed(4),
    )
    .unwrap();
    assert_eq!(store.reason(), PlanReason::Enabled { threads: 4 });
    assert_eq!(store.write().threads(), 4);
    assert_eq!(store.read(), ReadOptions::sequential());

    let store_memory_bound = plan_execution(
        &device(8),
        &pack_hint(Codec::Store, 64 * 1024 * 1024),
        &ExecutionPolicy::fixed_with_memory(4, 32 * 1024),
    )
    .unwrap();
    assert_eq!(store_memory_bound.reason(), PlanReason::DisabledByMemory);
    assert_eq!(store_memory_bound.write(), WriteOptions::sequential());

    let store_read = plan_execution(
        &device(8).with_storage_class(StorageClass::Hdd),
        &read_hint(Codec::Store, 4, 16 * 1024),
        &ExecutionPolicy::fixed(4),
    )
    .unwrap();
    assert_eq!(store_read.reason(), PlanReason::Enabled { threads: 4 });
}

#[test]
fn extract_plan_drives_parallel_extract_with_identical_bytes() {
    use pakt_engine::{extract_archive, pack_paths, ExtractOptions, Secret};
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "pakt-tuning-extract-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&root).unwrap();

    let payload: Vec<u8> = (0..21 * 1024 * 1024)
        .map(|i| ((i * 31 + (i >> 8)) & 0xff) as u8)
        .collect();
    let input = root.join("payload.bin");
    fs::write(&input, &payload).unwrap();
    let archive = root.join("store.pakt");
    let options = PackOptions {
        codec: Codec::Store,
        content_hash: false,
        ..PackOptions::default()
    };
    pack_paths(&archive, &[&input], Secret::Plaintext, &options).unwrap();

    let profile = DeviceProfile::new(4)
        .with_available_memory(4 * 1024 * 1024 * 1024)
        .with_storage_class(StorageClass::Nvme);
    let hint = WorkloadHint::new(WorkloadOperation::Extract)
        .with_codec(Codec::Store)
        .with_estimated_bricks(2)
        .with_input_bytes(payload.len() as u64);
    let plan = plan_execution(&profile, &hint, &ExecutionPolicy::auto()).unwrap();
    assert!(plan.multithreading());
    assert_eq!(plan.reason(), PlanReason::Enabled { threads: 4 });
    assert_eq!(plan.write(), WriteOptions::sequential());
    assert!(plan.read().threads >= 2);

    let parallel_out = root.join("out-parallel");
    extract_archive(
        &archive,
        &parallel_out,
        Secret::Plaintext,
        &[],
        &ExtractOptions { read: plan.read() },
    )
    .unwrap();
    assert_eq!(fs::read(parallel_out.join("payload.bin")).unwrap(), payload);

    let sequential_out = root.join("out-sequential");
    extract_archive(
        &archive,
        &sequential_out,
        Secret::Plaintext,
        &[],
        &ExtractOptions::default(),
    )
    .unwrap();
    assert_eq!(
        fs::read(parallel_out.join("payload.bin")).unwrap(),
        fs::read(sequential_out.join("payload.bin")).unwrap()
    );

    fs::remove_dir_all(&root).unwrap();
}
