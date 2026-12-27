#![cfg(feature = "async")]

use pakt_engine::tuning::WorkloadOperation;
use pakt_engine::{
    extract_archive_async, pack_paths_async, spawn_blocking, verify_archive_file_async, AsyncError,
    AsyncOperationControl, BlockingTask, CancelToken, EngineError, ExecutionRecorder,
    ExtractOptions, JoinError, OwnedSecret, PackOptions, ProgressPhase, ReadOptions, WriteOptions,
};
use std::fs;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::task::{Context, Poll, Wake, Waker};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn block_on<F: Future>(future: F) -> F::Output {
    struct ThreadWaker(thread::Thread);

    impl Wake for ThreadWaker {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.unpark();
        }
    }

    let waker = Waker::from(Arc::new(ThreadWaker(thread::current())));
    let mut context = Context::from_waker(&waker);
    let mut future = Box::pin(future);
    loop {
        match Pin::as_mut(&mut future).poll(&mut context) {
            Poll::Ready(output) => return output,
            Poll::Pending => thread::park(),
        }
    }
}

fn unique_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("pakt-async-{tag}-{}-{nanos}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn assert_send_sync<T: Send + Sync>() {}
fn assert_send<T: Send>() {}

#[test]
fn public_async_types_have_expected_thread_traits() {
    assert_send_sync::<AsyncOperationControl>();
    assert_send_sync::<OwnedSecret>();
    assert_send::<BlockingTask<i32>>();
}

#[test]
fn spawn_blocking_runs_off_thread_catches_panics_and_detaches_on_drop() {
    let main_thread = thread::current().id();
    let worker_thread = block_on(spawn_blocking(move || thread::current().id()).unwrap()).unwrap();
    assert_ne!(worker_thread, main_thread);

    let panicked = block_on(spawn_blocking(|| -> i32 { panic!("async test panic") }).unwrap())
        .expect_err("panic must be reported as JoinError");
    assert!(matches!(panicked, JoinError::Panicked));

    let (started_tx, started_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    let task = spawn_blocking(move || {
        started_tx.send(()).unwrap();
        release_rx.recv().unwrap();
        done_tx.send(7_u32).unwrap();
    })
    .unwrap();
    drop(task);
    started_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("blocking task should start");
    release_tx.send(()).unwrap();
    assert_eq!(
        done_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("detached blocking task should still finish"),
        7
    );
}

#[test]
fn typed_async_wrappers_round_trip_with_controls_and_reports() {
    let dir = unique_dir("workflow");
    let input = dir.join("input.bin");
    let payload: Vec<u8> = (0..96 * 1024)
        .map(|index| ((index / 31 + index % 17) % 251) as u8)
        .collect();
    fs::write(&input, &payload).unwrap();

    let archive = dir.join("archive.pakt");
    let pack_progress = Arc::new(AtomicUsize::new(0));
    let pack_counter = Arc::clone(&pack_progress);
    let pack_recorder = ExecutionRecorder::new();
    let pack_control = AsyncOperationControl::new()
        .with_progress(move |event| {
            assert_eq!(event.phase, ProgressPhase::Pack);
            pack_counter.fetch_add(1, Ordering::Relaxed);
        })
        .with_recorder(pack_recorder.clone());
    let summary = block_on(pack_paths_async(
        archive.clone(),
        vec![input.clone()],
        OwnedSecret::plaintext(),
        PackOptions::default(),
        WriteOptions::default(),
        pack_control,
    ))
    .unwrap();
    assert_eq!(summary.entry_count, 1);
    assert!(pack_progress.load(Ordering::Relaxed) > 0);
    let pack_report = pack_recorder.report().unwrap();
    assert_eq!(pack_report.operation(), WorkloadOperation::Pack);
    assert!(pack_report.within_planned_peak());

    let verify_progress = Arc::new(AtomicUsize::new(0));
    let verify_counter = Arc::clone(&verify_progress);
    let verify_recorder = ExecutionRecorder::new();
    let verify_control = AsyncOperationControl::new()
        .with_progress(move |event| {
            assert_eq!(event.phase, ProgressPhase::Verify);
            verify_counter.fetch_add(1, Ordering::Relaxed);
        })
        .with_recorder(verify_recorder.clone());
    let verified = block_on(verify_archive_file_async(
        archive.clone(),
        OwnedSecret::plaintext(),
        None,
        ReadOptions::default(),
        verify_control,
    ))
    .unwrap();
    assert_eq!(verified.entries.len(), 1);
    assert_eq!(verified.merkle_root, summary.merkle_root);
    assert!(verify_progress.load(Ordering::Relaxed) > 0);
    let verify_report = verify_recorder.report().unwrap();
    assert_eq!(verify_report.operation(), WorkloadOperation::Verify);
    assert!(verify_report.within_planned_peak());

    let out_dir = dir.join("out");
    let extract_progress = Arc::new(AtomicUsize::new(0));
    let extract_counter = Arc::clone(&extract_progress);
    let extract_control = AsyncOperationControl::new().with_progress(move |_event| {
        extract_counter.fetch_add(1, Ordering::Relaxed);
    });
    let report = block_on(extract_archive_async(
        archive.clone(),
        out_dir.clone(),
        OwnedSecret::plaintext(),
        Vec::new(),
        ExtractOptions::default(),
        extract_control,
    ))
    .unwrap();
    assert_eq!(report.extracted.len(), 1);
    assert!(extract_progress.load(Ordering::Relaxed) > 0);
    assert_eq!(fs::read(out_dir.join("input.bin")).unwrap(), payload);

    let cancelled_archive = dir.join("cancelled.pakt");
    let token = CancelToken::new();
    token.cancel();
    let cancelled = match block_on(pack_paths_async(
        cancelled_archive.clone(),
        vec![input.clone()],
        OwnedSecret::plaintext(),
        PackOptions::default(),
        WriteOptions::default(),
        AsyncOperationControl::new().with_cancel_token(token),
    )) {
        Ok(_) => panic!("pre-cancelled pack must not succeed"),
        Err(error) => error,
    };
    assert!(
        matches!(cancelled, AsyncError::Operation(EngineError::Cancelled)),
        "unexpected error: {cancelled:?}"
    );
    assert!(!cancelled_archive.exists());

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn async_pack_with_strategy_matches_sync() {
    let dir = unique_dir("strategy-async");
    let input = dir.join("input.log");
    let payload: Vec<u8> = (0..600_000)
        .map(|i| ((i / 7 + i % 23) % 97) as u8)
        .collect();
    fs::write(&input, &payload).unwrap();
    let archive = dir.join("async-strategy.pakt");
    let strategy = pakt_engine::PackStrategy {
        coalesce: true,
        zstd_profile: pakt_engine::ZstdProfile::Balanced,
        ..pakt_engine::PackStrategy::default()
    };
    let options = PackOptions {
        codec: pakt_engine::Codec::Zstd,
        ..PackOptions::default()
    };
    let summary = block_on(pakt_engine::pack_paths_with_strategy_async(
        archive.clone(),
        vec![input.clone()],
        OwnedSecret::plaintext(),
        options,
        strategy,
        WriteOptions::default(),
        AsyncOperationControl::new(),
    ))
    .expect("async strategy pack succeeds");
    assert_eq!(summary.entry_count, 1);

    let bad = block_on(pakt_engine::pack_paths_with_strategy_async(
        dir.join("bad.pakt"),
        vec![input],
        OwnedSecret::plaintext(),
        PackOptions::default(),
        pakt_engine::PackStrategy {
            zstd_profile: pakt_engine::ZstdProfile::Max,
            ..pakt_engine::PackStrategy::default()
        },
        WriteOptions::default(),
        AsyncOperationControl::new(),
    ));
    assert!(matches!(
        bad,
        Err(AsyncError::Operation(err)) if err.code() == Some(pakt_engine::ErrorCode::Arg)
    ));
    assert!(!dir.join("bad.pakt").exists());
    let _ = fs::remove_dir_all(&dir);
}
