//! Same-input codec benchmark. Internal probe, not a production API.
use pakt_engine::codec::{decode_frame_body, encode_frame_body, M1Codec, M1_LOCAL_DECODER_MEM_KIB};
use sha2::{Digest, Sha256};
use std::{env, fs, hint::black_box, path::Path, time::Instant};

fn main() {
    let args: Vec<_> = env::args().skip(1).collect();
    assert!(
        matches!(args.len(), 3 | 5),
        "usage: codec_ab <codec> <input> <frame-bytes> [read|write <dir>]"
    );
    let codec = M1Codec::parse_cli(&args[0]).expect("known codec");
    assert_ne!(codec, M1Codec::Store);
    let raw = fs::read(&args[1]).expect("read corpus");
    assert!(!raw.is_empty());
    let frame_bytes: u32 = args[2].parse().expect("frame byte count");
    assert!(frame_bytes > 0);
    let frames: Vec<_> = raw.chunks(frame_bytes as usize).collect();
    if args.get(3).is_some_and(|mode| mode == "read") {
        let dir = Path::new(&args[4]);
        for (i, frame) in frames.iter().enumerate() {
            let encoded = fs::read(dir.join(format!("{i}.bin"))).expect("read reference frame");
            let out = decode_frame_body(
                codec.codec_id(),
                frame.len() as u64,
                &encoded,
                M1_LOCAL_DECODER_MEM_KIB,
            )
            .expect("cross decode");
            assert_eq!(&out[..], *frame, "cross decode frame {i}");
        }
        println!("cross-decode OK: {} frame(s)", frames.len());
        return;
    }
    let mut encoded = Vec::with_capacity(frames.len());
    let begin = Instant::now();
    for frame in &frames {
        encoded
            .push(encode_frame_body(codec, black_box(frame), frame_bytes).expect("encode frame"));
    }
    let encode_ns = begin.elapsed().as_nanos();
    let mut decoded = Vec::with_capacity(frames.len());
    let begin = Instant::now();
    for (body, frame) in encoded.iter().zip(&frames) {
        decoded.push(
            decode_frame_body(
                codec.codec_id(),
                frame.len() as u64,
                black_box(body),
                M1_LOCAL_DECODER_MEM_KIB,
            )
            .expect("decode frame"),
        );
    }
    let decode_ns = begin.elapsed().as_nanos();
    let mut hash = Sha256::new();
    let mut encoded_bytes = 0usize;
    for ((body, out), frame) in encoded.iter().zip(&decoded).zip(&frames) {
        assert_eq!(&out[..], *frame, "round trip mismatch");
        encoded_bytes += body.len();
        hash.update((body.len() as u64).to_le_bytes());
        hash.update(body);
    }
    if args.len() == 5 {
        assert_eq!(args[3], "write");
        let dir = Path::new(&args[4]);
        fs::create_dir_all(dir).expect("create reference frame directory");
        for (i, body) in encoded.iter().enumerate() {
            fs::write(dir.join(format!("{i}.bin")), body).expect("write reference frame");
        }
    }
    println!("{{\"encode_ns\":{encode_ns},\"decode_ns\":{decode_ns},\"input_bytes\":{},\"encoded_bytes\":{encoded_bytes},\"frames\":{},\"encoded_sha256\":\"{:x}\"}}", raw.len(), frames.len(), hash.finalize());
}
