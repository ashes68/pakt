//! Independent PZL1 byte ledger and same-input codec probe. No archive or production hooks.
use pakt_engine::codec::{decode_frame_body, encode_frame_body, M1Codec, M1_LOCAL_DECODER_MEM_KIB};
use pakt_spec::varint;
use sha2::{Digest, Sha256};
use std::error::Error;
use std::fs::{self, File};
use std::hint::black_box;
use std::io::{BufWriter, Read, Write};
use std::time::Instant;

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const MIB: usize = 1024 * 1024;
const COLS: &str = "file\tpart\tgroup\traw\tbody\tblocks\tliterals\tmatches\to1\tframe_header\tblock_headers\textra\tlit_table\tlit_rans\tll_table\tll_rans\tml_table\tml_rans\tdist_table\tdist_rans\tsequence_sha256";

fn take<'a>(cur: &mut &'a [u8], bytes: usize) -> Result<&'a [u8]> {
    let (head, tail) = cur.split_at_checked(bytes).ok_or("truncated PZL1 field")?;
    *cur = tail;
    Ok(head)
}

fn number(cur: &mut &[u8]) -> Result<usize> {
    let (n, width) = varint::decode(cur).map_err(|e| format!("invalid PZL1 varint: {e:?}"))?;
    take(cur, width)?;
    Ok(usize::try_from(n)?)
}

fn rans(cur: &mut &[u8]) -> Result<usize> {
    let before = cur.len();
    take(cur, 16)?; // four initial states
    let mut payload = 0usize;
    for _ in 0..4 {
        payload = payload
            .checked_add(number(cur)?)
            .ok_or("rANS length overflow")?;
    }
    take(cur, payload)?;
    Ok(before - cur.len())
}

#[derive(Default)]
struct Ledger {
    blocks: usize,
    literals: usize,
    matches: usize,
    o1: usize,
    // In the order of COLS after the four counters.
    bytes: [usize; 11],
    sequence_sha256: String,
}

fn ledger(body: &[u8]) -> Result<Ledger> {
    let mut cur = body;
    if take(&mut cur, 4)? != b"PZL1" || take(&mut cur, 1)? != [0] {
        return Err("not a PZL1 frame".into());
    }
    take(&mut cur, 1)?; // window_log; correctness checked by the codec
    let blocks = number(&mut cur)?;
    let mut fields = Ledger {
        blocks,
        ..Ledger::default()
    };
    fields.bytes[0] = body.len() - cur.len();
    let mut sequence = Sha256::new();
    sequence.update(&body[..fields.bytes[0]]);
    for _ in 0..blocks {
        let before = cur.len();
        let count = number(&mut cur)?;
        let matches = count.checked_sub(1).ok_or("missing final sequence")?;
        let literals = number(&mut cur)?;
        let model = take(&mut cur, 1)?[0];
        let extra = number(&mut cur)?;
        fields.bytes[1] += before - cur.len();
        fields.bytes[2] += extra;
        fields.literals += literals;
        fields.matches += matches;
        for value in [count, literals, extra] {
            sequence.update((value as u64).to_le_bytes());
        }
        sequence.update(take(&mut cur, extra)?);
        let before = cur.len();
        match model {
            0 => {
                take(&mut cur, 512)?;
            }
            1 => {
                fields.o1 += 1;
                let rows = number(&mut cur)?;
                if rows > 256 {
                    return Err("too many literal contexts".into());
                }
                for _ in 0..rows {
                    take(&mut cur, 1)?;
                    let entries = number(&mut cur)?;
                    if !(1..=256).contains(&entries) {
                        return Err("invalid literal row".into());
                    }
                    take(&mut cur, entries * 3)?;
                }
            }
            _ => return Err("unknown literal model".into()),
        }
        fields.bytes[3] += before - cur.len();
        fields.bytes[4] += rans(&mut cur)?;
        let sequences = cur;
        for index in 0..if matches == 0 { 1 } else { 3 } {
            let table = 5 + 2 * index;
            fields.bytes[table] += take(&mut cur, 512)?.len();
            fields.bytes[table + 1] += rans(&mut cur)?;
        }
        sequence.update((sequences.len() as u64 - cur.len() as u64).to_le_bytes());
        sequence.update(&sequences[..sequences.len() - cur.len()]);
    }
    if blocks == 0 || !cur.is_empty() || fields.bytes.iter().sum::<usize>() != body.len() {
        return Err("PZL1 ledger does not balance".into());
    }
    fields.sequence_sha256 = format!("{:x}", sequence.finalize());
    Ok(fields)
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 4 {
        return Err("usage: pzl1_probe PLAN hc4|xz4|xz8 size|bench LEDGER.tsv".into());
    }
    let mode = args[1].as_str();
    let (codec, split, cap) = match mode {
        "hc4" => (M1Codec::PaktLzHc, 4 * MIB, 4 * MIB),
        "xz4" => (M1Codec::Xz, 4 * MIB, 8 * MIB),
        "xz8" => (M1Codec::Xz, 8 * MIB, 8 * MIB),
        _ => return Err("unknown split/profile".into()),
    };
    let runs = match args[2].as_str() {
        "size" => 0,
        "bench" => 5,
        _ => return Err("expected size or bench".into()),
    };
    let plan = fs::read_to_string(&args[0])?;
    let mut output = BufWriter::new(
        File::options()
            .create_new(true)
            .write(true)
            .open(&args[3])?,
    );
    writeln!(output, "{COLS}")?;
    let mut encode_ns = vec![0u128; runs];
    let mut decode_ns = vec![0u128; runs];
    let mut frame_hash = Sha256::new();
    let mut raw = vec![0u8; split];
    let (mut raw_bytes, mut body_bytes, mut frames, mut files) = (0u64, 0u64, 0usize, 0usize);
    for (index, entry) in plan.lines().enumerate() {
        let fields: Vec<_> = entry.split('\t').collect();
        let [group, path, size, digest] = fields[..] else {
            return Err("bad plan row".into());
        };
        let mut file = File::open(path)?;
        let mut remaining: u64 = size.parse()?;
        if file.metadata()?.len() != remaining {
            return Err(format!("size mismatch: {path}").into());
        }
        let mut hash = Sha256::new();
        let mut part = 0;
        while remaining > 0 {
            let len = remaining.min(split as u64) as usize;
            let raw = &mut raw[..len];
            file.read_exact(raw)?;
            let raw: &[u8] = raw;
            hash.update(raw);
            remaining -= len as u64;
            let encode = || encode_frame_body(codec, black_box(raw), cap as u32);
            let checked = |e| format!("codec failed: {path}, part {part}: {e:?}");
            let body = encode().map_err(checked)?;
            let decode = || {
                decode_frame_body(
                    codec.codec_id(),
                    len as u64,
                    black_box(&body),
                    M1_LOCAL_DECODER_MEM_KIB,
                )
            };
            if decode().map_err(checked)? != raw {
                return Err(format!("warmup roundtrip mismatch: {path}, part {part}").into());
            }
            for run in 0..runs {
                let start = Instant::now();
                let again = encode();
                encode_ns[run] += start.elapsed().as_nanos();
                let again = again.map_err(checked)?;
                let start = Instant::now();
                let decoded = decode();
                decode_ns[run] += start.elapsed().as_nanos();
                let decoded = decoded.map_err(checked)?;
                if again != body || decoded != raw {
                    return Err(format!("timed roundtrip mismatch: {path}, part {part}").into());
                }
            }
            frame_hash.update((len as u64).to_le_bytes());
            frame_hash.update((body.len() as u64).to_le_bytes());
            frame_hash.update(&body);
            let l = if codec == M1Codec::PaktLzHc {
                ledger(&body)?
            } else {
                Ledger::default()
            };
            write!(
                output,
                "{index}\t{part}\t{group}\t{len}\t{}\t{}\t{}\t{}\t{}",
                body.len(),
                l.blocks,
                l.literals,
                l.matches,
                l.o1
            )?;
            for bytes in l.bytes {
                write!(output, "\t{bytes}")?;
            }
            writeln!(output, "\t{}", l.sequence_sha256)?;
            raw_bytes += len as u64;
            body_bytes += body.len() as u64;
            frames += 1;
            part += 1;
        }
        if file.read(&mut [0u8; 1])? != 0 || format!("{:x}", hash.finalize()) != digest {
            return Err(format!("corpus digest mismatch: {path}").into());
        }
        files += 1;
    }
    if frames == 0 {
        return Err("empty corpus".into());
    }
    output.flush()?;
    println!("{{\"mode\":\"{mode}\",\"split\":{split},\"cap\":{cap},\"files\":{files},\"frames\":{frames},\"raw_bytes\":{raw_bytes},\"body_bytes\":{body_bytes},\"framed_sha256\":\"{:x}\",\"encode_ns\":{encode_ns:?},\"decode_ns\":{decode_ns:?}}}", frame_hash.finalize());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ledger_balances_empty_match_streams_and_dense_sequences() {
        for (raw, matches) in [(vec![1, 2, 3], false), (vec![3; 4 * MIB], true)] {
            let body = encode_frame_body(M1Codec::PaktLzHc, &raw, 4 * MIB as u32).unwrap();
            let fields = ledger(&body).unwrap();
            assert_eq!(fields.bytes.iter().sum::<usize>(), body.len());
            assert_eq!(fields.matches > 0, matches);
            assert_eq!(fields.bytes[5], 512);
            assert_eq!(fields.bytes[7] == 512 && fields.bytes[9] == 512, matches);
            assert!(ledger(&body[..body.len() - 1]).is_err());
        }
    }
}
