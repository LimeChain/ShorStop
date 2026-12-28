use super::{CounterChallenger, MAX_STREAM_BYTES, StreamError};
use binius_verifier::transcript::fiat_shamir::Challenger;
use bytes::{Buf, BufMut};
use serde_json::Value;

// Expected output is literal Python hashlib output, never derived by the Rust challenger.
fn fixture() -> Value {
    serde_json::from_str(include_str!("counter_stream_vectors.json")).unwrap()
}

fn literal(key: &str) -> Vec<u8> {
    hex::decode(fixture()[key].as_str().unwrap()).unwrap()
}

fn observed() -> CounterChallenger {
    let mut challenger = CounterChallenger::default();
    challenger.observer().put_slice(&literal("payload_hex"));
    challenger
}

fn read(challenger: &mut CounterChallenger, len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    challenger.sampler().copy_to_slice(&mut bytes);
    bytes
}

#[test]
fn literal_fixture_has_pinned_initial_input_and_full_stream() {
    assert_eq!(MAX_STREAM_BYTES, 12288);
    assert_eq!(literal("stream_hex").len(), MAX_STREAM_BYTES);
    assert_eq!(
        literal("initial_digest_hex"),
        hex::decode("e6f9a64aa79327744e267addb4e88bf1f4ea776c8189af852b2283f024c825f413165e25c974e990e6b5af108ccb77d0").unwrap()
    );
    let pending = literal("first_pending_hex");
    assert_eq!(&pending[..48], literal("initial_digest_hex"));
    assert_eq!(&pending[48..56], &[0; 8]);
    assert_eq!(&pending[56..], literal("payload_hex"));
    assert_eq!(&literal("stream_hex")[..48], literal("base_digest_hex"));
}

#[test]
fn base_and_extensions_1_2_and_255_match_independent_literals() {
    let expected = literal("stream_hex");
    let mut challenger = observed();
    assert_eq!(read(&mut challenger, 48), expected[..48]);
    assert_eq!(read(&mut challenger, 48), expected[48..96]);
    assert_eq!(read(&mut challenger, 48), expected[96..144]);
    challenger.sampler().advance(12096);
    assert_eq!(read(&mut challenger, 48), expected[12240..12288]);
    assert_eq!(challenger.status().check(), Ok(()));
}

#[test]
fn arbitrary_chunking_matches_contiguous_literal_stream() {
    let expected = literal("stream_hex");
    let mut contiguous = observed();
    assert_eq!(read(&mut contiguous, MAX_STREAM_BYTES), expected);

    let mut chunked = observed();
    let sizes = [1, 30, 2, 31, 1, 64, 127, 3, 511, 1024, 17];
    let mut actual = Vec::new();
    let mut i = 0;
    while actual.len() < MAX_STREAM_BYTES {
        let len = sizes[i % sizes.len()].min(MAX_STREAM_BYTES - actual.len());
        actual.extend(read(&mut chunked, len));
        i += 1;
    }
    assert_eq!(actual, expected);
    assert_eq!(contiguous.status().check(), Ok(()));
    assert_eq!(chunked.status().check(), Ok(()));
}

#[test]
fn observation_after_65_bytes_uses_base_and_little_endian_total() {
    let mut challenger = observed();
    assert_eq!(read(&mut challenger, 65), literal("stream_hex")[..65]);
    challenger
        .observer()
        .put_slice(&literal("next_payload_hex"));
    let pending = literal("after_65_pending_hex");
    assert_eq!(&pending[..48], literal("base_digest_hex"));
    assert_eq!(&pending[48..56], &[65, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(&pending[56..], literal("next_payload_hex"));
    assert_eq!(read(&mut challenger, 96), literal("after_65_stream_hex"));
    assert_eq!(challenger.status().check(), Ok(()));
}

#[test]
fn zero_reads_before_observation_do_not_create_a_point_or_error() {
    let mut challenger = CounterChallenger::default();
    let status = challenger.status();
    assert!(read(&mut challenger, 0).is_empty());
    challenger.sampler().advance(0);
    let _ = challenger.observer();
    assert_eq!(status.error(), None);
    challenger.observer().put_slice(&literal("payload_hex"));
    assert_eq!(read(&mut challenger, 96), literal("stream_hex")[..96]);
    assert_eq!(status.check(), Ok(()));
}

#[test]
fn zero_reads_and_empty_observation_visits_resume_the_same_point() {
    let mut challenger = observed();
    assert!(read(&mut challenger, 0).is_empty());
    challenger.sampler().advance(0);
    let _ = challenger.observer();
    assert_eq!(read(&mut challenger, 31), literal("stream_hex")[..31]);
    let _ = challenger.observer();
    assert!(read(&mut challenger, 0).is_empty());
    challenger.sampler().advance(0);
    let _ = challenger.observer();
    assert_eq!(read(&mut challenger, 34), literal("stream_hex")[31..65]);
    challenger
        .observer()
        .put_slice(&literal("next_payload_hex"));
    assert_eq!(read(&mut challenger, 96), literal("after_65_stream_hex"));
    assert_eq!(challenger.status().check(), Ok(()));
}

#[test]
fn exposing_a_chunk_then_adding_observations_records_a_sticky_error() {
    let mut challenger = observed();
    let status = challenger.status();
    assert!(!challenger.sampler().chunk().is_empty());
    challenger
        .observer()
        .put_slice(&literal("next_payload_hex"));
    let _ = read(&mut challenger, 1);
    assert_eq!(status.error(), Some(StreamError::UnconsumedRead));
    challenger.observer().put_slice(&literal("payload_hex"));
    let _ = read(&mut challenger, 1);
    assert_eq!(status.check(), Err(StreamError::UnconsumedRead));
}

#[test]
fn exposing_a_chunk_then_empty_observation_resumes_the_same_stream() {
    let mut challenger = observed();
    assert!(!challenger.sampler().chunk().is_empty());
    let _ = challenger.observer();
    assert_eq!(read(&mut challenger, 96), literal("stream_hex")[..96]);
    assert_eq!(challenger.status().check(), Ok(()));
}

#[test]
fn exactly_12288_bytes_is_legal_and_zero_operations_at_cap_are_legal() {
    let mut challenger = observed();
    let status = challenger.status();
    assert_eq!(
        read(&mut challenger, MAX_STREAM_BYTES),
        literal("stream_hex")
    );
    assert!(read(&mut challenger, 0).is_empty());
    challenger.sampler().advance(0);
    let _ = challenger.observer();
    assert_eq!(status.error(), None);
    assert_eq!(status.check(), Ok(()));
}

#[test]
fn cap_plus_one_request_records_a_sticky_error() {
    let mut challenger = observed();
    let status = challenger.status();
    let bytes = read(&mut challenger, MAX_STREAM_BYTES + 1);
    assert_eq!(bytes[..MAX_STREAM_BYTES], literal("stream_hex"));
    assert_eq!(status.error(), Some(StreamError::Exhausted));
    assert_eq!(status.clone().check(), Err(StreamError::Exhausted));
    challenger
        .observer()
        .put_slice(&literal("next_payload_hex"));
    let _ = read(&mut challenger, 1);
    assert_eq!(status.check(), Err(StreamError::Exhausted));
}

#[test]
fn positive_advance_past_cap_records_exhaustion() {
    let mut challenger = observed();
    let status = challenger.status();
    challenger.sampler().advance(MAX_STREAM_BYTES);
    assert_eq!(status.check(), Ok(()));
    challenger.sampler().advance(1);
    assert_eq!(status.check(), Err(StreamError::Exhausted));
}

#[test]
fn positive_read_before_observation_records_a_sticky_error() {
    let mut challenger = CounterChallenger::default();
    let status = challenger.status();
    let _ = challenger.observer();
    let _ = read(&mut challenger, 1);
    assert_eq!(status.error(), Some(StreamError::BeforeObservation));
    challenger.observer().put_slice(&literal("payload_hex"));
    let _ = read(&mut challenger, 1);
    assert_eq!(status.check(), Err(StreamError::BeforeObservation));
}

#[test]
fn positive_advance_before_observation_records_an_error() {
    let mut challenger = CounterChallenger::default();
    let status = challenger.status();
    challenger.sampler().advance(1);
    assert_eq!(status.check(), Err(StreamError::BeforeObservation));
}

#[test]
fn dropping_after_unconsumed_chunk_and_positive_observation_records_an_error() {
    let mut challenger = observed();
    let status = challenger.status();
    assert!(!challenger.sampler().chunk().is_empty());
    challenger
        .observer()
        .put_slice(&literal("next_payload_hex"));
    drop(challenger);
    assert_eq!(status.error(), Some(StreamError::UnconsumedRead));
    assert_eq!(status.check(), Err(StreamError::UnconsumedRead));
}

#[test]
fn dropping_after_unconsumed_chunk_and_empty_observation_is_legal() {
    let mut challenger = observed();
    let status = challenger.status();
    assert!(!challenger.sampler().chunk().is_empty());
    let _ = challenger.observer();
    drop(challenger);
    assert_eq!(status.error(), None);
    assert_eq!(status.check(), Ok(()));
}

#[test]
fn positive_observation_after_exact_cap_starts_the_next_point() {
    let mut challenger = observed();
    let status = challenger.status();
    assert_eq!(
        read(&mut challenger, MAX_STREAM_BYTES),
        literal("stream_hex")
    );
    challenger
        .observer()
        .put_slice(&literal("next_payload_hex"));
    let pending = literal("after_cap_pending_hex");
    assert_eq!(&pending[..48], literal("base_digest_hex"));
    assert_eq!(&pending[48..56], &[0, 48, 0, 0, 0, 0, 0, 0]);
    assert_eq!(&pending[56..], literal("next_payload_hex"));
    assert_eq!(read(&mut challenger, 96), literal("after_cap_stream_hex"));
    assert_eq!(status.check(), Ok(()));
}

#[test]
fn observation_fragments_with_unread_sampler_visits_equal_concatenation() {
    let mut challenger = CounterChallenger::default();
    let payload = literal("payload_hex");
    challenger.observer().put_slice(&payload[..3]);
    let _ = challenger.sampler();
    challenger.observer().put_slice(&payload[3..9]);
    let _ = challenger.sampler();
    challenger.observer().put_slice(&payload[9..]);
    assert_eq!(read(&mut challenger, 96), literal("stream_hex")[..96]);
    assert_eq!(challenger.status().check(), Ok(()));
}

#[test]
fn field_reads_cross_48_byte_blocks_without_skipping_bytes() {
    let mut challenger = observed();
    let expected = literal("stream_hex");
    assert_eq!(read(&mut challenger, 32), expected[..32]);
    assert_eq!(read(&mut challenger, 32), expected[32..64]);
    assert_eq!(read(&mut challenger, 32), expected[64..96]);
    assert_eq!(challenger.status().check(), Ok(()));
}

#[test]
fn last_chunk_is_bounded_by_remaining_point_capacity() {
    let mut challenger = observed();
    challenger.sampler().advance(MAX_STREAM_BYTES - 7);
    assert_eq!(challenger.sampler().chunk().len(), 7);
    assert_eq!(
        read(&mut challenger, 7),
        literal("stream_hex")[MAX_STREAM_BYTES - 7..]
    );
    assert_eq!(challenger.status().check(), Ok(()));
}

#[test]
fn published_sha256_profile_retains_original_literal_stream() {
    let mut challenger = super::PublishedCounterChallenger::default();
    let payload = literal("payload_hex");
    challenger.observer().put_slice(&payload);
    let mut actual = vec![0; 8192];
    challenger.sampler().copy_to_slice(&mut actual);
    let fixture: Value = serde_json::from_str(include_str!("counter_stream_vectors.json")).unwrap();
    assert_eq!(
        actual,
        hex::decode(fixture["published_sha256_stream_hex"].as_str().unwrap()).unwrap()
    );
    assert_eq!(challenger.status().check(), Ok(()));
}

#[test]
fn advance_that_would_cross_capacity_rejects_without_resetting_status() {
    let mut challenger = observed();
    let status = challenger.status();
    challenger.sampler().advance(MAX_STREAM_BYTES - 1);
    challenger.sampler().advance(2);
    assert_eq!(status.check(), Err(StreamError::Exhausted));
    challenger.observer().put_slice(b"next");
    let _ = read(&mut challenger, 1);
    assert_eq!(status.check(), Err(StreamError::Exhausted));
}

#[test]
#[should_panic]
fn digest_width_mismatch_is_rejected_at_construction() {
    let _ = super::DigestCounterChallenger::<sha2_11::Sha256, 48>::default();
}
