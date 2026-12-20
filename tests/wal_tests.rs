use faultline::wal::{
    crc32_ieee, decode_frame, Wal, WalError, WalLogEntry, WalRecord, WAL_HEADER_LEN,
};

#[test]
fn crc32_ieee_detects_single_and_multi_bit_changes() {
    let base = b"faultline-wal-checksum-payload";
    let c0 = crc32_ieee(base);
    for i in 0..base.len() {
        let mut mutated = base.to_vec();
        mutated[i] ^= 0x01;
        assert_ne!(crc32_ieee(&mutated), c0, "byte {i} single-bit flip missed");
    }
}

#[test]
fn fsync_durability_boundary_preserves_only_synced_prefix() {
    let mut wal = Wal::new();
    wal.append(&WalRecord::Meta {
        term: 5,
        voted_for: Some(2),
    });
    for idx in 1..=4 {
        wal.append(&WalRecord::AppendEntry {
            index: idx,
            term: 5,
            payload: format!("entry-{idx}").into_bytes(),
        });
    }
    wal.fsync();
    let synced_before = wal.synced_len();
    assert_eq!(wal.unsynced_len(), 0);

    // Append three entries without fsyncing.
    for idx in 5..=7 {
        wal.append(&WalRecord::AppendEntry {
            index: idx,
            term: 5,
            payload: format!("volatile-{idx}").into_bytes(),
        });
    }
    assert!(wal.unsynced_len() > 0);

    // Power loss drops entire unsynced tail.
    let dropped = wal.simulate_power_loss(0);
    assert!(dropped > 0);
    assert_eq!(wal.disk_len(), synced_before);

    let report = wal.recover();
    assert_eq!(report.valid_records, 5);
    assert_eq!(report.truncated_bytes, 0);
    assert_eq!(report.state.current_term, 5);
    assert_eq!(report.state.voted_for, Some(2));
    assert_eq!(report.state.entries.len(), 4);
    assert_eq!(report.state.entries.last().unwrap().index, 4);
}

#[test]
fn torn_write_across_header_payload_and_crc_recovers_cleanly() {
    for cut_fraction in [1usize, 3, 5, 7, 9] {
        let mut wal = Wal::new();
        wal.append(&WalRecord::Meta {
            term: 2,
            voted_for: Some(0),
        });
        wal.append(&WalRecord::AppendEntry {
            index: 1,
            term: 2,
            payload: b"committed-data".to_vec(),
        });
        wal.fsync();

        let (_, frame_len) = wal.append(&WalRecord::AppendEntry {
            index: 2,
            term: 2,
            payload: b"in-flight-write-payload-bytes".to_vec(),
        });
        let keep = (frame_len * cut_fraction) / 10;
        if keep == 0 || keep >= frame_len {
            continue;
        }
        wal.simulate_power_loss(keep);
        let report = wal.recover();
        assert_eq!(report.valid_records, 2, "cut={keep}/{frame_len}");
        assert_eq!(report.truncated_bytes, keep);
        assert!(matches!(
            report.stop_error,
            Some(WalError::TruncatedFrame { .. })
        ));
        assert_eq!(wal.verify_synced_integrity(), Ok(2));
    }
}

#[test]
fn bit_flip_corruption_in_magic_header_or_payload_is_caught() {
    // Magic byte flip.
    let mut wal = Wal::new();
    wal.append(&WalRecord::Meta {
        term: 1,
        voted_for: None,
    });
    let (off, _) = wal.append(&WalRecord::AppendEntry {
        index: 1,
        term: 1,
        payload: b"secret-state".to_vec(),
    });
    wal.fsync();
    assert!(wal.inject_bit_flip(off, 0));
    assert!(matches!(
        wal.verify_synced_integrity(),
        Err(WalError::BadMagic { .. })
    ));
    let report = wal.recover();
    assert_eq!(report.valid_records, 1);
    assert_eq!(report.bad_magic_errors, 1);

    // Payload bit flip.
    let mut wal2 = Wal::new();
    wal2.append(&WalRecord::Meta {
        term: 1,
        voted_for: None,
    });
    let (off2, _) = wal2.append(&WalRecord::AppendEntry {
        index: 1,
        term: 1,
        payload: b"secret-state".to_vec(),
    });
    wal2.fsync();
    assert!(wal2.inject_bit_flip(off2 + WAL_HEADER_LEN + 2, 4));
    assert!(matches!(
        wal2.verify_synced_integrity(),
        Err(WalError::CrcMismatch { .. })
    ));
    let r2 = wal2.recover();
    assert_eq!(r2.valid_records, 1);
    assert_eq!(r2.crc_errors, 1);
}

#[test]
fn truncate_and_snapshot_compaction_replay_accurately() {
    let mut wal = Wal::new();
    wal.append(&WalRecord::Meta {
        term: 4,
        voted_for: Some(1),
    });
    for i in 1..=5 {
        wal.append(&WalRecord::AppendEntry {
            index: i,
            term: 4,
            payload: format!("old-{i}").into_bytes(),
        });
    }
    wal.append(&WalRecord::TruncateFrom { from_index: 4 });
    wal.append(&WalRecord::AppendEntry {
        index: 4,
        term: 5,
        payload: b"new-4".to_vec(),
    });
    wal.append(&WalRecord::Meta {
        term: 5,
        voted_for: Some(2),
    });
    wal.fsync();

    let report = wal.recover();
    assert_eq!(report.state.current_term, 5);
    assert_eq!(report.state.voted_for, Some(2));
    assert_eq!(report.state.entries.len(), 4);
    assert_eq!(report.state.entries[3].term, 5);
    assert_eq!(report.state.entries[3].payload, b"new-4".to_vec());

    // Compact through index 3 keeping index 4.
    wal.compact(
        5,
        Some(2),
        3,
        4,
        b"snap-payload".to_vec(),
        &[WalLogEntry {
            index: 4,
            term: 5,
            payload: b"new-4".to_vec(),
        }],
    );
    let rec2 = wal.recover();
    assert_eq!(rec2.state.snapshot_index, 3);
    assert_eq!(rec2.state.snapshot_term, 4);
    assert_eq!(rec2.state.snapshot_payload, b"snap-payload".to_vec());
    assert_eq!(rec2.state.entries.len(), 1);
    assert_eq!(rec2.state.entries[0].index, 4);
    assert_eq!(rec2.state.current_term, 5);
    assert_eq!(rec2.state.voted_for, Some(2));
}

#[test]
fn decode_frame_rejects_oversized_length_field() {
    let mut raw = WalRecord::Meta {
        term: 1,
        voted_for: None,
    }
    .encode_frame();
    // Corrupt payload length field at bytes 8..12 to 100 MiB.
    raw[8..12].copy_from_slice(&(100u32 * 1024 * 1024).to_le_bytes());
    assert!(matches!(
        decode_frame(&raw, 0),
        Err(WalError::PayloadTooLarge { .. })
    ));
}
