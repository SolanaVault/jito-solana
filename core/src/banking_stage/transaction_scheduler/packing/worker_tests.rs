// Runs in the existing worker test fixture; no fixture copies to maintain.
use {super::*, crate::banking_stage::transaction_scheduler::packing::PackingWork};

#[test_case::test_case("committed")]
#[test_case::test_case("cold_committed")]
#[test_case::test_case("cold_deadline_tightened")]
#[test_case::test_case("cold_bam_takeover")]
#[test_case::test_case("cold_bank_frozen")]
#[test_case::test_case("expired")]
#[test_case::test_case("replacement")]
#[test_case::test_case("recording_failure")]
fn test_packing_reservation_worker_handoff(outcome: &str) {
    let (mut frame, worker) = setup_test_frame(false);
    frame.activate_bank();
    let recipient = Pubkey::new_unique();
    let transactions = sanitize_transactions(vec![system_transaction::transfer(
        &frame.mint_keypair,
        &recipient,
        1,
        frame.genesis_config.hash(),
    )]);
    let owner = if outcome == "replacement" {
        Arc::new(Bank::default_for_tests())
    } else {
        frame.bank.clone()
    };
    let cost = QosService::compute_transaction_costs(
        &owner.feature_set,
        transactions.iter(),
        std::iter::repeat(Ok(())),
    )
    .pop()
    .unwrap()
    .unwrap();
    let writes: Vec<_> = transactions[0]
        .account_keys()
        .iter()
        .enumerate()
        .filter_map(|(index, key)| transactions[0].is_writable(index).then_some(*key))
        .collect();
    let reserved = cost.sum();
    {
        let mut tracker = owner.write_cost_tracker().unwrap();
        tracker.try_add(&cost, writes.iter()).unwrap();
        tracker.add_transactions_in_flight(1);
    }
    let mut packing = PackingWork::new(owner.clone(), Instant::now());
    packing.push(cost, writes);
    if outcome.starts_with("cold_") {
        use crate::{
            bam_dependencies::BamConnectionState,
            banking_stage::transaction_scheduler::packing::cold_trial::ColdTrialBank,
        };
        let bam = Arc::new(std::sync::atomic::AtomicU8::new(
            BamConnectionState::Disconnected as u8,
        ));
        let now = Instant::now();
        let trial =
            Arc::new(ColdTrialBank::for_slot(3, now, now + Duration::from_secs(5), &bam).unwrap());
        packing.set_cold_trial(trial.clone(), 1_000);
        if outcome == "cold_deadline_tightened" {
            trial.tighten_cutoff(now + Duration::from_micros(999));
        }
        if outcome == "cold_bank_frozen" {
            frame.bank.freeze();
        }
        if outcome == "cold_bam_takeover" {
            bam.store(BamConnectionState::Connecting as u8, Ordering::Release);
        }
    }
    if outcome == "expired" {
        frame.bank.fill_bank_with_ticks_for_tests();
    }
    if outcome == "recording_failure" {
        frame.record_receiver.shutdown();
    }
    let work = ConsumeWork {
        target_slot: frame.bank.slot(),
        batch_id: TransactionBatchId::new(0),
        ids: vec![0],
        transactions,
        max_ages: vec![MaxAge {
            sanitized_epoch: frame.bank.epoch(),
            alt_invalidation_slot: Slot::MAX,
        }],
        revert_on_error: false,
        respond_with_extra_info: true,
        admission: Some((owner.clone(), smallvec::smallvec![Ok(())])),
        packing: Some(Box::new(packing)),
    };
    if let ProcessingStatus::CouldNotProcess(work) = worker.consume(work).unwrap() {
        worker.retry(work).unwrap();
    }
    let finished = frame
        .consumed_receiver
        .recv_timeout(Duration::from_secs(5))
        .unwrap();
    let started = finished.work.packing.as_ref().unwrap().started;
    let committed = matches!(
        finished.extra_info.as_ref().unwrap()[0],
        TransactionResult::Committed(_)
    );
    assert_eq!(committed, matches!(outcome, "committed" | "cold_committed"));
    if matches!(
        outcome,
        "cold_deadline_tightened" | "cold_bam_takeover" | "cold_bank_frozen"
    ) {
        assert!(matches!(
            finished.extra_info.as_ref().unwrap()[0],
            TransactionResult::NotCommitted(NotCommittedReason::Error(
                solana_transaction_error::TransactionError::CommitCancelled
            ))
        ));
        assert!(finished.retryable_indexes[0].immediately_retryable);
        assert_eq!(frame.bank.get_balance(&recipient), 0);
    }
    assert_eq!(
        started,
        matches!(
            outcome,
            "committed" | "cold_committed" | "recording_failure"
        )
    );
    if started {
        assert!(finished.work.admission.is_none());
        assert_eq!(block_costs(&owner).1, 0);
        assert_eq!(frame.bank.get_balance(&recipient), u64::from(committed));
    } else {
        assert!(finished.work.admission.is_some());
        assert_eq!(block_costs(&owner), (reserved, 1));
    }
    drop(finished);
    let settled = block_costs(&owner);
    assert_eq!(settled.1, 0);
    if committed {
        assert!(settled.0 > 0 && settled.0 <= reserved);
    } else {
        assert_eq!(settled.0, 0);
    }
}
