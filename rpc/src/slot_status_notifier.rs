use {
    solana_clock::Slot,
    solana_runtime::bank::BankId,
    std::sync::{Arc, RwLock},
};

pub trait SlotStatusNotifierInterface {
    /// Notified when a slot is optimistically confirmed
    fn notify_slot_confirmed(&self, slot: Slot, parent: Option<Slot>, bank_id: BankId);

    /// Notified when a slot is marked frozen.
    fn notify_slot_processed(&self, slot: Slot, parent: Option<Slot>, bank_id: BankId);

    /// Notified when a slot is rooted.
    fn notify_slot_rooted(&self, slot: Slot, parent: Option<Slot>, bank_id: BankId);

    /// Notified when the first shred is received for a slot.
    fn notify_first_shred_received(&self, slot: Slot);

    /// Notified when the slot is completed.
    fn notify_completed(&self, slot: Slot);

    /// Notified when the slot has bank created.
    fn notify_created_bank(&self, slot: Slot, parent: Slot, bank_id: BankId);

    /// Notified when a concrete bank is marked dead. A replacement bank at the same slot
    /// may still be replayed successfully.
    fn notify_dead_bank(&self, slot: Slot, parent: Slot, bank_id: BankId, error: String);

    /// Notified when slots are predicted to be pruned (early notification at fork switch).
    /// This may be wrong if the fork choice switches back. Each entry is (slot, parent_slot).
    fn notify_slots_pruned_predicted(&self, slots: &[(Slot, Option<Slot>)]);

    /// Notified when slots are confirmed pruned at set_root time (guaranteed).
    /// Each entry is (slot, parent_slot) for the pruned bank.
    fn notify_slots_pruned_confirmed(&self, slots: &[(Slot, Option<Slot>)]);

    /// Concrete bank identities prevent a delayed prune from retiring a same-slot replacement.
    fn notify_banks_pruned_confirmed(&self, banks: &[(Slot, Option<Slot>, BankId)]) {
        let slots = banks
            .iter()
            .map(|(slot, parent, _)| (*slot, *parent))
            .collect::<Vec<_>>();
        self.notify_slots_pruned_confirmed(&slots);
    }
}

pub type SlotStatusNotifier = Arc<RwLock<dyn SlotStatusNotifierInterface + Sync + Send>>;
