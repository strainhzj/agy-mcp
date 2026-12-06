package manager

// MarkCollected records that a tool handler has the job's terminal outcome in
// hand and is returning it, so a later hook-wait wake would carry nothing new
// (issue #194). Delivery to the client is not confirmed. Callers must invoke it
// only once the outcome is in hand: the marker suppresses a wake, so writing it
// early loses one.
// Status and WaitTerminal never write it themselves, because hook-wait reads
// through them and would otherwise suppress its own wake.
//
// The write is best effort for the caller: a failure leaves the marker absent,
// which only means a redundant wake.
func (m *Manager) MarkCollected(id string) error {
	// A mutating marker must not be written for a foreign job: it changes the
	// wake behavior a supervisor of another instance may still be serving.
	if err := m.ownershipRefused(id); err != nil {
		return err
	}
	return m.store.MarkCollected(id)
}

// Collected reports whether MarkCollected was recorded for the job.
func (m *Manager) Collected(id string) bool {
	return m.store.Collected(id)
}

// MarkDismissed records that a client asked the job to stop. Unlike
// MarkCollected it says nothing about the outcome, so hook-wait honours it only
// when the job ends cancelled. The write is best effort for the caller: a
// failure leaves the marker absent, which only means a redundant wake.
func (m *Manager) MarkDismissed(id string) error {
	if err := m.ownershipRefused(id); err != nil {
		return err
	}
	return m.store.MarkDismissed(id)
}

// Dismissed reports whether MarkDismissed was recorded for the job.
func (m *Manager) Dismissed(id string) bool {
	return m.store.Dismissed(id)
}

// MarkCollectedForCaller is the caller-scoped collected marker (design
// section 4.5): a cross-caller read with read_all must not write the owner's
// marker, so a non-owner read silently skips it (the marker is best effort
// and skipping costs one redundant wake, never a lost one). An unscoped call
// is the v1 shape and passes through.
func (m *Manager) MarkCollectedForCaller(scope CallerScope, id string) {
	if scope.Caller == "" {
		_ = m.MarkCollected(id)
		return
	}
	meta, err := m.store.Load(id)
	if err != nil || meta.Caller != scope.Caller {
		return
	}
	_ = m.MarkCollected(id)
}
