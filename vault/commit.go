package vault

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/bitfsorg/libbitfs-go/network"
	"github.com/bitfsorg/libbitfs-go/spv"
	"github.com/bitfsorg/libbitfs-go/tx"
)

// ErrBroadcastPending is returned when a transaction was handed to the network
// but it is not known whether it was accepted (timeout, dropped connection).
// The transaction and the state it produces are kept in a journal; the next
// write operation re-broadcasts it and either applies or discards it.
var ErrBroadcastPending = errors.New("broadcast outcome unknown")

// pendingFile is the journal written before a transaction is broadcast.
const pendingFile = "pending_tx.json"

// pendingTx is the on-disk journal entry for a transaction being broadcast.
type pendingTx struct {
	TxID       string      `json:"txid"`
	RawTx      string      `json:"raw_tx"`
	State      *LocalState `json:"state"` // state to adopt once the tx is accepted
	NewBlobs   []string    `json:"new_blobs,omitempty"`
	StaleBlobs []string    `json:"stale_blobs,omitempty"`
}

// writeOp collects the side effects of a write operation. Operations mutate
// v.State in memory and queue their transaction; commit broadcasts it and makes
// everything durable, or rolls all of it back.
type writeOp struct {
	before     *LocalState
	txID       string
	rawTx      string
	newBlobs   []string // written by this op; deleted on rollback
	staleBlobs []string // superseded by this op; deleted after commit
}

// queueTx schedules a signed transaction for broadcast at commit.
func (v *Vault) queueTx(rawTxHex string, result *tx.BatchResult) {
	v.op.rawTx = rawTxHex
	v.op.txID = internalToDisplay(result.TxID)
}

// withWriteLock executes fn while holding an exclusive vault lock.
// It reloads state before fn, and commits (broadcast, then save) after fn
// returns a nil error.
func (v *Vault) withWriteLock(fn func() error) error {
	return v.locked(func() error {
		v.op = &writeOp{before: v.State.clone()}
		defer func() { v.op = nil }()

		if err := fn(); err != nil {
			v.deleteBlobs(v.op.newBlobs)
			return err
		}
		return v.commit()
	})
}

// UpdateState runs fn on freshly loaded state under the vault lock and saves
// the result. Use it for state changes that do not involve a transaction.
func (v *Vault) UpdateState(fn func(*LocalState) error) error {
	if v.DataDir == "" {
		return fn(v.State) // in-memory vault
	}
	return v.locked(func() error {
		if err := fn(v.State); err != nil {
			return err
		}
		return v.State.Save()
	})
}

// locked acquires the vault lock, reloads state, resolves any transaction left
// pending by an earlier operation, and runs fn.
func (v *Vault) locked(fn func() error) error {
	fl, err := acquireLock(filepath.Join(v.DataDir, "vault.lock"))
	if err != nil {
		return fmt.Errorf("vault lock: %w", err)
	}
	defer releaseLock(fl)

	// Reload latest state to prevent stale reads.
	if err := v.State.Reload(); err != nil {
		return fmt.Errorf("reload state: %w", err)
	}
	if err := v.resolvePending(); err != nil {
		return err
	}
	return fn()
}

// checkpoint commits the work queued so far and continues the same operation.
// Used when one operation needs two transactions: once the first has been
// broadcast its state must survive even if the second never happens.
func (v *Vault) checkpoint() error {
	if err := v.commit(); err != nil {
		return err
	}
	v.op = &writeOp{before: v.State.clone()}
	return nil
}

// commit broadcasts the queued transaction (if any, and if online) and saves
// state. On failure the in-memory state is rolled back.
func (v *Vault) commit() error {
	op := v.op
	journaled := false

	if op.rawTx != "" && v.Chain != nil {
		p := &pendingTx{
			TxID: op.txID, RawTx: op.rawTx, State: v.State,
			NewBlobs: op.newBlobs, StaleBlobs: op.staleBlobs,
		}
		if err := v.writePending(p); err != nil {
			v.deleteBlobs(op.newBlobs)
			v.State.restore(op.before)
			return err
		}
		journaled = true

		switch outcome, err := v.broadcastTracked(op.txID, op.rawTx); outcome {
		case txRejected:
			v.State.restore(op.before)
			if rmErr := v.removePending(); rmErr != nil {
				return errors.Join(fmt.Errorf("vault: broadcast: %w", err), rmErr)
			}
			v.deleteBlobs(op.newBlobs)
			return fmt.Errorf("vault: broadcast: %w", err)
		case txUnknown:
			v.State.restore(op.before)
			return fmt.Errorf("vault: %w (txid %s): %w; the next write will retry it", ErrBroadcastPending, op.txID, err)
		case txAccepted:
		}
	}

	// From here the transaction is on the network. If saving fails the journal
	// stays behind and the next write applies it.
	if err := v.State.Save(); err != nil {
		return err
	}
	if err := v.persistWalletState(); err != nil {
		return err
	}
	if journaled {
		if err := v.removePending(); err != nil {
			return err
		}
	}
	v.deleteBlobs(op.staleBlobs)
	return nil
}

// resolvePending settles a transaction whose broadcast outcome was unknown,
// or whose process died before saving state.
func (v *Vault) resolvePending() error {
	data, err := os.ReadFile(v.pendingPath())
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("vault: read pending transaction: %w", err)
	}
	var p pendingTx
	if err := json.Unmarshal(data, &p); err != nil || p.State == nil {
		return fmt.Errorf("vault: pending transaction file %s is unreadable: %w", v.pendingPath(), err)
	}
	if v.Chain == nil {
		return fmt.Errorf("vault: %w (txid %s); connect to the network to resolve it", ErrBroadcastPending, p.TxID)
	}

	// Broadcasting the same transaction again is idempotent.
	outcome, bErr := v.broadcastTracked(p.TxID, p.RawTx)
	switch outcome {
	case txUnknown:
		return fmt.Errorf("vault: %w (txid %s): %w", ErrBroadcastPending, p.TxID, bErr)
	case txRejected:
		if err := v.removePending(); err != nil {
			return err
		}
		v.deleteBlobs(p.NewBlobs)
		return nil
	}

	p.State.normalize()
	v.State.restore(p.State)
	if err := v.State.Save(); err != nil {
		return err
	}
	if err := v.removePending(); err != nil {
		return err
	}
	v.deleteBlobs(p.StaleBlobs)
	return nil
}

type txOutcome int

const (
	txAccepted txOutcome = iota
	txRejected           // definitely not accepted; safe to roll back
	txUnknown            // may or may not have been accepted
)

// broadcastTracked broadcasts a transaction and classifies the result.
func (v *Vault) broadcastTracked(txid, rawTxHex string) (txOutcome, error) {
	ctx := context.Background()
	_, err := v.BroadcastTx(ctx, rawTxHex)
	if err == nil {
		return txAccepted, nil
	}
	if isAlreadyKnown(err) {
		v.storeBroadcastTx(txid, rawTxHex)
		return txAccepted, nil
	}

	// The error may hide an accepted transaction; ask the network.
	status, statusErr := v.Chain.GetTxStatus(ctx, txid)
	if statusErr == nil && status != nil {
		v.storeBroadcastTx(txid, rawTxHex)
		return txAccepted, nil
	}

	definite := errors.Is(err, network.ErrBroadcastRejected) || errors.Is(err, network.ErrAuthFailed)
	if !definite || isTransportError(err) || isTransportError(statusErr) {
		return txUnknown, err
	}
	return txRejected, err
}

// isTransportError reports whether err says nothing about the transaction itself.
func isTransportError(err error) bool {
	return errors.Is(err, network.ErrConnectionFailed) ||
		errors.Is(err, network.ErrInvalidResponse) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, context.Canceled)
}

// isAlreadyKnown recognizes node replies meaning the same transaction has
// already been accepted.
func isAlreadyKnown(err error) bool {
	msg := strings.ToLower(err.Error())
	for _, s := range []string{
		"txn-already-known",
		"txn-already-in-mempool",
		"already in the mempool",
		"already in block chain",
		"already in utxo set",
	} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

// storeBroadcastTx records a broadcast tx for later proof backfill (best-effort).
func (v *Vault) storeBroadcastTx(txid, rawTxHex string) {
	if v.SPVStore == nil {
		return
	}
	rawTx, err := hex.DecodeString(rawTxHex)
	if err != nil {
		return
	}
	if txidBytes := displayHexToInternal(txid); len(txidBytes) == 32 {
		// Ignore duplicate errors (tx may already be stored).
		_ = v.SPVStore.Txs().PutTx(&spv.StoredTx{TxID: txidBytes, RawTx: rawTx})
	}
}

func (v *Vault) pendingPath() string { return filepath.Join(v.DataDir, pendingFile) }

func (v *Vault) writePending(p *pendingTx) error {
	data, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("vault: marshal pending transaction: %w", err)
	}
	if err := writeFileAtomic(v.pendingPath(), data); err != nil {
		return fmt.Errorf("vault: write pending transaction: %w", err)
	}
	return nil
}

func (v *Vault) removePending() error {
	if err := os.Remove(v.pendingPath()); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("vault: remove pending transaction: %w", err)
	}
	return nil
}

// writeFileAtomic writes data to path via fsynced tmp file + rename.
func writeFileAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cErr := f.Close(); err == nil {
		err = cErr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}
