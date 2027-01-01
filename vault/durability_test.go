package vault

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/bitfsorg/libbitfs-go/method42"
	"github.com/bitfsorg/libbitfs-go/network"
)

// fakeChain accepts each transaction once and rejects double spends.
type fakeChain struct {
	network.MockBlockchainService
	txs   map[string]bool   // accepted txids
	spent map[string]string // outpoint -> spending txid
	// fail, if set, is consulted per broadcast: accept says whether the tx
	// reaches the network, err is what the caller sees.
	fail func() (accept bool, err error)
}

func newFakeChain() *fakeChain {
	c := &fakeChain{txs: map[string]bool{}, spent: map[string]string{}}
	c.BroadcastTxFn = func(_ context.Context, rawHex string) (string, error) {
		accept, failErr := true, error(nil)
		if c.fail != nil {
			accept, failErr = c.fail()
		}
		if accept {
			txid, err := c.accept(rawHex)
			if err != nil || failErr == nil {
				return txid, err
			}
		}
		return "", failErr
	}
	c.GetTxStatusFn = func(_ context.Context, txid string) (*network.TxStatus, error) {
		if c.txs[txid] && c.fail == nil {
			return &network.TxStatus{}, nil
		}
		if c.fail != nil {
			_, err := c.fail()
			return nil, err
		}
		return nil, network.ErrTxNotFound
	}
	return c
}

func (c *fakeChain) accept(rawHex string) (string, error) {
	t, err := transaction.NewTransactionFromHex(rawHex)
	if err != nil {
		return "", fmt.Errorf("%w: %w", network.ErrBroadcastRejected, err)
	}
	txid := t.TxID().String()
	if c.txs[txid] {
		return "", fmt.Errorf("%w: 257: txn-already-known", network.ErrBroadcastRejected)
	}
	for _, in := range t.Inputs {
		if by := c.spent[fmt.Sprintf("%s:%d", in.SourceTXID, in.SourceTxOutIndex)]; by != "" {
			return "", fmt.Errorf("%w: 258: txn-mempool-conflict with %s", network.ErrBroadcastRejected, by)
		}
	}
	for _, in := range t.Inputs {
		c.spent[fmt.Sprintf("%s:%d", in.SourceTXID, in.SourceTxOutIndex)] = txid
	}
	c.txs[txid] = true
	return txid, nil
}

var (
	errTimeout  = fmt.Errorf("%w: i/o timeout", network.ErrConnectionFailed)
	errRejected = fmt.Errorf("%w: fee too low", network.ErrBroadcastRejected)
)

func failWith(accept bool, err error) func() (bool, error) {
	return func() (bool, error) { return accept, err }
}

// newDurableVault returns a funded online vault with a root directory.
func newDurableVault(t *testing.T) (*Vault, *fakeChain) {
	t.Helper()
	v := initTestEngine(t)
	addFeeUTXO(t, v, 10_000_000)
	require.NoError(t, v.State.Save())
	chain := newFakeChain()
	v.Chain = chain
	mkdir(t, v, 0, "/")
	return v, chain
}

// reopen simulates a new process working on the same data directory.
func reopen(t *testing.T, v *Vault) *Vault {
	t.Helper()
	n, err := New(v.DataDir, testPassword)
	require.NoError(t, err)
	n.Chain = v.Chain
	return n
}

func mkdir(t *testing.T, v *Vault, idx uint32, p string) {
	t.Helper()
	_, err := v.Mkdir(&MkdirOpts{VaultIndex: idx, Path: p})
	require.NoError(t, err)
}

func tryPut(t *testing.T, v *Vault, idx uint32, p, content, access string) error {
	t.Helper()
	f := filepath.Join(t.TempDir(), "f")
	require.NoError(t, os.WriteFile(f, []byte(content), 0600))
	_, err := v.PutFile(&PutOpts{VaultIndex: idx, LocalFile: f, RemotePath: p, Access: access})
	return err
}

func put(t *testing.T, v *Vault, p, content, access string) {
	t.Helper()
	require.NoError(t, tryPut(t, v, 0, p, content, access))
}

func read(v *Vault, idx uint32, p string) (string, error) {
	r, _, err := v.Cat(&CatOpts{VaultIndex: idx, Path: p})
	if err != nil {
		return "", err
	}
	b, err := io.ReadAll(r)
	return string(b), err
}

func requireContent(t *testing.T, v *Vault, p, want string) {
	t.Helper()
	got, err := read(v, 0, p)
	require.NoError(t, err, p)
	require.Equal(t, want, got, p)
}

func requireGone(t *testing.T, v *Vault, p string) {
	t.Helper()
	_, err := read(v, 0, p)
	require.ErrorContains(t, err, "not found", p)
}

func blobCount(t *testing.T, v *Vault) int {
	t.Helper()
	l, err := v.Store.List()
	require.NoError(t, err)
	return len(l)
}

func requireNoPending(t *testing.T, v *Vault) {
	t.Helper()
	_, err := os.Stat(v.pendingPath())
	require.True(t, os.IsNotExist(err), "journal should be gone")
}

// --- content storage ---

func TestContent_IdenticalPlaintextDoesNotCollide(t *testing.T) {
	for _, access := range []string{"private", "free"} {
		t.Run(access, func(t *testing.T) {
			v, _ := newDurableVault(t)
			put(t, v, "/a", "same", access)
			put(t, v, "/b", "same", access)
			_, err := v.Copy(&CopyOpts{SrcPath: "/a", DstPath: "/c"})
			require.NoError(t, err)
			v = reopen(t, v)
			for _, p := range []string{"/a", "/b", "/c"} {
				requireContent(t, v, p, "same")

				n := v.State.FindNodeByPath(p)
				ct, err := v.NodeContent(mustDecodeHex(n.PubKeyHex), mustDecodeHex(n.KeyHash))
				require.NoError(t, err)
				if access == "free" { // what a remote reader does
					_, err = method42.Decrypt(ct, nil, mustDecompressPubKey(n.PubKeyHex), mustDecodeHex(n.KeyHash), method42.AccessFree)
					require.NoError(t, err)
				}
			}
		})
	}
}

func TestContent_NodeContentRejectsWrongOrDeletedNode(t *testing.T) {
	v, _ := newDurableVault(t)
	put(t, v, "/a", "one", "free")
	put(t, v, "/b", "two", "free")
	a, b := v.State.FindNodeByPath("/a"), v.State.FindNodeByPath("/b")
	pn, kh := mustDecodeHex(a.PubKeyHex), mustDecodeHex(a.KeyHash)

	_, err := v.NodeContent(mustDecodeHex(b.PubKeyHex), kh)
	require.Error(t, err)

	_, err = v.ContentByKeyHash(kh)
	require.NoError(t, err)
	_, err = v.Remove(&RemoveOpts{Path: "/a"})
	require.NoError(t, err)
	_, err = v.NodeContent(pn, kh)
	require.Error(t, err)
	_, err = v.ContentByKeyHash(kh)
	require.Error(t, err)
}

func TestContent_FailedWriteKeepsOriginal(t *testing.T) {
	ops := map[string]func(*Vault) error{
		"move": func(v *Vault) error {
			_, err := v.Move(&MoveOpts{SrcPath: "/a", DstPath: "/d/a"})
			return err
		},
		"encrypt": func(v *Vault) error { _, err := v.EncryptNode(&EncryptOpts{Path: "/a"}); return err },
		"decrypt": func(v *Vault) error { _, err := v.DecryptNode(&DecryptOpts{Path: "/p"}); return err },
		"copy":    func(v *Vault) error { _, err := v.Copy(&CopyOpts{SrcPath: "/a", DstPath: "/c"}); return err },
	}
	for name, op := range ops {
		t.Run(name, func(t *testing.T) {
			v, chain := newDurableVault(t)
			mkdir(t, v, 0, "/d")
			put(t, v, "/a", "only copy", "free")
			put(t, v, "/p", "secret", "private")
			blobs := blobCount(t, v)

			chain.fail = failWith(false, errRejected)
			// The rejection must be definite, so the status probe says "not found".
			chain.GetTxStatusFn = func(context.Context, string) (*network.TxStatus, error) { return nil, network.ErrTxNotFound }
			err := op(v)
			require.ErrorIs(t, err, network.ErrBroadcastRejected)
			require.NotErrorIs(t, err, ErrBroadcastPending)
			requireNoPending(t, v)
			assert.Equal(t, blobs, blobCount(t, v), "no orphaned blob")

			for _, x := range []*Vault{v, reopen(t, v)} {
				requireContent(t, x, "/a", "only copy")
				requireContent(t, x, "/p", "secret")
			}

			// The same operation works once the network accepts it.
			chain.fail = nil
			require.NoError(t, op(v))
		})
	}
}

// --- paths ---

func TestPath_RemoveThenRecreate(t *testing.T) {
	v, _ := newDurableVault(t)
	put(t, v, "/a", "v1", "private")
	_, err := v.Remove(&RemoveOpts{Path: "/a"})
	require.NoError(t, err)
	requireGone(t, v, "/a")
	requireGone(t, reopen(t, v), "/a")

	put(t, v, "/a", "v2", "private")
	for i := 0; i < 100; i++ { // map iteration order used to decide this
		requireContent(t, v, "/a", "v2")
	}
	requireContent(t, reopen(t, v), "/a", "v2")
}

func TestPath_RenameDirectoryMovesDescendants(t *testing.T) {
	v, _ := newDurableVault(t)
	mkdir(t, v, 0, "/old")
	mkdir(t, v, 0, "/old/sub")
	put(t, v, "/old/sub/f", "x", "private")
	_, err := v.Move(&MoveOpts{SrcPath: "/old", DstPath: "/new"})
	require.NoError(t, err)

	for _, x := range []*Vault{v, reopen(t, v)} {
		requireContent(t, x, "/new/sub/f", "x")
		requireGone(t, x, "/old/sub/f")
		assert.Equal(t, "/new/sub/f", x.State.FindNodeByPath("/new/sub/f").Path)
	}
	put(t, v, "/new/sub/g", "y", "private") // directory stays usable
	requireContent(t, v, "/new/sub/g", "y")
}

func TestPath_VaultsAreSeparate(t *testing.T) {
	v := initTestEngine(t)
	_, err := v.Wallet.CreateVault(v.WState, "second")
	require.NoError(t, err)
	addFeeUTXO(t, v, 10_000_000)
	for idx := uint32(0); idx < 2; idx++ {
		mkdir(t, v, idx, "/")
		mkdir(t, v, idx, "/docs")
		require.NoError(t, tryPut(t, v, idx, "/docs/f", fmt.Sprintf("vault %d", idx), "private"))
	}
	for i := 0; i < 50; i++ {
		for idx := uint32(0); idx < 2; idx++ {
			got, err := read(v, idx, "/docs/f")
			require.NoError(t, err)
			require.Equal(t, fmt.Sprintf("vault %d", idx), got)
		}
	}
	_, err = v.Remove(&RemoveOpts{VaultIndex: 1, Path: "/docs/f"})
	require.NoError(t, err)
	_, err = read(v, 1, "/docs/f")
	require.Error(t, err)
	requireContent(t, v, "/docs/f", "vault 0")
}

func TestPath_RemovingOneHardLinkKeepsTheOther(t *testing.T) {
	v, _ := newDurableVault(t)
	mkdir(t, v, 0, "/d")
	put(t, v, "/a", "x", "private")
	_, err := v.Link(&LinkOpts{TargetPath: "/a", LinkPath: "/b"})
	require.NoError(t, err)
	requireContent(t, v, "/b", "x")

	_, err = v.Move(&MoveOpts{SrcPath: "/a", DstPath: "/d/a"})
	require.ErrorContains(t, err, "hard links")

	_, err = v.Remove(&RemoveOpts{Path: "/a"})
	require.NoError(t, err)
	for _, x := range []*Vault{v, reopen(t, v)} {
		requireGone(t, x, "/a")
		requireContent(t, x, "/b", "x")
	}
	_, err = v.Remove(&RemoveOpts{Path: "/b"})
	require.NoError(t, err)
	requireGone(t, v, "/b")
}

// --- state written by older versions ---

func TestLegacyState_IsRepairedOnLoad(t *testing.T) {
	v, _ := newDurableVault(t)
	mkdir(t, v, 0, "/new")
	put(t, v, "/new/f", "x", "private")
	put(t, v, "/gone", "y", "private")
	gone := v.State.FindNodeByPath("/gone")
	_, err := v.Remove(&RemoveOpts{Path: "/gone"})
	require.NoError(t, err)

	// Old versions left the removed node's path and the pre-rename path behind.
	gone = v.State.GetNode(gone.PubKeyHex)
	gone.Path, gone.Deleted = "/gone", false
	v.State.FindNodeByPath("/new/f").Path = "/old/f"
	require.NoError(t, v.State.Save())

	v = reopen(t, v)
	requireGone(t, v, "/gone")
	requireGone(t, v, "/old/f")
	requireContent(t, v, "/new/f", "x")
	assert.Equal(t, "/new/f", v.State.FindNodeByPath("/new/f").Path)
	assert.True(t, v.State.GetNode(gone.PubKeyHex).Deleted)
}

func TestLegacyContent_OverwrittenBlobIsRecovered(t *testing.T) {
	v, _ := newDurableVault(t)
	put(t, v, "/a", "same", "private")
	put(t, v, "/b", "same", "free")
	put(t, v, "/c", "failed encrypt", "private")

	// Rewrite to the old layout: one slot per key_hash, last writer wins.
	for _, p := range []string{"/a", "/b", "/c"} {
		n := v.State.FindNodeByPath(p)
		ct, err := v.nodeCiphertext(n)
		require.NoError(t, err)
		require.NoError(t, v.Store.Put(mustDecodeHex(n.KeyHash), ct))
		require.NoError(t, v.Store.Delete(mustDecodeHex(n.ContentID)))
		n.ContentID = ""
	}
	v.State.FindNodeByPath("/c").Access = "free" // encrypt overwrote the blob, broadcast failed
	require.NoError(t, v.State.Save())

	v = reopen(t, v)
	requireContent(t, v, "/a", "same")
	requireContent(t, v, "/b", "same")
	requireContent(t, v, "/c", "failed encrypt")

	// Rewriting one sharer must not take the shared slot from the other.
	_, err := v.DecryptNode(&DecryptOpts{Path: "/a"})
	require.NoError(t, err)
	requireContent(t, v, "/a", "same")
	requireContent(t, v, "/b", "same")
}

// --- broadcast and persistence ---

func TestFirstPutIntoMissingDirectoryDoesNotLockWallet(t *testing.T) {
	v := initTestEngine(t)
	addFeeUTXO(t, v, 10_000_000)
	require.NoError(t, v.State.Save())
	v.Chain = newFakeChain()

	require.ErrorContains(t, tryPut(t, v, 0, "/docs/f", "x", "private"), "not found")
	for _, x := range []*Vault{v, reopen(t, v)} {
		require.NotNil(t, x.State.FindNodeByPath("/"), "broadcast root must be recorded")
	}
	v = reopen(t, v)
	mkdir(t, v, 0, "/docs")
	put(t, v, "/docs/f", "x", "private")
	requireContent(t, v, "/docs/f", "x")
}

func TestBroadcast_AcceptedButReportedAsFailed(t *testing.T) {
	v, chain := newDurableVault(t)
	chain.fail = failWith(true, errTimeout)
	err := tryPut(t, v, 0, "/a", "x", "private")
	require.ErrorIs(t, err, ErrBroadcastPending)
	requireGone(t, v, "/a") // not claimed until confirmed

	// Still unreachable: writes refuse instead of double-spending.
	chain.fail = failWith(false, errTimeout)
	require.ErrorIs(t, tryPut(t, v, 0, "/b", "y", "private"), ErrBroadcastPending)

	chain.fail = nil
	v = reopen(t, v)
	put(t, v, "/b", "y", "private")
	requireNoPending(t, v)
	requireContent(t, v, "/a", "x")
	requireContent(t, v, "/b", "y")
}

func TestBroadcast_ErrorHidesAcceptedTx(t *testing.T) {
	v, chain := newDurableVault(t)
	chain.fail = failWith(true, errTimeout)
	chain.GetTxStatusFn = func(_ context.Context, txid string) (*network.TxStatus, error) {
		if chain.txs[txid] {
			return &network.TxStatus{}, nil
		}
		return nil, network.ErrTxNotFound
	}
	put(t, v, "/a", "x", "private") // status lookup settles it immediately
	requireNoPending(t, v)
	requireContent(t, reopen(t, v), "/a", "x")
}

func TestBroadcast_NeverSentIsRetried(t *testing.T) {
	v, chain := newDurableVault(t)
	chain.fail = failWith(false, errTimeout)
	require.ErrorIs(t, tryPut(t, v, 0, "/a", "x", "private"), ErrBroadcastPending)
	chain.fail = nil
	mkdir(t, v, 0, "/d")
	requireContent(t, v, "/a", "x")
}

func TestBroadcast_PendingThenRejectedIsDiscarded(t *testing.T) {
	v, chain := newDurableVault(t)
	blobs := blobCount(t, v)
	chain.fail = failWith(false, errTimeout)
	require.ErrorIs(t, tryPut(t, v, 0, "/a", "x", "private"), ErrBroadcastPending)

	chain.fail = nil
	good := chain.BroadcastTxFn
	first := true
	chain.BroadcastTxFn = func(ctx context.Context, raw string) (string, error) {
		if first {
			first = false
			return "", errRejected
		}
		return good(ctx, raw)
	}
	mkdir(t, v, 0, "/d")
	requireNoPending(t, v)
	requireGone(t, v, "/a")
	assert.Equal(t, blobs, blobCount(t, v))
	put(t, v, "/a", "x", "private")
	requireContent(t, v, "/a", "x")
}

func TestBroadcast_CrashBeforeSave(t *testing.T) {
	v, _ := newDurableVault(t)
	before, err := os.ReadFile(filepath.Join(v.DataDir, "nodes.json"))
	require.NoError(t, err)
	var journal []byte
	good := v.Chain.(*fakeChain).BroadcastTxFn
	v.Chain.(*fakeChain).BroadcastTxFn = func(ctx context.Context, raw string) (string, error) {
		journal, err = os.ReadFile(v.pendingPath())
		require.NoError(t, err, "journal must exist before broadcasting")
		return good(ctx, raw)
	}
	put(t, v, "/a", "x", "private")

	// Put the disk back to how it looked right after the broadcast.
	require.NoError(t, os.WriteFile(filepath.Join(v.DataDir, "nodes.json"), before, 0600))
	require.NoError(t, os.WriteFile(v.pendingPath(), journal, 0600))

	v = reopen(t, v)
	v.Chain.(*fakeChain).BroadcastTxFn = good
	mkdir(t, v, 0, "/d")
	requireContent(t, v, "/a", "x")
}

func TestBroadcast_PendingNeedsNetwork(t *testing.T) {
	v, chain := newDurableVault(t)
	chain.fail = failWith(false, errTimeout)
	require.Error(t, tryPut(t, v, 0, "/a", "x", "private"))
	v.Chain = nil
	_, err := v.Mkdir(&MkdirOpts{Path: "/d"})
	require.ErrorIs(t, err, ErrBroadcastPending)
}

func TestRefreshFeeUTXOs_PersistsAndDropsSpent(t *testing.T) {
	v := initTestEngine(t)
	addFeeUTXO(t, v, 5000) // tracked, but the network says it is spent
	stale := v.State.UTXOs[0]
	v.State.AddUTXO(&UTXOState{TxID: "ee", Amount: 7, PubKeyHex: stale.PubKeyHex, Type: "fee"}) // unlisted but not provably spent
	require.NoError(t, v.State.Save())

	fresh := hex.EncodeToString(make([]byte, 32))
	v.Chain = &network.MockBlockchainService{
		ListUnspentFn: func(context.Context, string) ([]*network.UTXO, error) {
			return []*network.UTXO{{TxID: fresh, Vout: 1, Amount: 1_000_000, ScriptPubKey: stale.ScriptPubKey}}, nil
		},
		GetUTXOFn: func(_ context.Context, txid string, _ uint32) (*network.UTXO, error) {
			if txid == stale.TxID {
				return nil, network.ErrTxNotFound
			}
			return nil, errors.New("unavailable")
		},
	}
	require.NoError(t, v.RefreshFeeUTXOs(context.Background(), "addr", stale.PubKeyHex, 0, 0))

	got := map[string]uint64{}
	for _, u := range reopen(t, v).State.UTXOs {
		got[u.TxID] = u.Amount
	}
	assert.Equal(t, map[string]uint64{fresh: 1_000_000, "ee": 7}, got)
}

func TestWalletState_CloseKeepsOtherProcessChanges(t *testing.T) {
	a := initTestEngine(t)
	b := reopen(t, a)
	_, err := b.Wallet.CreateVault(b.WState, "from-b")
	require.NoError(t, err)
	b.WState.NextReceiveIndex = 5
	require.NoError(t, b.Close())

	a.WState.NextChangeIndex = 3
	require.NoError(t, a.Close())

	c := reopen(t, a)
	_, err = c.ResolveVaultIndex("from-b")
	require.NoError(t, err)
	assert.EqualValues(t, 5, c.WState.NextReceiveIndex)
	assert.EqualValues(t, 3, c.WState.NextChangeIndex)
}

func TestWalletState_ChangeIndexSavedWithEachWrite(t *testing.T) {
	v, _ := newDurableVault(t)
	mkdir(t, v, 0, "/d")
	assert.Equal(t, v.WState.NextChangeIndex, reopen(t, v).WState.NextChangeIndex)
}
