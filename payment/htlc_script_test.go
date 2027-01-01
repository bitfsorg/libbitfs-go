package payment

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"math/big"
	"os"
	"testing"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	bsvhash "github.com/bsv-blockchain/go-sdk/primitives/hash"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/script/interpreter"
	"github.com/bsv-blockchain/go-sdk/transaction"
	sighash "github.com/bsv-blockchain/go-sdk/transaction/sighash"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/bitfsorg/libbitfs-go/method42"
)

// These tests execute the HTLC script. The cases are also written to
// testdata/htlc_vectors.json so that other implementations can check that they
// build the same script and agree on every spend. Regenerate with:
//
//	go test ./payment -run TestHTLCVectors -update-vectors
var updateVectors = flag.Bool("update-vectors", false, "rewrite testdata/htlc_vectors.json")

const (
	testRefundHeight = 950072
	vectorAmount     = 20000
)

// runScript executes input 0 of tx against its source output. Note that the
// interpreter does not check whether nLockTime has been reached.
func runScript(tx *transaction.Transaction) error {
	return interpreter.NewEngine().Execute(
		interpreter.WithTx(tx, 0, tx.Inputs[0].SourceTxOutput()),
		interpreter.WithForkID(), interpreter.WithAfterGenesis())
}

type htlcFixture struct {
	buyer, seller     *ec.PrivateKey
	fileTxID, capsule []byte
	params            *HTLCParams
	lock              []byte
}

func newHTLCFixture(t *testing.T) *htlcFixture {
	t.Helper()
	key := func(b byte) *ec.PrivateKey {
		k, _ := ec.PrivateKeyFromBytes(bytes.Repeat([]byte{b}, 32))
		return k
	}
	f := &htlcFixture{
		buyer: key(0x11), seller: key(0x22),
		fileTxID: bytes.Repeat([]byte{0x33}, 32), capsule: bytes.Repeat([]byte{0x44}, 32),
	}
	capsuleHash, err := method42.ComputeCapsuleHash(f.fileTxID, f.capsule)
	require.NoError(t, err)
	f.params = &HTLCParams{
		BuyerPubKey:  f.buyer.PubKey().Compressed(),
		SellerPubKey: f.seller.PubKey().Compressed(),
		SellerAddr:   f.seller.PubKey().Hash(),
		CapsuleHash:  capsuleHash,
		Amount:       vectorAmount,
		RefundHeight: testRefundHeight,
		InvoiceID:    bytes.Repeat([]byte{0x55}, InvoiceIDLen),
	}
	f.lock, err = BuildHTLC(f.params)
	require.NoError(t, err)
	return f
}

// spendTx builds an unsigned transaction spending the fixture's HTLC.
func (f *htlcFixture) spendTx(t *testing.T, lockTime, sequence uint32, out uint64) *transaction.Transaction {
	t.Helper()
	txid, err := chainhash.NewHash(bytes.Repeat([]byte{0x66}, 32))
	require.NoError(t, err)
	tx := transaction.NewTransaction()
	tx.LockTime = lockTime
	tx.AddInput(&transaction.TransactionInput{SourceTXID: txid, SequenceNumber: sequence})
	tx.Inputs[0].SetSourceTxOutput(&transaction.TransactionOutput{
		Satoshis: vectorAmount, LockingScript: script.NewFromBytes(f.lock),
	})
	outScript, err := buildP2PKHLockScript(f.buyer.PubKey().Hash())
	require.NoError(t, err)
	tx.AddOutput(&transaction.TransactionOutput{Satoshis: out, LockingScript: outScript})
	return tx
}

func preimageOf(t *testing.T, tx *transaction.Transaction) []byte {
	t.Helper()
	p, err := tx.CalcInputPreimage(0, sighash.AllForkID)
	require.NoError(t, err)
	return p
}

// unlock signs input 0 and pushes <sig> <pubkey> <extra...> <branch>.
func unlock(t *testing.T, tx *transaction.Transaction, key *ec.PrivateKey, branch byte, extra ...[]byte) {
	t.Helper()
	sig, err := key.Sign(bsvhash.Sha256d(preimageOf(t, tx)))
	require.NoError(t, err)
	s := &script.Script{}
	for _, d := range append([][]byte{appendSighashFlag(sig.Serialize()), key.PubKey().Compressed()}, extra...) {
		require.NoError(t, s.AppendPushData(d))
	}
	require.NoError(t, s.AppendOpcodes(branch))
	tx.Inputs[0].UnlockingScript = s
}

// refund builds a refund with arbitrary fields, doing everything an attacker
// could to satisfy the script: it varies the output amount until the preimage
// has the form the script needs.
func (f *htlcFixture) refund(t *testing.T, key *ec.PrivateKey, lockTime, sequence uint32) *transaction.Transaction {
	t.Helper()
	for out := uint64(vectorAmount - 100); out > 0; out-- {
		tx := f.spendTx(t, lockTime, sequence, out)
		if p := preimageOf(t, tx); covenantAccepts(bsvhash.Sha256d(p)) {
			unlock(t, tx, key, script.OpFALSE, p)
			return tx
		}
	}
	t.Fatal("no usable preimage")
	return nil
}

type htlcSpend struct {
	Name  string `json:"name"`
	TxHex string `json:"tx"`
	Valid bool   `json:"valid"`
}

func (f *htlcFixture) spends(t *testing.T) []htlcSpend {
	t.Helper()
	const nonFinal = 0xfffffffe
	var out []htlcSpend
	add := func(name string, valid bool, tx *transaction.Transaction) {
		out = append(out, htlcSpend{Name: name, TxHex: tx.Hex(), Valid: valid})
	}

	// Transactions built by the library.
	txid := bytes.Repeat([]byte{0x66}, 32)
	refundTx, err := BuildBuyerRefundTx(&BuyerRefundParams{
		FundingTxID: txid, FundingAmount: vectorAmount, HTLCScript: f.lock,
		BuyerPrivKey: f.buyer, OutputAddr: f.buyer.PubKey().Hash(),
	})
	require.NoError(t, err)
	add("library refund", true, refundTx)
	claimTx, err := BuildSellerClaimTx(&SellerClaimParams{
		FundingTxID: txid, FundingAmount: vectorAmount, HTLCScript: f.lock,
		Capsule: f.capsule, FileTxID: f.fileTxID,
		SellerPrivKey: f.seller, OutputAddr: f.seller.PubKey().Hash(),
	})
	require.NoError(t, err)
	add("library claim", true, claimTx)

	// Lock time.
	add("refund after the refund height", true, f.refund(t, f.buyer, testRefundHeight+500, nonFinal))
	add("refund at the largest height", true, f.refund(t, f.buyer, maxRefundHeight-1, nonFinal))
	add("refund with lock time 0", false, f.refund(t, f.buyer, 0, nonFinal))
	add("refund one block early", false, f.refund(t, f.buyer, testRefundHeight-1, nonFinal))
	add("refund with the smallest timestamp", false, f.refund(t, f.buyer, maxRefundHeight, nonFinal))
	add("refund with a past timestamp", false, f.refund(t, f.buyer, 1_700_000_000, nonFinal))
	add("refund with the largest lock time", false, f.refund(t, f.buyer, 0xffffffff, nonFinal))
	add("refund with final sequence", false, f.refund(t, f.buyer, testRefundHeight, 0xffffffff))

	// Preimage.
	foreign := f.spendTx(t, 0, 0xffffffff, vectorAmount-100)
	unlock(t, foreign, f.buyer, script.OpFALSE, preimageOf(t, f.refund(t, f.buyer, testRefundHeight, nonFinal)))
	add("immediate refund with the preimage of another transaction", false, foreign)
	bare := f.spendTx(t, 0, 0xffffffff, vectorAmount-100)
	unlock(t, bare, f.buyer, script.OpFALSE)
	add("immediate refund without preimage", false, bare)
	unfit := f.spendTx(t, testRefundHeight, nonFinal, vectorAmount-100)
	p := preimageOf(t, unfit)
	require.False(t, covenantAccepts(bsvhash.Sha256d(p)))
	unlock(t, unfit, f.buyer, script.OpFALSE, p)
	add("refund with unsuitable sighash", false, unfit)

	// Keys and branches.
	add("refund signed by the seller", false, f.refund(t, f.seller, testRefundHeight, nonFinal))
	claim := func(key *ec.PrivateKey, secret []byte) *transaction.Transaction {
		tx := f.spendTx(t, 0, 0xffffffff, vectorAmount-100)
		unlock(t, tx, key, script.OpTRUE, secret)
		return tx
	}
	secret := append(bytes.Clone(f.fileTxID), f.capsule...)
	add("claim signed by the buyer", false, claim(f.buyer, secret))
	add("claim with a wrong capsule", false, claim(f.seller, make([]byte, 64)))
	return out
}

type htlcVectors struct {
	InvoiceID     string      `json:"invoice_id"`
	CapsuleHash   string      `json:"capsule_hash"`
	SellerPKH     string      `json:"seller_pkh"`
	BuyerPubKey   string      `json:"buyer_pubkey"`
	RefundHeight  uint32      `json:"refund_height"`
	Amount        uint64      `json:"amount"`
	LockingScript string      `json:"locking_script"`
	Spends        []htlcSpend `json:"spends"`
}

func TestHTLCVectors(t *testing.T) {
	const path = "testdata/htlc_vectors.json"
	f := newHTLCFixture(t)
	if *updateVectors {
		data, err := json.MarshalIndent(&htlcVectors{
			InvoiceID:     hex.EncodeToString(f.params.InvoiceID),
			CapsuleHash:   hex.EncodeToString(f.params.CapsuleHash),
			SellerPKH:     hex.EncodeToString(f.params.SellerAddr),
			BuyerPubKey:   hex.EncodeToString(f.params.BuyerPubKey),
			RefundHeight:  f.params.RefundHeight,
			Amount:        f.params.Amount,
			LockingScript: hex.EncodeToString(f.lock),
			Spends:        f.spends(t),
		}, "", "  ")
		require.NoError(t, err)
		require.NoError(t, os.MkdirAll("testdata", 0o755))
		require.NoError(t, os.WriteFile(path, append(data, '\n'), 0o644))
	}

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var v htlcVectors
	require.NoError(t, json.Unmarshal(data, &v))
	require.Equal(t, v.LockingScript, hex.EncodeToString(f.lock), "the script changed: existing HTLCs and other implementations would break")
	require.Equal(t, v.Spends, f.spends(t))

	for _, s := range v.Spends {
		t.Run(s.Name, func(t *testing.T) {
			tx, err := transaction.NewTransactionFromHex(s.TxHex)
			require.NoError(t, err)
			tx.Inputs[0].SetSourceTxOutput(&transaction.TransactionOutput{
				Satoshis: v.Amount, LockingScript: script.NewFromBytes(f.lock),
			})
			if s.Valid {
				require.NoError(t, runScript(tx))
			} else {
				require.Error(t, runScript(tx))
			}
		})
	}
}

// A refund that cannot be built or is rejected would lock the buyer's funds, so
// try many keys, heights, amounts and destinations.
func TestBuildBuyerRefundTx_AlwaysSpendable(t *testing.T) {
	for i := uint32(0); i < 200; i++ {
		f := newHTLCFixture(t)
		buyer, err := ec.NewPrivateKey()
		require.NoError(t, err)
		f.params.BuyerPubKey = buyer.PubKey().Compressed()
		f.params.RefundHeight = 1 + i*i*i*50
		lock, err := BuildHTLC(f.params)
		require.NoError(t, err)

		amount, feeRate := uint64(1000+i*977), uint64(1+i)
		tx, err := BuildBuyerRefundTx(&BuyerRefundParams{
			FundingTxID: bsvhash.Sha256(lock), FundingVout: i, FundingAmount: amount,
			HTLCScript: lock, BuyerPrivKey: buyer, OutputAddr: buyer.PubKey().Hash(), FeeRate: feeRate,
		})
		require.NoError(t, err)
		require.NoError(t, runScript(tx), "height %d", f.params.RefundHeight)
		assert.Equal(t, f.params.RefundHeight, tx.LockTime)

		size, fee := uint64(len(tx.Bytes())), amount-tx.Outputs[0].Satoshis
		assert.GreaterOrEqual(t, fee, size*feeRate/1000, "fee must meet the requested rate")
		assert.LessOrEqual(t, fee, (size+10)*feeRate/1000+1, "fee must not be overestimated")
	}
}

func TestCovenantConstants(t *testing.T) {
	curve := ec.S256()
	gx := curve.Params().Gx.FillBytes(make([]byte, 32))
	assert.Equal(t, gx, covenantSigPrefix[4:36])

	d := new(big.Int).ModInverse(curve.Params().Gx, curve.Params().N)
	key, _ := ec.PrivateKeyFromBytes(d.FillBytes(make([]byte, 32)))
	assert.Equal(t, key.PubKey().Compressed(), covenantPubKey)
}

func TestParseHTLCScript(t *testing.T) {
	f := newHTLCFixture(t)
	h, err := ParseHTLCScript(f.lock)
	require.NoError(t, err)
	assert.Equal(t, &HTLCScript{
		InvoiceID: f.params.InvoiceID, CapsuleHash: f.params.CapsuleHash,
		SellerPKH: f.params.SellerAddr, BuyerPKH: f.buyer.PubKey().Hash(),
		RefundHeight: testRefundHeight,
	}, h)

	// Changing any byte outside the five fields must be rejected.
	field := func(i int) bool {
		for _, r := range [][2]int{
			{htlcInvoiceIDOffset, InvoiceIDLen}, {htlcCapsuleHashOffset, CapsuleHashLen},
			{htlcSellerPkhOffset, PubKeyHashLen}, {htlcBuyerPkhOffset, PubKeyHashLen},
			{htlcRefundHeightOffset, 4},
		} {
			if i >= r[0] && i < r[0]+r[1] {
				return true
			}
		}
		return false
	}
	for i := range f.lock {
		mutated := bytes.Clone(f.lock)
		mutated[i] ^= 0x01
		_, err := ParseHTLCScript(mutated)
		assert.Equal(t, field(i), err == nil, "byte %d", i)
	}
	_, err = ParseHTLCScript(append(bytes.Clone(f.lock), 0x61))
	assert.Error(t, err, "trailing bytes")
}
