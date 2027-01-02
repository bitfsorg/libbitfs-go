//go:build regtest

package payment

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"os"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
	bsvhash "github.com/bsv-blockchain/go-sdk/primitives/hash"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
	"github.com/stretchr/testify/require"

	"github.com/bitfsorg/libbitfs-go/method42"
	"github.com/bitfsorg/libbitfs-go/network"
)

// These tests check against a real node what the script interpreter cannot:
// that lock times are enforced and that the transactions pass mempool policy.
// They mine blocks, so use a disposable regtest node:
//
//	docker run -d -p 127.0.0.1:18332:18332 -v <bitfs>/e2e/bitcoin.conf:/data/bitcoin.conf bitcoinsv/bitcoin-sv:1.0.11
//	BITFS_RPC_URL=http://127.0.0.1:18332 BITFS_RPC_USER=bitfs BITFS_RPC_PASS=bitfs go test -tags regtest ./payment -run TestRegtest -v

type regtestNode struct {
	t   *testing.T
	rpc *network.RPCClient
}

func newRegtestNode(t *testing.T) *regtestNode {
	t.Helper()
	url := os.Getenv("BITFS_RPC_URL")
	if url == "" {
		t.Skip("BITFS_RPC_URL is not set")
	}
	n := &regtestNode{t: t, rpc: network.NewRPCClient(network.RPCConfig{
		URL: url, User: os.Getenv("BITFS_RPC_USER"), Password: os.Getenv("BITFS_RPC_PASS"),
	})}
	var info struct {
		Chain string `json:"chain"`
	}
	n.call("getblockchaininfo", &info)
	require.Equal(t, "regtest", info.Chain)
	if h := n.height(); h < 300 {
		n.mine(300 - int(h)) // mature some coinbases
	}
	return n
}

func (n *regtestNode) try(method string, out any, params ...any) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if params == nil {
		params = []any{}
	}
	return n.rpc.Call(ctx, method, params, out)
}

func (n *regtestNode) call(method string, out any, params ...any) {
	n.t.Helper()
	require.NoError(n.t, n.try(method, out, params...), method)
}

func (n *regtestNode) mine(blocks int) {
	n.t.Helper()
	var hashes []string
	n.call("generate", &hashes, blocks)
}

func (n *regtestNode) height() uint32 {
	n.t.Helper()
	var h uint32
	n.call("getblockcount", &h)
	return h
}

func (n *regtestNode) send(tx *transaction.Transaction) error {
	return n.try("sendrawtransaction", nil, tx.Hex())
}

// confirmations returns -1 if the node does not know the transaction.
func (n *regtestNode) confirmations(tx *transaction.Transaction) int {
	var r struct {
		Confirmations int `json:"confirmations"`
	}
	if n.try("getrawtransaction", &r, tx.TxID().String(), true) != nil {
		return -1
	}
	return r.Confirmations
}

// fundHTLC puts an HTLC with the given refund distance on chain. The returned
// fixture's transactions spend it.
func (n *regtestNode) fundHTLC(blocks uint32) *regtestHTLC {
	n.t.Helper()
	buyer, err := ec.NewPrivateKey()
	require.NoError(n.t, err)
	seller, err := ec.NewPrivateKey()
	require.NoError(n.t, err)
	addr, err := script.NewAddressFromPublicKey(buyer.PubKey(), false)
	require.NoError(n.t, err)

	var txid, raw string
	n.call("sendtoaddress", &txid, addr.AddressString, 0.01)
	n.call("getrawtransaction", &raw, txid, false)
	src, err := transaction.NewTransactionFromHex(raw)
	require.NoError(n.t, err)
	var utxo *HTLCUTXO
	p2pkh := buildTestP2PKHScript(n.t, buyer.PubKey().Hash())
	for i, o := range src.Outputs {
		if bytes.Equal(o.LockingScript.Bytes(), p2pkh) {
			utxo = &HTLCUTXO{TxID: src.TxID()[:], Vout: uint32(i), Amount: o.Satoshis, ScriptPubKey: p2pkh}
		}
	}
	require.NotNil(n.t, utxo)

	h := &regtestHTLC{n: n, refundHeight: n.height() + blocks, capsule: bytes.Repeat([]byte{0x44}, 32)}
	h.buyer, h.seller, h.fileTxID = buyer, seller, bytes.Repeat([]byte{0x33}, 32)
	hash, err := method42.ComputeCapsuleHash(h.fileTxID, h.capsule)
	require.NoError(n.t, err)
	h.funding, err = BuildHTLCFundingTx(&HTLCFundingParams{
		BuyerPrivKey: buyer, SellerAddr: seller.PubKey().Hash(), SellerPubKey: seller.PubKey().Compressed(),
		CapsuleHash: hash, Amount: vectorAmount, RefundHeight: h.refundHeight, UTXOs: []*HTLCUTXO{utxo},
		ChangeAddr: buyer.PubKey().Hash(), InvoiceID: testHTLCInvoiceID(),
	})
	require.NoError(n.t, err)
	tx, err := transaction.NewTransactionFromBytes(h.funding.RawTx)
	require.NoError(n.t, err)
	require.NoError(n.t, n.send(tx), "funding")
	return h
}

type regtestHTLC struct {
	n                 *regtestNode
	refundHeight      uint32
	buyer, seller     *ec.PrivateKey
	fileTxID, capsule []byte
	funding           *HTLCFundingResult
}

func (h *regtestHTLC) refund() *transaction.Transaction {
	h.n.t.Helper()
	tx, err := BuildBuyerRefundTx(&BuyerRefundParams{
		FundingTxID: h.funding.TxID, FundingVout: h.funding.HTLCVout, FundingAmount: h.funding.HTLCAmount,
		HTLCScript: h.funding.HTLCScript, BuyerPrivKey: h.buyer, OutputAddr: h.buyer.PubKey().Hash(),
	})
	require.NoError(h.n.t, err)
	return tx
}

func (h *regtestHTLC) claim() *transaction.Transaction {
	h.n.t.Helper()
	tx, err := BuildSellerClaimTx(&SellerClaimParams{
		FundingTxID: h.funding.TxID, FundingVout: h.funding.HTLCVout, FundingAmount: h.funding.HTLCAmount,
		HTLCScript: h.funding.HTLCScript, Capsule: h.capsule, FileTxID: h.fileTxID,
		SellerPrivKey: h.seller, OutputAddr: h.seller.PubKey().Hash(),
	})
	require.NoError(h.n.t, err)
	return tx
}

// spend builds a refund with an arbitrary lock time and sequence.
func (h *regtestHTLC) spend(lockTime, sequence uint32) *transaction.Transaction {
	h.n.t.Helper()
	txid, err := chainhash.NewHash(h.funding.TxID)
	require.NoError(h.n.t, err)
	out, err := buildP2PKHLockScript(h.buyer.PubKey().Hash())
	require.NoError(h.n.t, err)
	for amount := h.funding.HTLCAmount - 100; ; amount-- {
		tx := transaction.NewTransaction()
		tx.LockTime = lockTime
		tx.AddInput(&transaction.TransactionInput{SourceTXID: txid, SourceTxOutIndex: h.funding.HTLCVout, SequenceNumber: sequence})
		tx.Inputs[0].SetSourceTxOutput(&transaction.TransactionOutput{
			Satoshis: h.funding.HTLCAmount, LockingScript: script.NewFromBytes(h.funding.HTLCScript),
		})
		tx.AddOutput(&transaction.TransactionOutput{Satoshis: amount, LockingScript: out})
		if p := preimageOf(h.n.t, tx); covenantAccepts(bsvhash.Sha256d(p)) {
			unlock(h.n.t, tx, h.buyer, script.OpFALSE, p)
			return tx
		}
	}
}

// submitBlock mines tx directly into a block, bypassing mempool policy, and
// returns the node's verdict: empty if the block was accepted.
func (n *regtestNode) submitBlock(tx *transaction.Transaction) string {
	n.t.Helper()
	var tip string
	n.call("getbestblockhash", &tip)
	var tipHeader struct {
		Time uint32 `json:"time"`
	}
	n.call("getblockheader", &tipHeader, tip, true)
	height := n.height() + 1

	coinbase := transaction.NewTransaction()
	heightScript := &script.Script{}
	require.NoError(n.t, heightScript.AppendPushData([]byte{byte(height), byte(height >> 8)}))
	coinbase.AddInput(&transaction.TransactionInput{
		SourceTXID: &chainhash.Hash{}, SourceTxOutIndex: 0xffffffff, SequenceNumber: 0xffffffff, UnlockingScript: heightScript,
	})
	coinbase.AddOutput(&transaction.TransactionOutput{Satoshis: 1, LockingScript: script.NewFromBytes([]byte{script.OpTRUE})})

	prev, err := chainhash.NewHashFromHex(tip)
	require.NoError(n.t, err)
	header := binary.LittleEndian.AppendUint32(nil, 0x20000000)
	header = append(header, prev[:]...)
	header = append(header, bsvhash.Sha256d(append(bytes.Clone(coinbase.TxID()[:]), tx.TxID()[:]...))...)
	header = binary.LittleEndian.AppendUint32(header, tipHeader.Time+1)
	header = binary.LittleEndian.AppendUint32(header, 0x207fffff)
	for nonce := uint32(0); ; nonce++ {
		block := binary.LittleEndian.AppendUint32(bytes.Clone(header), nonce)
		if bsvhash.Sha256d(block)[31] > 0x7e {
			continue
		}
		block = append(append(append(block, 2), coinbase.Bytes()...), tx.Bytes()...)
		var verdict string
		n.call("submitblock", &verdict, hex.EncodeToString(block))
		return verdict
	}
}

func TestRegtestRefundAtRefundHeight(t *testing.T) {
	n := newRegtestNode(t)
	h := n.fundHTLC(3)
	n.mine(3)
	require.Equal(t, h.refundHeight, n.height())
	refund := h.refund()
	require.NoError(t, n.send(refund))
	require.Error(t, n.send(h.claim()), "the refund was first")
	n.mine(1)
	require.Equal(t, 1, n.confirmations(refund))
}

// The node keeps a refund that is not final yet in a separate pool, without
// reporting an error. It must neither be mined nor get in the way of the claim.
func TestRegtestEarlyRefund(t *testing.T) {
	n := newRegtestNode(t)
	h := n.fundHTLC(10)
	refund := h.refund()
	require.NoError(t, n.send(refund))
	n.mine(2)
	require.Equal(t, -1, n.confirmations(refund))

	claim := h.claim()
	require.NoError(t, n.send(claim))
	n.mine(1)
	require.Equal(t, 1, n.confirmations(claim))
	n.mine(10)
	require.Equal(t, -1, n.confirmations(refund))
}

// Refunds that try to get around the lock time are invalid, even for a miner.
func TestRegtestRefundBypasses(t *testing.T) {
	n := newRegtestNode(t)
	h := n.fundHTLC(20)
	n.mine(1)
	for name, tx := range map[string]*transaction.Transaction{
		"lock time 0":    h.spend(0, 0xfffffffe),
		"current height": h.spend(n.height(), 0xfffffffe),
		"past timestamp": h.spend(1_700_000_000, 0xfffffffe),
		"final sequence": h.spend(h.refundHeight, 0xffffffff),
	} {
		t.Run(name, func(t *testing.T) {
			require.ErrorContains(t, n.send(tx), "script")
			verdict := n.submitBlock(tx)
			t.Log(verdict)
			require.Contains(t, verdict, "blk-bad-inputs")
		})
	}
	// A well-formed refund in a block before its time is rejected by consensus.
	require.Equal(t, "bad-txns-nonfinal", n.submitBlock(h.refund()))

	// Control: the same way of building a block works for a valid spend.
	claim := h.claim()
	require.Empty(t, n.submitBlock(claim))
	require.Equal(t, 1, n.confirmations(claim))
}

// A seller can claim right away, without waiting for the funding to confirm,
// and the buyer's later refund cannot replace the claim.
func TestRegtestImmediateClaim(t *testing.T) {
	n := newRegtestNode(t)
	h := n.fundHTLC(1)
	claim := h.claim()
	require.NoError(t, n.send(claim))
	n.mine(1)
	require.Equal(t, 1, n.confirmations(claim))
	require.Error(t, n.send(h.refund()))

	var raw string
	n.call("getrawtransaction", &raw, claim.TxID().String(), false)
	rawBytes, err := hex.DecodeString(raw)
	require.NoError(t, err)
	capsule, err := ParseHTLCPreimage(rawBytes, nil, h.fileTxID)
	require.NoError(t, err)
	require.Equal(t, h.capsule, capsule, "the buyer can read the capsule from the chain")
}
