package payment

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"

	bsvhash "github.com/bsv-blockchain/go-sdk/primitives/hash"
	"github.com/bsv-blockchain/go-sdk/script"
	"github.com/bsv-blockchain/go-sdk/transaction"
)

// HTLCParams holds parameters for creating an HTLC transaction.
type HTLCParams struct {
	BuyerPubKey  []byte // Buyer's compressed public key (33 bytes)
	SellerPubKey []byte // Seller's compressed public key (33 bytes) — kept for BuildHTLCFundingTx compatibility; not embedded in the HTLC script
	SellerAddr   []byte // Seller's P2PKH address hash (20 bytes)
	CapsuleHash  []byte // SHA256(fileTxID || capsule), 32 bytes
	Amount       uint64 // Payment amount in satoshis
	RefundHeight uint32 // Absolute block height from which the buyer can refund (mandatory); see DefaultRefundHeight
	InvoiceID    []byte // 16-byte invoice ID for replay protection (mandatory)
}

const (
	// DefaultHTLCTimeout is the default number of blocks between invoicing and
	// the refund height (~12 hours at ~10 min/block). It leaves the seller ample
	// time to claim without locking the buyer's funds for long if the seller
	// disappears.
	DefaultHTLCTimeout = 72

	// MinHTLCTimeout is the minimum distance in blocks (~1 hour) between the
	// current height and the refund height. Closer than that, the seller may not
	// get a claim mined before the buyer can refund.
	MinHTLCTimeout = 6

	// MaxHTLCTimeout is the maximum distance in blocks (~2 days) between the
	// current height and the refund height. It bounds how long a seller that
	// never delivers can keep the buyer's funds locked.
	MaxHTLCTimeout = 288

	// maxRefundHeight is the first nLockTime value that consensus interprets as
	// a timestamp instead of a block height.
	maxRefundHeight = 500_000_000

	// CompressedPubKeyLen is the expected length of a compressed public key.
	CompressedPubKeyLen = 33

	// PubKeyHashLen is the expected length of a P2PKH address hash.
	PubKeyHashLen = 20

	// CapsuleHashLen is the expected length of a capsule hash (SHA256).
	CapsuleHashLen = 32

	// InvoiceIDLen is the expected length of an invoice ID for HTLC replay protection.
	InvoiceIDLen = 16
)

// DefaultRefundHeight returns the refund height to use for an invoice created
// at the given chain height.
func DefaultRefundHeight(currentHeight uint32) uint32 {
	return currentHeight + DefaultHTLCTimeout
}

// ValidateRefundHeight checks that a refund height is a sensible distance from
// the current chain height. Buyers must call it with a height from a source they
// trust, not from the seller: a refund height far in the future would lock their
// funds if the seller never delivers.
func ValidateRefundHeight(refundHeight, currentHeight uint32) error {
	lo, hi := uint64(currentHeight)+MinHTLCTimeout, uint64(currentHeight)+MaxHTLCTimeout
	if h := uint64(refundHeight); h < lo || h > hi || h >= maxRefundHeight {
		return fmt.Errorf("%w: refund height %d outside [%d, %d] at chain height %d",
			ErrInvalidParams, refundHeight, lo, hi, currentHeight)
	}
	return nil
}

// HTLCScript holds the parameters embedded in an HTLC locking script.
type HTLCScript struct {
	InvoiceID    []byte // 16 bytes
	CapsuleHash  []byte // 32 bytes
	SellerPKH    []byte // 20 bytes
	BuyerPKH     []byte // 20 bytes
	RefundHeight uint32 // absolute block height
}

// The refund branch must see the spending transaction's nLockTime. BSV
// post-Genesis treats OP_CHECKLOCKTIMEVERIFY as a NOP, so the script uses the
// OP_PUSH_TX technique: the spender pushes the sighash preimage, and the script
// proves that it belongs to this very transaction by turning it into a signature
// and checking that with OP_CHECKSIG.
//
// The signature uses nonce k = 1, so r = G.x, and the fixed private key
// d = r^-1 mod n, so s = z + r*d = z + 1 with z = HASH256(preimage). The key is
// public knowledge and protects nothing; the buyer's own signature does.
//
// To avoid big-number arithmetic the script requires the last byte of z to be
// 0x00 and replaces it with 0x01. The spender varies nSequence until z fits
// (see BuildBuyerRefundTx).
var (
	covenantSigPrefix = mustHex("30440220" + // DER: sequence of 68 bytes, 32-byte r
		"79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" + // r = G.x
		"0220") // 32-byte s
	covenantPubKey = mustHex("038ff83d8cf12121491609c4939dc11c4aa35503508fe432dc5a5c1905608b9218") // r^-1 * G
)

// Field offsets within the HTLC locking script. All fields have a fixed length.
const (
	htlcInvoiceIDOffset    = 1
	htlcCapsuleHashOffset  = 21
	htlcSellerPkhOffset    = 57
	htlcRefundHeightOffset = 197
	htlcBuyerPkhOffset     = 212
	htlcScriptLen          = 235
)

// Bytes serializes the locking script.
func (h *HTLCScript) Bytes() []byte {
	var b []byte
	op := func(ops ...byte) { b = append(b, ops...) }
	push := func(data ...byte) { b = append(append(b, byte(len(data))), data...) } // len < OP_PUSHDATA1
	u32 := func(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }

	push(h.InvoiceID...)
	op(script.OpDROP)

	// Claim: <sellerSig> <sellerPub> <fileTxID||capsule> OP_TRUE
	op(script.OpIF, script.OpSHA256)
	push(h.CapsuleHash...)
	op(script.OpEQUALVERIFY, script.OpDUP, script.OpHASH160)
	push(h.SellerPKH...)
	op(script.OpEQUALVERIFY, script.OpCHECKSIG)

	// Refund: <buyerSig> <buyerPub> <sighash preimage> OP_FALSE
	op(script.OpELSE)

	// The preimage is that of the spending transaction (see above).
	op(script.OpDUP, script.OpHASH256)
	push(31)
	op(script.OpSPLIT)
	push(0x00)
	op(script.OpEQUALVERIFY)
	push(covenantSigPrefix...)
	op(script.OpSWAP, script.OpCAT)
	push(0x01, 0x41) // last byte of s, SIGHASH_ALL|FORKID
	op(script.OpCAT)
	push(covenantPubKey...)
	op(script.OpCHECKSIGVERIFY)

	// Keep its tail: nSequence(4) hashOutputs(32) nLockTime(4) sighashType(4).
	op(script.OpSIZE)
	push(44)
	op(script.OpSUB, script.OpSPLIT, script.OpNIP)

	// nSequence != 0xffffffff, or nLockTime would not be enforced.
	op(script.Op4, script.OpSPLIT, script.OpSWAP)
	push(0xff, 0xff, 0xff, 0xff)
	op(script.OpEQUAL, script.OpNOT, script.OpVERIFY)

	// refundHeight <= nLockTime < 500000000. Without the upper bound a past
	// timestamp, which is numerically larger than any height, would pass.
	push(32)
	op(script.OpSPLIT, script.OpNIP, script.Op4, script.OpSPLIT, script.OpDROP)
	push(0x00) // keep the value positive
	op(script.OpCAT, script.OpBIN2NUM)
	push(u32(h.RefundHeight)...)
	op(script.OpBIN2NUM)
	push(u32(maxRefundHeight)...)
	op(script.OpWITHIN, script.OpVERIFY)

	op(script.OpDUP, script.OpHASH160)
	push(h.BuyerPKH...)
	op(script.OpEQUALVERIFY, script.OpCHECKSIG)

	op(script.OpENDIF)
	return b
}

// ParseHTLCScript parses an HTLC locking script. It accepts exactly the scripts
// that BuildHTLC produces; anything else is an error.
func ParseHTLCScript(scriptBytes []byte) (*HTLCScript, error) {
	if len(scriptBytes) != htlcScriptLen {
		return nil, fmt.Errorf("%w: not an HTLC script: %d bytes, want %d",
			ErrInvalidParams, len(scriptBytes), htlcScriptLen)
	}
	field := func(offset, length int) []byte {
		return bytes.Clone(scriptBytes[offset : offset+length])
	}
	h := &HTLCScript{
		InvoiceID:    field(htlcInvoiceIDOffset, InvoiceIDLen),
		CapsuleHash:  field(htlcCapsuleHashOffset, CapsuleHashLen),
		SellerPKH:    field(htlcSellerPkhOffset, PubKeyHashLen),
		BuyerPKH:     field(htlcBuyerPkhOffset, PubKeyHashLen),
		RefundHeight: binary.LittleEndian.Uint32(scriptBytes[htlcRefundHeightOffset:]),
	}
	if !bytes.Equal(h.Bytes(), scriptBytes) || h.RefundHeight == 0 || h.RefundHeight >= maxRefundHeight {
		return nil, fmt.Errorf("%w: not an HTLC script", ErrInvalidParams)
	}
	return h, nil
}

// BuildHTLC constructs the HTLC locking script: the seller can claim at any time
// by revealing the capsule, and the buyer can refund from RefundHeight on. Both
// paths also need the respective party's signature.
//
//	<invoiceId>  OP_DROP
//	OP_IF
//	  OP_SHA256  <capsuleHash>  OP_EQUALVERIFY
//	  OP_DUP  OP_HASH160  <sellerPkh>  OP_EQUALVERIFY  OP_CHECKSIG
//	OP_ELSE
//	  <require the spending tx to have refundHeight <= nLockTime < 500000000
//	   and a non-final nSequence>
//	  OP_DUP  OP_HASH160  <buyerPkh>  OP_EQUALVERIFY  OP_CHECKSIG
//	OP_ENDIF
//
// The script forces the refund transaction to carry the lock time, and consensus
// keeps a transaction with that lock time out of blocks until the height is
// reached. Neither is sufficient alone.
//
// From RefundHeight on both paths are open, so the seller must claim earlier.
func BuildHTLC(params *HTLCParams) ([]byte, error) {
	if params == nil {
		return nil, fmt.Errorf("%w: nil params", ErrHTLCBuildFailed)
	}
	if len(params.InvoiceID) != InvoiceIDLen {
		return nil, fmt.Errorf("%w: invoiceID is mandatory (%d bytes), got %d",
			ErrHTLCBuildFailed, InvoiceIDLen, len(params.InvoiceID))
	}
	if len(params.SellerAddr) != PubKeyHashLen {
		return nil, fmt.Errorf("%w: seller address must be %d bytes, got %d",
			ErrHTLCBuildFailed, PubKeyHashLen, len(params.SellerAddr))
	}
	if len(params.BuyerPubKey) != CompressedPubKeyLen {
		return nil, fmt.Errorf("%w: buyer pubkey must be %d bytes, got %d",
			ErrHTLCBuildFailed, CompressedPubKeyLen, len(params.BuyerPubKey))
	}
	if len(params.CapsuleHash) != CapsuleHashLen {
		return nil, fmt.Errorf("%w: capsule hash must be %d bytes, got %d",
			ErrHTLCBuildFailed, CapsuleHashLen, len(params.CapsuleHash))
	}
	if params.Amount == 0 {
		return nil, fmt.Errorf("%w: amount must be > 0", ErrHTLCBuildFailed)
	}
	if params.RefundHeight == 0 || params.RefundHeight >= maxRefundHeight {
		return nil, fmt.Errorf("%w: refund height must be a block height in [1, %d), got %d",
			ErrHTLCBuildFailed, maxRefundHeight, params.RefundHeight)
	}

	h := &HTLCScript{
		InvoiceID:    params.InvoiceID,
		CapsuleHash:  params.CapsuleHash,
		SellerPKH:    params.SellerAddr,
		BuyerPKH:     bsvhash.Hash160(params.BuyerPubKey),
		RefundHeight: params.RefundHeight,
	}
	return h.Bytes(), nil
}

// ParseHTLCPreimage extracts the capsule from a spent HTLC claim input.
// The spending transaction's unlocking script for the claim path is:
//
//	<sig> <pubkey> <fileTxID||capsule> OP_TRUE
//
// Where OP_TRUE selects the IF branch (claim). The preimage pushed in the
// unlocking script is fileTxID (32 bytes) concatenated with the capsule (32
// bytes), totalling 64 bytes. The locking script verifies OP_SHA256 of this
// 64-byte preimage against the embedded capsuleHash = SHA256(fileTxID||capsule).
//
// If expectedCapsuleHash is non-nil, verifies SHA256(preimage) matches.
// If fileTxID is provided, additionally verifies the first 32 bytes of the
// preimage match the expected file transaction ID.
//
// Returns only the capsule (last 32 bytes of the preimage).
func ParseHTLCPreimage(spendingTx []byte, expectedCapsuleHash []byte, fileTxID ...[]byte) ([]byte, error) {
	if len(spendingTx) == 0 {
		return nil, fmt.Errorf("%w: empty spending transaction", ErrInvalidPreimage)
	}

	tx, err := transaction.NewTransactionFromBytes(spendingTx)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidTx, err)
	}

	// Look through all inputs for an HTLC spend.
	for _, input := range tx.Inputs {
		if input.UnlockingScript == nil {
			continue
		}

		chunks, err := input.UnlockingScript.Chunks()
		if err != nil {
			continue
		}

		// Claim unlocking script: <sig> <pubkey> <fileTxID||capsule> OP_TRUE
		// We expect at least 4 chunks.
		if len(chunks) < 4 {
			continue
		}

		// The last chunk should be OP_TRUE/OP_1 (0x51) selecting claim path (IF branch).
		lastChunk := chunks[len(chunks)-1]
		if lastChunk.Op != script.OpTRUE && lastChunk.Op != script.Op1 {
			continue
		}

		// The preimage (fileTxID || capsule) is the third element (chunks[2]).
		// It must be exactly 64 bytes: 32-byte fileTxID + 32-byte capsule.
		// Any other length is rejected outright — trailing garbage would not
		// hash to the embedded capsuleHash and must not be silently truncated.
		preimageChunk := chunks[2]
		if len(preimageChunk.Data) != 64 {
			continue
		}

		preimageFileTxID := preimageChunk.Data[:32]
		capsule := preimageChunk.Data[32:64]

		// Optionally verify fileTxID matches.
		if len(fileTxID) > 0 && len(fileTxID[0]) > 0 {
			if !bytes.Equal(preimageFileTxID, fileTxID[0]) {
				continue
			}
		}

		// Verify hash if expected hash provided.
		// SHA256(fileTxID || capsule) must match the embedded capsuleHash.
		if expectedCapsuleHash != nil {
			h := sha256.Sum256(preimageChunk.Data)
			if !bytes.Equal(h[:], expectedCapsuleHash) {
				continue
			}
		}

		return capsule, nil
	}

	return nil, fmt.Errorf("%w: no HTLC preimage found in transaction inputs", ErrInvalidPreimage)
}

// ExtractCapsuleHashFromHTLC extracts the 32-byte capsule hash embedded in an
// HTLC locking script produced by BuildHTLC.
func ExtractCapsuleHashFromHTLC(htlcScript []byte) ([]byte, error) {
	h, err := ParseHTLCScript(htlcScript)
	if err != nil {
		return nil, err
	}
	return h.CapsuleHash, nil
}

// ExtractInvoiceIDFromHTLC extracts the 16-byte invoice ID embedded in an
// HTLC locking script produced by BuildHTLC.
// Returns nil if the script does not match the expected HTLC format.
func ExtractInvoiceIDFromHTLC(htlcScript []byte) ([]byte, error) {
	h, err := ParseHTLCScript(htlcScript)
	if err != nil {
		return nil, nil //nolint:nilerr // documented: not an HTLC script
	}
	return h.InvoiceID, nil
}

// mustHex decodes a hex constant.
func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}
