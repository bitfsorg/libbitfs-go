package vault

import (
	"encoding/hex"
	"fmt"
	"time"

	"github.com/bitfsorg/libbitfs-go/metanet"
	"github.com/bitfsorg/libbitfs-go/method42"
	"github.com/bitfsorg/libbitfs-go/tx"
)

// DecryptOpts holds options for the Decrypt operation.
type DecryptOpts struct {
	VaultIndex uint32
	Path       string // remote path
}

// DecryptNode re-encrypts content from PRIVATE to FREE access.
func (v *Vault) DecryptNode(opts *DecryptOpts) (*Result, error) {
	var result *Result
	err := v.withWriteLock(func() error {
		var err error
		result, err = v.decryptNodeInner(opts)
		return err
	})
	return result, err
}

func (v *Vault) decryptNodeInner(opts *DecryptOpts) (*Result, error) {
	nodeState := v.State.FindNodeInVault(opts.VaultIndex, opts.Path)
	if nodeState == nil {
		return nil, fmt.Errorf("vault: node %q not found", opts.Path)
	}

	if nodeState.Type != "file" {
		return nil, fmt.Errorf("vault: %q is not a file", opts.Path)
	}
	if nodeState.Access != "private" {
		return nil, fmt.Errorf("vault: %q is already %s", opts.Path, nodeState.Access)
	}

	kp, err := v.Wallet.DeriveNodeKey(nodeState.VaultIndex, nodeState.ChildIndices, nil)
	if err != nil {
		return nil, fmt.Errorf("vault: derive key: %w", err)
	}

	// Re-encrypt PRIVATE -> FREE. The current blob stays in place until commit.
	plaintext, err := v.readPlaintext(nodeState)
	if err != nil {
		return nil, fmt.Errorf("vault: %q: %w", opts.Path, err)
	}
	encResult, err := method42.Encrypt(plaintext, kp.PrivateKey, kp.PublicKey, method42.AccessFree)
	if err != nil {
		return nil, fmt.Errorf("vault: re-encrypt: %w", err)
	}
	contentID, err := v.putContent(encResult.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("vault: store re-encrypted: %w", err)
	}

	// Build SelfUpdate payload.
	node := &metanet.Node{
		Version:   1,
		Type:      metanet.NodeTypeFile,
		Op:        metanet.OpUpdate,
		Access:    metanet.AccessFree,
		KeyHash:   encResult.KeyHash,
		Timestamp: uint64(time.Now().Unix()),
	}
	if nodeState.MimeType != "" {
		node.MimeType = nodeState.MimeType
	}
	if nodeState.FileSize > 0 {
		node.FileSize = nodeState.FileSize
	}

	// Preserve extended metadata in on-chain payload.
	node.Keywords = nodeState.Keywords
	node.Description = nodeState.Description
	node.Domain = nodeState.Domain
	node.OnChain = nodeState.OnChain
	node.Compression = nodeState.Compression

	payload, err := metanet.SerializePayload(node)
	if err != nil {
		return nil, fmt.Errorf("vault: serialize payload: %w", err)
	}

	var parentTxID []byte
	if nodeState.ParentTxID != "" {
		parentTxID, err = TxIDBytes(nodeState.ParentTxID)
		if err != nil {
			return nil, err
		}
	}

	nodeUTXO, nodeUS, err := v.getNodeUTXOWithState(nodeState.PubKeyHex)
	if err != nil {
		return nil, fmt.Errorf("vault: node UTXO: %w", err)
	}

	changeAddr, changePriv, err := v.DeriveChangeAddr()
	if err != nil {
		nodeUS.Spent = false
		return nil, err
	}
	changePubHex := hex.EncodeToString(changePriv.PubKey().Compressed())

	feeUTXO, feeUS, err := v.AllocateFeeUTXOWithState(2000)
	if err != nil {
		nodeUS.Spent = false
		return nil, err
	}

	success := false
	defer func() {
		if !success {
			nodeUS.Spent = false
			feeUS.Spent = false
		}
	}()

	// Build atomic batch: OpUpdate(node).
	batch := tx.NewMutationBatch()
	batch.AddSelfUpdate(kp.PublicKey, parentTxID, payload, nodeUTXO, kp.PrivateKey)
	batch.AddFeeInput(feeUTXO)
	batch.SetChange(changeAddr)

	txHex, result, err := buildAndSignBatch(batch)
	if err != nil {
		return nil, fmt.Errorf("vault: batch decrypt tx: %w", err)
	}

	v.queueTx(txHex, result)

	success = true

	txIDHex := internalToDisplay(result.TxID)

	// Update local state.
	nodeState.TxID = txIDHex
	nodeState.Access = "free"
	v.releaseContent(nodeState)
	nodeState.KeyHash = hex.EncodeToString(encResult.KeyHash)
	nodeState.ContentID = contentID
	v.TrackBatchUTXOs(result, []string{nodeState.PubKeyHex}, changePubHex)

	return &Result{
		TxHex:   txHex,
		TxID:    txIDHex,
		Message: fmt.Sprintf("Decrypted %s (PRIVATE -> FREE)", opts.Path),
		NodePub: nodeState.PubKeyHex,
	}, nil
}
