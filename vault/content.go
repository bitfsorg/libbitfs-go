package vault

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"

	"github.com/bitfsorg/libbitfs-go/method42"
	"github.com/bitfsorg/libbitfs-go/storage"
)

// Content addressing
//
// key_hash is SHA256(SHA256(plaintext)), but the ciphertext also depends on the
// node key and access mode, so several nodes can share a key_hash while needing
// different ciphertexts. Blobs are therefore stored under SHA256(ciphertext),
// recorded in NodeState.ContentID. Nodes written by older versions have no
// ContentID; their blob lives under key_hash.

// putContent stores ciphertext and returns its content ID. The blob is removed
// again if the current operation does not commit.
func (v *Vault) putContent(ciphertext []byte) (string, error) {
	id := sha256.Sum256(ciphertext)
	if err := v.Store.Put(id[:], ciphertext); err != nil {
		return "", err
	}
	idHex := hex.EncodeToString(id[:])
	v.op.newBlobs = append(v.op.newBlobs, idHex)
	return idHex, nil
}

// releaseContent schedules a node's current blob for deletion after commit.
// A legacy blob is kept while another live legacy node may still need it.
func (v *Vault) releaseContent(node *NodeState) {
	id := node.ContentID
	if id == "" {
		for _, n := range v.State.nodesByKeyHash(node.KeyHash) {
			if n != node && n.ContentID == "" {
				return
			}
		}
		id = node.KeyHash
	}
	if id != "" {
		v.op.staleBlobs = append(v.op.staleBlobs, id)
	}
}

// deleteBlobs removes blobs by hex ID (best-effort; a leftover is harmless).
func (v *Vault) deleteBlobs(ids []string) {
	for _, id := range ids {
		if b, err := hex.DecodeString(id); err == nil {
			_ = v.Store.Delete(b)
		}
	}
}

// nodeCiphertext returns the encrypted content belonging to a node.
func (v *Vault) nodeCiphertext(node *NodeState) ([]byte, error) {
	keyHash, err := hex.DecodeString(node.KeyHash)
	if err != nil {
		return nil, fmt.Errorf("invalid key_hash: %w", err)
	}
	if node.ContentID == "" {
		return v.Resolver.Fetch(keyHash)
	}

	id, err := hex.DecodeString(node.ContentID)
	if err != nil {
		return nil, fmt.Errorf("invalid content_id: %w", err)
	}
	data, err := v.Store.Get(id)
	if !errors.Is(err, storage.ErrNotFound) {
		return data, err
	}
	return v.Resolver.FetchRemote(keyHash, node.PubKeyHex)
}

// readPlaintext decrypts a file node's content with the owner's keys.
//
// Older versions stored all ciphertexts for one key_hash in a single slot, so a
// node's own blob may have been overwritten by another node with identical
// content, or by a re-encryption that was never broadcast. In that case the
// plaintext is recovered through any node that shares the key_hash.
// method42.Decrypt verifies the plaintext against key_hash either way.
func (v *Vault) readPlaintext(node *NodeState) ([]byte, error) {
	access := method42.AccessFree
	if node.Access == "private" {
		access = method42.AccessPrivate
	}
	plaintext, err := v.decryptNode(node, access)
	if err == nil {
		return plaintext, nil
	}

	candidates := append([]*NodeState{node}, v.State.nodesByKeyHash(node.KeyHash)...)
	for _, c := range candidates {
		for _, a := range []method42.Access{method42.AccessPrivate, method42.AccessFree} {
			if p, cErr := v.decryptNode(c, a); cErr == nil {
				return p, nil
			}
		}
	}
	return nil, err
}

func (v *Vault) decryptNode(node *NodeState, access method42.Access) ([]byte, error) {
	ciphertext, err := v.nodeCiphertext(node)
	if err != nil {
		return nil, fmt.Errorf("read content: %w", err)
	}
	kp, err := v.Wallet.DeriveNodeKey(node.VaultIndex, node.ChildIndices, nil)
	if err != nil {
		return nil, fmt.Errorf("derive key: %w", err)
	}
	keyHash, err := hex.DecodeString(node.KeyHash)
	if err != nil {
		return nil, fmt.Errorf("invalid key_hash: %w", err)
	}
	res, err := method42.Decrypt(ciphertext, kp.PrivateKey, kp.PublicKey, keyHash, access)
	if err != nil {
		return nil, fmt.Errorf("decrypt: %w", err)
	}
	return res.Plaintext, nil
}

// NodeContent returns the ciphertext of the live node pnode, which must have
// the given key_hash. Returns storage.ErrNotFound if there is no such node.
func (v *Vault) NodeContent(pnode, keyHash []byte) ([]byte, error) {
	node := v.State.GetNode(hex.EncodeToString(pnode))
	if node == nil || node.Deleted || node.KeyHash != hex.EncodeToString(keyHash) {
		return nil, storage.ErrNotFound
	}
	return v.nodeCiphertext(node)
}

// ContentByKeyHash returns the ciphertext for a key_hash when the caller does
// not say which node it wants. If several live nodes share the key_hash, free
// nodes win; prefer NodeContent, which is unambiguous.
func (v *Vault) ContentByKeyHash(keyHash []byte) ([]byte, error) {
	nodes := v.State.nodesByKeyHash(hex.EncodeToString(keyHash))
	if len(nodes) == 0 {
		return v.Store.Get(keyHash) // blob not tied to a local node
	}
	sort.SliceStable(nodes, func(i, j int) bool {
		return nodes[i].Access == "free" && nodes[j].Access != "free"
	})
	for _, n := range nodes {
		if n.Deleted {
			continue
		}
		if data, err := v.nodeCiphertext(n); err == nil {
			return data, nil
		}
	}
	return nil, storage.ErrNotFound
}
