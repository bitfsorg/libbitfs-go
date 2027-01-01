package vault

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// LocalState tracks Metanet nodes and UTXOs created locally.
// Persisted as JSON at {dataDir}/nodes.json.
type LocalState struct {
	Nodes           map[string]*NodeState `json:"nodes"`            // key: pubkey hex (compressed)
	UTXOs           []*UTXOState          `json:"utxos"`            // tracked unspent outputs
	RootTxID        map[uint32]string     `json:"root_txid"`        // vault index → root TxID hex
	PublishBindings []*PublishBinding     `json:"publish_bindings"` // domain → vault bindings

	mu   sync.Mutex `json:"-"`
	path string     `json:"-"` // file path for persistence
}

// NodeState tracks a single Metanet node in local state.
type NodeState struct {
	PubKeyHex    string            `json:"pubkey"`      // compressed pubkey hex
	TxID         string            `json:"txid"`        // latest TxID hex
	ParentTxID   string            `json:"parent_txid"` // parent's TxID hex (empty for root)
	Type         string            `json:"type"`        // "file", "dir", "link"
	Access       string            `json:"access"`      // "free", "private", "paid"
	Path         string            `json:"path"`        // filesystem path
	VaultIndex   uint32            `json:"vault_index"`
	ChildIndices []uint32          `json:"child_indices"` // BIP32 child indices from root
	Children     []*ChildState     `json:"children"`      // directory children
	NextChildIdx uint32            `json:"next_child_idx"`
	KeyHash      string            `json:"key_hash,omitempty"` // hex, for files
	FileSize     uint64            `json:"file_size,omitempty"`
	MimeType     string            `json:"mime_type,omitempty"`
	PricePerKB   uint64            `json:"price_per_kb,omitempty"`
	LinkTarget   string            `json:"link_target,omitempty"` // target pubkey hex
	Metadata     map[string]string `json:"metadata,omitempty"`
	Keywords     string            `json:"keywords,omitempty"`
	Description  string            `json:"description,omitempty"`
	Domain       string            `json:"domain,omitempty"`
	OnChain      bool              `json:"on_chain,omitempty"`
	Compression  int32             `json:"compression,omitempty"`
	ContentID    string            `json:"content_id,omitempty"` // hex SHA256(ciphertext); empty = legacy blob stored under key_hash
	Deleted      bool              `json:"deleted,omitempty"`    // removed from the tree; kept for key lookup
}

// ChildState tracks a child entry within a directory.
type ChildState struct {
	Name     string `json:"name"`
	Type     string `json:"type"` // "file", "dir", "link"
	PubKey   string `json:"pubkey"`
	Index    uint32 `json:"index"`
	Hardened bool   `json:"hardened"`
}

// UTXOState tracks an unspent output.
type UTXOState struct {
	TxID         string `json:"txid"` // hex
	Vout         uint32 `json:"vout"`
	Amount       uint64 `json:"amount"`        // satoshis
	ScriptPubKey string `json:"script_pubkey"` // hex
	PubKeyHex    string `json:"pubkey"`        // owner pubkey hex (for key lookup)
	Type         string `json:"type"`          // "fee", "node"
	Spent        bool   `json:"spent"`
	FeeChain     uint32 `json:"fee_chain,omitempty"`     // 0=external, 1=internal (fee UTXOs only)
	FeeDerivIdx  uint32 `json:"fee_deriv_idx,omitempty"` // derivation index within chain (fee UTXOs only)
}

// PublishBinding tracks a domain-to-vault DNSLink binding.
type PublishBinding struct {
	Domain     string `json:"domain"`
	VaultIndex uint32 `json:"vault_index"`
	PubKeyHex  string `json:"pubkey"`
	Verified   bool   `json:"verified"`
}

// NewLocalState creates a new empty local state.
func NewLocalState(path string) *LocalState {
	return &LocalState{
		Nodes:           make(map[string]*NodeState),
		UTXOs:           make([]*UTXOState, 0),
		RootTxID:        make(map[uint32]string),
		PublishBindings: make([]*PublishBinding, 0),
		path:            path,
	}
}

// LoadLocalState loads local state from disk. Returns a new empty state if
// the file does not exist.
func LoadLocalState(path string) (*LocalState, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return NewLocalState(path), nil
		}
		return nil, fmt.Errorf("vault: read local state: %w", err)
	}

	var state LocalState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, fmt.Errorf("vault: parse local state: %w", err)
	}
	state.normalize()
	state.path = path
	return &state, nil
}

// normalize fills in nil collections after decoding and derives node paths
// from the directory tree (repairing state written by older versions).
func (s *LocalState) normalize() {
	if s.Nodes == nil {
		s.Nodes = make(map[string]*NodeState)
	}
	if s.UTXOs == nil {
		s.UTXOs = make([]*UTXOState, 0)
	}
	if s.RootTxID == nil {
		s.RootTxID = make(map[uint32]string)
	}
	if s.PublishBindings == nil {
		s.PublishBindings = make([]*PublishBinding, 0)
	}
	s.rebuildPaths()
}

// clone returns a deep copy of the persistent state.
func (s *LocalState) clone() *LocalState {
	s.mu.Lock()
	defer s.mu.Unlock()

	c := NewLocalState(s.path)
	for k, n := range s.Nodes {
		cp := *n
		cp.ChildIndices = append([]uint32(nil), n.ChildIndices...)
		cp.Children = make([]*ChildState, len(n.Children))
		for i, ch := range n.Children {
			chCopy := *ch
			cp.Children[i] = &chCopy
		}
		if n.Metadata != nil {
			cp.Metadata = make(map[string]string, len(n.Metadata))
			for mk, mv := range n.Metadata {
				cp.Metadata[mk] = mv
			}
		}
		c.Nodes[k] = &cp
	}
	for _, u := range s.UTXOs {
		cp := *u
		c.UTXOs = append(c.UTXOs, &cp)
	}
	for k, t := range s.RootTxID {
		c.RootTxID[k] = t
	}
	for _, b := range s.PublishBindings {
		cp := *b
		c.PublishBindings = append(c.PublishBindings, &cp)
	}
	return c
}

// restore replaces the persistent state with that of from.
func (s *LocalState) restore(from *LocalState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Nodes = from.Nodes
	s.UTXOs = from.UTXOs
	s.RootTxID = from.RootTxID
	s.PublishBindings = from.PublishBindings
}

// Reload re-reads the state file from disk (used after acquiring write lock).
// No-op if the state file has not been persisted yet.
func (s *LocalState) Reload() error {
	if _, err := os.Stat(s.path); os.IsNotExist(err) {
		return nil // not yet persisted, keep current in-memory state
	}
	fresh, err := LoadLocalState(s.path)
	if err != nil {
		return err
	}
	s.restore(fresh)
	return nil
}

// Save persists the local state to disk using atomic write-tmp-rename
// to prevent corruption from crashes or concurrent CLI processes. [Audit fix M-8]
// Spent UTXOs are pruned before writing to prevent unbounded growth.
func (s *LocalState) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	// Prune spent UTXOs to prevent unbounded growth.
	live := make([]*UTXOState, 0, len(s.UTXOs))
	for _, u := range s.UTXOs {
		if !u.Spent {
			live = append(live, u)
		}
	}
	s.UTXOs = live

	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("vault: marshal local state: %w", err)
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("vault: create state directory: %w", err)
	}

	if err := writeFileAtomic(s.path, data); err != nil {
		return fmt.Errorf("vault: write state: %w", err)
	}
	return nil
}

// AllocateFeeUTXO finds an unspent fee UTXO with at least minAmount satoshis.
// Returns nil if none found.
func (s *LocalState) AllocateFeeUTXO(minAmount uint64) *UTXOState {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, u := range s.UTXOs {
		if u.Type == "fee" && !u.Spent && u.Amount >= minAmount {
			u.Spent = true
			return u
		}
	}
	return nil
}

// GetNodeUTXO finds the unspent node UTXO for a given pubkey.
func (s *LocalState) GetNodeUTXO(pubKeyHex string) *UTXOState {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, u := range s.UTXOs {
		if u.Type == "node" && !u.Spent && u.PubKeyHex == pubKeyHex {
			return u
		}
	}
	return nil
}

// ReleaseUTXO marks a previously allocated UTXO as unspent, enabling rollback
// when a transaction build or sign fails after UTXO allocation.
func (s *LocalState) ReleaseUTXO(txid string, vout uint32) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.UTXOs {
		if u.TxID == txid && u.Vout == vout {
			u.Spent = false
			return
		}
	}
}

// AddUTXO adds a new UTXO to tracking.
func (s *LocalState) AddUTXO(u *UTXOState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.UTXOs = append(s.UTXOs, u)
}

// FindUTXOByPubKey returns the first unspent UTXO matching the given pubkey and type.
func (s *LocalState) FindUTXOByPubKey(pubKeyHex, utxoType string) *UTXOState {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.UTXOs {
		if u.PubKeyHex == pubKeyHex && u.Type == utxoType && !u.Spent {
			return u
		}
	}
	return nil
}

// GetNode returns the node state for a given pubkey hex.
// Note: the returned pointer escapes the mutex. Callers that mutate the
// returned node must do so within withWriteLock to ensure consistency.
func (s *LocalState) GetNode(pubKeyHex string) *NodeState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Nodes[pubKeyHex]
}

// SetNode stores a node state.
func (s *LocalState) SetNode(pubKeyHex string, node *NodeState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Nodes[pubKeyHex] = node
}

// FindNodeByPath returns the node at the given filesystem path, searching
// vaults in index order. Use FindNodeInVault when the vault is known: the same
// path can exist in several vaults.
// Note: the returned pointer escapes the mutex. Callers that mutate the
// returned node must do so within withWriteLock to ensure consistency.
func (s *LocalState) FindNodeByPath(path string) *NodeState {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, idx := range s.vaultIndices() {
		if n := s.findInVault(idx, path); n != nil {
			return n
		}
	}
	return nil
}

// FindNodeInVault returns the node at the given path in one vault, resolving
// the path through directory entries from the vault root.
// The pointer caveat of FindNodeByPath applies.
func (s *LocalState) FindNodeInVault(vaultIdx uint32, path string) *NodeState {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.findInVault(vaultIdx, path)
}

// findInVault implements FindNodeInVault. Caller holds s.mu.
func (s *LocalState) findInVault(vaultIdx uint32, path string) *NodeState {
	node := s.vaultRoot(vaultIdx)
	if node == nil {
		// No tree to walk; fall back to recorded paths.
		for _, n := range s.Nodes {
			if n.VaultIndex == vaultIdx && !n.Deleted && n.Path == path {
				return n
			}
		}
		return nil
	}

	for _, name := range strings.Split(path, "/") {
		if name == "" || name == "." {
			continue
		}
		var next *NodeState
		for _, c := range node.Children {
			if c.Name == name {
				next = s.Nodes[c.PubKey]
				break
			}
		}
		if next == nil || next.Deleted {
			return nil
		}
		node = next
	}
	return node
}

// vaultRoot returns the root directory node of a vault. Caller holds s.mu.
func (s *LocalState) vaultRoot(vaultIdx uint32) *NodeState {
	for _, n := range s.Nodes {
		if n.VaultIndex == vaultIdx && n.Type == "dir" && n.Path == "/" {
			return n
		}
	}
	return nil
}

// vaultIndices lists the vaults that have nodes, in order. Caller holds s.mu.
func (s *LocalState) vaultIndices() []uint32 {
	seen := make(map[uint32]bool)
	var out []uint32
	for _, n := range s.Nodes {
		if !seen[n.VaultIndex] {
			seen[n.VaultIndex] = true
			out = append(out, n.VaultIndex)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// rebuildPaths recomputes NodeState.Path from the directory trees and marks
// nodes that no directory refers to as deleted. Vaults without a root are left
// alone. A hard-linked node keeps the first path found.
func (s *LocalState) rebuildPaths() {
	s.mu.Lock()
	defer s.mu.Unlock()

	rooted := make(map[uint32]bool)
	reached := make(map[*NodeState]bool)
	var queue []*NodeState
	for _, idx := range s.vaultIndices() {
		if root := s.vaultRoot(idx); root != nil {
			rooted[idx] = true
			reached[root] = true
			queue = append(queue, root)
		}
	}
	for len(queue) > 0 {
		dir := queue[0]
		queue = queue[1:]
		for _, c := range dir.Children {
			n := s.Nodes[c.PubKey]
			if n == nil || n.Deleted || reached[n] {
				continue
			}
			reached[n] = true
			n.Path = strings.TrimSuffix(dir.Path, "/") + "/" + c.Name
			queue = append(queue, n)
		}
	}
	for _, n := range s.Nodes {
		if rooted[n.VaultIndex] && !reached[n] {
			n.Path = ""
			n.Deleted = true
		}
	}
}

// linkCount returns how many directory entries refer to a node.
func (s *LocalState) linkCount(pubKeyHex string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := 0
	for _, n := range s.Nodes {
		if n.Deleted {
			continue
		}
		for _, c := range n.Children {
			if c.PubKey == pubKeyHex {
				count++
			}
		}
	}
	return count
}

// nodesByKeyHash returns all nodes (deleted ones included) with a key_hash,
// ordered by pubkey.
func (s *LocalState) nodesByKeyHash(keyHashHex string) []*NodeState {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*NodeState
	for _, n := range s.Nodes {
		if keyHashHex != "" && n.KeyHash == keyHashHex {
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PubKeyHex < out[j].PubKeyHex })
	return out
}

// GetPublishBinding returns the publish binding for a domain, or nil if not found.
func (s *LocalState) GetPublishBinding(domain string) *PublishBinding {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, b := range s.PublishBindings {
		if b.Domain == domain {
			return b
		}
	}
	return nil
}

// SetPublishBinding adds or updates a publish binding for a domain.
func (s *LocalState) SetPublishBinding(binding *PublishBinding) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, b := range s.PublishBindings {
		if b.Domain == binding.Domain {
			s.PublishBindings[i] = binding
			return
		}
	}
	s.PublishBindings = append(s.PublishBindings, binding)
}

// ListPublishBindings returns a deep copy of all publish bindings.
func (s *LocalState) ListPublishBindings() []*PublishBinding {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*PublishBinding, len(s.PublishBindings))
	for i, b := range s.PublishBindings {
		cp := *b
		out[i] = &cp
	}
	return out
}

// SetRootTxID stores the root TxID for a given vault index.
// This method properly encapsulates LocalState.mu access. [Audit fix H-4]
func (s *LocalState) SetRootTxID(vaultIdx uint32, txid string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.RootTxID[vaultIdx] = txid
}

// ContainsUTXO checks whether a UTXO with the given txid and vout exists (regardless of spent status).
// [Audit fix M-6]
func (s *LocalState) ContainsUTXO(txid string, vout uint32) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.UTXOs {
		if u.TxID == txid && u.Vout == vout {
			return true
		}
	}
	return false
}

// RemovePublishBinding removes the publish binding for a domain.
func (s *LocalState) RemovePublishBinding(domain string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, b := range s.PublishBindings {
		if b.Domain == domain {
			s.PublishBindings = append(s.PublishBindings[:i], s.PublishBindings[i+1:]...)
			return true
		}
	}
	return false
}

// TxIDBytes converts a hex TxID string to 32 bytes.
func TxIDBytes(hexStr string) ([]byte, error) {
	b, err := hex.DecodeString(hexStr)
	if err != nil {
		return nil, fmt.Errorf("vault: invalid txid hex: %w", err)
	}
	if len(b) != 32 {
		return nil, fmt.Errorf("vault: txid must be 32 bytes, got %d", len(b))
	}
	return b, nil
}
