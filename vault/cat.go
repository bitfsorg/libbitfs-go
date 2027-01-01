package vault

import (
	"bytes"
	"fmt"
	"io"
)

// CatOpts holds options for the Cat (view file) operation.
type CatOpts struct {
	VaultIndex uint32
	Path       string
}

// FileInfo describes a file's metadata returned by Cat/Get.
type FileInfo struct {
	MimeType string
	FileSize uint64
	Access   string
}

// Cat reads a file from the vault and returns its decrypted content.
// The caller is responsible for reading from the returned io.Reader.
func (v *Vault) Cat(opts *CatOpts) (io.Reader, *FileInfo, error) {
	// 1. Find the node by path.
	node := v.State.FindNodeInVault(opts.VaultIndex, opts.Path)
	if node == nil {
		return nil, nil, fmt.Errorf("vault: %q not found", opts.Path)
	}
	if node.Type != "file" {
		return nil, nil, fmt.Errorf("vault: %q is a %s, not a file", opts.Path, node.Type)
	}
	if node.KeyHash == "" {
		return nil, nil, fmt.Errorf("vault: %q has no content (key_hash is empty)", opts.Path)
	}

	if node.Access == "paid" {
		return nil, nil, fmt.Errorf("vault: %q has paid access; use daemon buyer workflow to purchase content", opts.Path)
	}

	// 2. Fetch and decrypt.
	plaintext, err := v.readPlaintext(node)
	if err != nil {
		return nil, nil, fmt.Errorf("vault: %q: %w", opts.Path, err)
	}

	info := &FileInfo{
		MimeType: node.MimeType,
		FileSize: node.FileSize,
		Access:   node.Access,
	}

	return bytes.NewReader(plaintext), info, nil
}
