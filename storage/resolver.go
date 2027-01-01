package storage

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// MaxContentResponseSize is the maximum allowed response body size for content
// fetches (1 GB). This prevents memory exhaustion from malicious endpoints.
const MaxContentResponseSize = 1 << 30

// ContentResolver fetches encrypted content by key_hash from multiple sources
// in priority order: local FileStore -> daemon HTTP endpoints.
// It returns ciphertext only; the caller is responsible for decryption.
//
// ContentResolver is NOT safe for concurrent mutation of its fields (Store,
// Endpoints, Client). Configure these before first use and do not modify them
// while Fetch is being called from other goroutines. Concurrent Fetch calls
// are safe if the fields are not being modified. [Audit fix L-8]
type ContentResolver struct {
	Store     *FileStore   // local content-addressed storage
	Endpoints []string     // daemon/CDN base URLs (e.g. "http://localhost:8080")
	Client    *http.Client // HTTP client for remote fetches; nil uses default
}

// NewContentResolver creates a ContentResolver with the given local store.
// Endpoints and Client can be set after creation.
func NewContentResolver(store *FileStore) *ContentResolver {
	return &ContentResolver{
		Store: store,
		Client: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

// Fetch retrieves ciphertext for the given key_hash, trying sources in order:
//  1. Local FileStore (~/.bitfs/storage/)
//  2. Daemon HTTP endpoints (GET /_bitfs/data/{hex(keyHash)})
//
// Returns the first successful result or an error if all sources fail.
func (r *ContentResolver) Fetch(keyHash []byte) ([]byte, error) {
	if err := validateKeyHash(keyHash); err != nil {
		return nil, err
	}

	// 1. Try local storage first.
	if r.Store != nil {
		data, err := r.Store.Get(keyHash)
		if err == nil {
			return data, nil
		}
		// Only continue if not found; other errors are real failures.
		if !errors.Is(err, ErrNotFound) {
			return nil, fmt.Errorf("resolver: local store: %w", err)
		}
	}

	// 2. Try daemon HTTP endpoints.
	data, err := r.FetchRemote(keyHash, "")
	if err != nil {
		return nil, err
	}
	// Note: keyHash is SHA256(SHA256(plaintext)) — a content-addressing
	// key, not a hash of the wire data. The stored/served bytes are
	// ciphertext whose hash bears no relation to keyHash. Integrity of
	// the ciphertext is verified at the decryption layer (AES-256-GCM
	// authenticated encryption), not here.
	//
	// Cache locally for future access.
	if r.Store != nil {
		_ = r.Store.Put(keyHash, data) // best-effort cache
	}
	return data, nil
}

// FetchRemote retrieves ciphertext from the daemon endpoints only, without
// caching it. Nodes with identical plaintext share a key_hash but not a
// ciphertext; pnodeHex, if set, tells the daemon which node's content is wanted.
func (r *ContentResolver) FetchRemote(keyHash []byte, pnodeHex string) ([]byte, error) {
	if err := validateKeyHash(keyHash); err != nil {
		return nil, err
	}
	hashHex := hex.EncodeToString(keyHash)
	ref := hashHex
	if pnodeHex != "" {
		ref += "?pnode=" + pnodeHex
	}
	client := r.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}

	for _, ep := range r.Endpoints {
		data, err := r.fetchFromEndpoint(client, ep, ref)
		if err == nil {
			return data, nil
		}
		// Continue to next endpoint on any error.
	}

	return nil, fmt.Errorf("resolver: %w: key_hash %s", ErrNotFound, hashHex)
}

// fetchFromEndpoint fetches ciphertext from a single daemon endpoint.
// Endpoint: GET {baseURL}/_bitfs/data/{hashHex}
func (r *ContentResolver) fetchFromEndpoint(client *http.Client, baseURL, hashHex string) ([]byte, error) {
	url := baseURL + "/_bitfs/data/" + hashHex

	resp, err := client.Get(url)
	if err != nil {
		return nil, fmt.Errorf("resolver: endpoint %s: %w", baseURL, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("resolver: endpoint %s: HTTP %d", baseURL, resp.StatusCode)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxContentResponseSize))
	if err != nil {
		return nil, fmt.Errorf("resolver: endpoint %s: read body: %w", baseURL, err)
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("resolver: endpoint %s: empty response", baseURL)
	}

	return data, nil
}
