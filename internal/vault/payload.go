package vault

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"

	"github.com/ollykeran/sshush/internal/securewire"
	"github.com/ollykeran/sshush/internal/utils"
)

// BuildSetAutoloadPayload builds the extension payload for vault-set-autoload.
func BuildSetAutoloadPayload(fingerprint string, autoload bool) []byte {
	fp := []byte(fingerprint)
	payload := make([]byte, 4+len(fp)+1)
	binary.BigEndian.PutUint32(payload[:4], uint32(len(fp)))
	copy(payload[4:], fp)
	if autoload {
		payload[4+len(fp)] = 1
	}
	return payload
}

// BuildSetCommentPayload builds the extension payload for vault-set-comment.
// Format: 4-byte big-endian fingerprint length, fingerprint bytes,
// 4-byte big-endian comment length, comment UTF-8 bytes.
func BuildSetCommentPayload(fingerprint, comment string) []byte {
	fp := []byte(fingerprint)
	cmt := []byte(comment)
	payload := make([]byte, 4+len(fp)+4+len(cmt))
	binary.BigEndian.PutUint32(payload[:4], uint32(len(fp)))
	copy(payload[4:], fp)
	commentOffset := 4 + len(fp)
	binary.BigEndian.PutUint32(payload[commentOffset:commentOffset+4], uint32(len(cmt)))
	copy(payload[commentOffset+4:], cmt)
	return payload
}

// BuildAddKeyOptsPayload builds the extension payload for add-key-opts from a key file path,
// in secure memory for the caller to securemem.Free.
// Format (version 1): 1-byte version (0x01), 4-byte big-endian PEM length, PEM bytes,
// 1 byte autoload (0 or 1), 4-byte big-endian filepath length, filepath UTF-8 bytes.
func BuildAddKeyOptsPayload(path string, autoload bool) ([]byte, error) {
	pemData, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("vault: read key file %s: %w", path, err)
	}
	defer clear(pemData)
	return buildAddKeyOptsPayloadPEM(pemData, recordedPath(path), autoload), nil
}

// recordedPath is path as recorded in the vault: absolute, and in the form
// that says which environment it is in (see [utils.SourcePath]).
func recordedPath(path string) string {
	if path == "" {
		return ""
	}
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	return utils.SourcePath(path)
}

// buildAddKeyOptsPayloadPEM is BuildAddKeyOptsPayload for a key already in
// memory; path is recorded as where it came from. The payload is in secure
// memory, for the caller to securemem.Free.
func buildAddKeyOptsPayloadPEM(pemData []byte, path string, autoload bool) []byte {
	autoloadByte := byte(0)
	if autoload {
		autoloadByte = 1
	}
	// version 1: includes filepath
	return securewire.Build(securewire.Byte(1), securewire.String(pemData), securewire.Byte(autoloadByte), securewire.Text(path))
}
