package signin

import (
	"encoding/base64"
	"encoding/binary"
)

// DexSubject is the subject the identity broker (Dex) issues for a user ID
// of one connector: the unpadded base64url of the IDTokenSubject protobuf
// {user_id: 1, conn_id: 2}. Core keys Accounts by this subject. A test pins
// it against vectors Dex v2.45.1 produced; a different encoding would orphan
// every Account.
func DexSubject(userID, connectorID string) string {
	message := make([]byte, 0, len(userID)+len(connectorID)+8)
	for _, field := range []struct {
		tag   byte
		value string
	}{{0x0a, userID}, {0x12, connectorID}} {
		message = append(message, field.tag)
		message = binary.AppendUvarint(message, uint64(len(field.value)))
		message = append(message, field.value...)
	}
	return base64.RawURLEncoding.EncodeToString(message)
}
