package password

import "strings"

// commonPasswords is a small built-in list of passwords long enough to pass
// the length rule yet among the first an attacker tries. It is only a floor
// until the 100k offline list of design §11.4 is embedded (techdebt); the
// HIBP range check is the deployment's breach check meanwhile.
var commonPasswords = newWordSet(
	"password", "password1", "password12", "password123", "password1234", "password12345", "password123456",
	"passw0rd", "p@ssw0rd", "p@ssword", "p@ssword123", "passwordpassword", "mypassword", "letmein123",
	"12345678", "123456789", "1234567890", "12345678910", "123456789012", "1234567890123", "0123456789",
	"11111111", "111111111", "1111111111", "000000000", "0000000000", "87654321", "987654321", "9876543210",
	"qwertyuiop", "qwertyuiop1", "qwertyuiop12", "qwerty123456", "qwerty12345", "qwertyqwerty", "asdfghjkl",
	"asdfghjkl123", "zxcvbnm123", "1q2w3e4r5t", "1q2w3e4r5t6y", "1qaz2wsx3edc", "qazwsxedc", "qazwsxedcrfv",
	"iloveyou", "iloveyou123", "sunshine123", "princess123", "football123", "baseball123", "superman123",
	"welcome123", "welcome1234", "admin123456", "administrator", "changeme123", "trustno1234", "abc123456789",
	"abcdefghijkl", "abcd12345678", "aaaaaaaaaaaa", "monkey123456", "dragon123456", "master123456",
	"meshtransit", "meshtransit1", "meshtransit123", "vpnpassword", "zerotrust123",
)

type wordSet map[string]struct{}

func newWordSet(words ...string) wordSet {
	set := make(wordSet, len(words))
	for _, word := range words {
		set[word] = struct{}{}
	}
	return set
}

// Contains compares case-insensitively.
func (set wordSet) Contains(password []byte) bool {
	_, found := set[strings.ToLower(string(password))]
	return found
}
