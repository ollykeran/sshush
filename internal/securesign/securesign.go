// Package securesign reads, keeps and signs with private keys without
// leaving copies of them in memory: keys are read and written in secure
// memory (ReadPEM, MarshalKey, ParsePKCS8) and signed with in a way that
// leaves nothing behind (Sign).
package securesign
