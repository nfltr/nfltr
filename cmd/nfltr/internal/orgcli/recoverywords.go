// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgcli

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"unicode"

	"github.com/nfltr/nfltr/relaycore/core/pair"
)

// A recovery key in words, for paper: BIP-39 of its 32-byte seed (RFC 8032),
// 24 English words of 11 bits each, the last 8 bits a checksum.
const recoveryWordCount = 24

func recoveryWords(k ed25519.PrivateKey) []string {
	seed := k.Seed()
	defer clear(seed)
	sum := sha256.Sum256(seed)
	n := new(big.Int).SetBytes(append(slices.Clip(seed), sum[0]))
	list, mod, at := pair.Wordlist(), big.NewInt(2048), new(big.Int)
	words := make([]string, recoveryWordCount)
	for i := range words {
		n.DivMod(n, mod, at)
		words[len(words)-1-i] = list[at.Int64()]
	}
	return words
}

// recoveryFromWords is every key in text, 24 words each, whatever their case;
// what holds no letter (the numbers beside them) is passed over.
func recoveryFromWords(text string) ([]ed25519.PrivateKey, error) {
	words := slices.DeleteFunc(strings.Fields(strings.ToLower(text)), func(w string) bool { return !strings.ContainsFunc(w, unicode.IsLetter) })
	if len(words) == 0 || len(words)%recoveryWordCount != 0 {
		return nil, fmt.Errorf("a recovery key is %d words, and here are %d", recoveryWordCount, len(words))
	}
	list := pair.Wordlist()
	var keys []ed25519.PrivateKey
	for ws := range slices.Chunk(words, recoveryWordCount) {
		n := new(big.Int)
		for i, w := range ws {
			at, ok := slices.BinarySearch(list, w)
			if !ok {
				return nil, fmt.Errorf("word %d is not one of a recovery key's words", i+1) // not the word: it may be a secret typed wrong
			}
			n.Or(n.Lsh(n, 11), big.NewInt(int64(at)))
		}
		b := n.FillBytes(make([]byte, ed25519.SeedSize+1))
		if sum := sha256.Sum256(b[:ed25519.SeedSize]); sum[0] != b[ed25519.SeedSize] {
			return nil, errors.New("these are not a recovery key's words in their order: one of them is wrong")
		}
		keys = append(keys, ed25519.NewKeyFromSeed(b[:ed25519.SeedSize]))
		clear(b)
	}
	return keys, nil
}
