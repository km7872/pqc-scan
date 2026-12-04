package crypto

import (
    "crypto/ecdsa"
    "crypto/rsa"
)

func generate(random Reader) (*rsa.PrivateKey, error) {
    return rsa.GenerateKey(random, 2048)
}

func sign(key *ecdsa.PrivateKey) {}
