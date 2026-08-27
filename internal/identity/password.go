package identity

import (
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
)

type passwordParams struct {
	memory      uint32
	iterations  uint32
	parallelism uint8
	saltLength  uint32
	keyLength   uint32
}

var defaultPasswordParams = passwordParams{
	memory:      64 * 1024,
	iterations:  3,
	parallelism: 2,
	saltLength:  16,
	keyLength:   32,
}

func hashPassword(password string, params passwordParams, random io.Reader) (string, error) {
	if err := validatePassword(password); err != nil {
		return "", err
	}
	salt := make([]byte, params.saltLength)
	if _, err := io.ReadFull(random, salt); err != nil {
		return "", fmt.Errorf("generate password salt: %w", err)
	}
	hash := argon2.IDKey([]byte(password), salt, params.iterations, params.memory, params.parallelism, params.keyLength)
	return fmt.Sprintf(
		"$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version,
		params.memory,
		params.iterations,
		params.parallelism,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(hash),
	), nil
}

func verifyPassword(password, encoded string) bool {
	params, salt, expectedHash, err := parsePasswordHash(encoded)
	if err != nil || len(password) > 1024 {
		return false
	}
	actualHash := argon2.IDKey([]byte(password), salt, params.iterations, params.memory, params.parallelism, uint32(len(expectedHash)))
	return subtle.ConstantTimeCompare(actualHash, expectedHash) == 1
}

func parsePasswordHash(encoded string) (passwordParams, []byte, []byte, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return passwordParams{}, nil, nil, errors.New("invalid password hash format")
	}
	version, err := strconv.ParseUint(strings.TrimPrefix(parts[2], "v="), 10, 32)
	if err != nil || int(version) != argon2.Version {
		return passwordParams{}, nil, nil, errors.New("unsupported Argon2 version")
	}

	parameterParts := strings.Split(parts[3], ",")
	if len(parameterParts) != 3 {
		return passwordParams{}, nil, nil, errors.New("invalid Argon2 parameters")
	}
	memory, err := parseParameter(parameterParts[0], "m=", 32)
	if err != nil {
		return passwordParams{}, nil, nil, err
	}
	iterations, err := parseParameter(parameterParts[1], "t=", 32)
	if err != nil {
		return passwordParams{}, nil, nil, err
	}
	parallelism, err := parseParameter(parameterParts[2], "p=", 8)
	if err != nil {
		return passwordParams{}, nil, nil, err
	}
	if memory < 8*1024 || memory > 256*1024 || iterations < 1 || iterations > 10 || parallelism < 1 || parallelism > 8 {
		return passwordParams{}, nil, nil, errors.New("Argon2 parameters are outside allowed bounds")
	}

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(salt) < 16 || len(salt) > 64 {
		return passwordParams{}, nil, nil, errors.New("invalid password salt")
	}
	expectedHash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(expectedHash) < 16 || len(expectedHash) > 64 {
		return passwordParams{}, nil, nil, errors.New("invalid password hash")
	}

	return passwordParams{
		memory:      uint32(memory),
		iterations:  uint32(iterations),
		parallelism: uint8(parallelism),
		saltLength:  uint32(len(salt)),
		keyLength:   uint32(len(expectedHash)),
	}, salt, expectedHash, nil
}

func parseParameter(value, prefix string, bitSize int) (uint64, error) {
	if !strings.HasPrefix(value, prefix) {
		return 0, errors.New("invalid Argon2 parameter")
	}
	parsed, err := strconv.ParseUint(strings.TrimPrefix(value, prefix), 10, bitSize)
	if err != nil {
		return 0, errors.New("invalid Argon2 parameter")
	}
	return parsed, nil
}

func validatePassword(password string) error {
	if len(password) < 12 {
		return errors.New("password must contain at least 12 characters")
	}
	if len(password) > 1024 {
		return errors.New("password must contain at most 1024 characters")
	}
	return nil
}
