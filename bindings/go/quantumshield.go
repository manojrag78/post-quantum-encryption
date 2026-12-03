// Package quantumshield provides Go cgo bindings for the QuantumShield PQC Rust core.
//
// Build the static/shared FFI library first from the repo root:
//
//	cargo build -p quantumshield-pqc-ffi --release
package quantumshield

/*
#cgo CFLAGS: -I${SRCDIR}/ffi
#cgo windows LDFLAGS: -L${SRCDIR}/../../target/release -lquantumshield_pqc_ffi -lws2_32 -luserenv -lbcrypt -lntdll
#cgo linux LDFLAGS: -L${SRCDIR}/../../target/release -lquantumshield_pqc_ffi -lm -ldl -lpthread
#cgo darwin LDFLAGS: -L${SRCDIR}/../../target/release -lquantumshield_pqc_ffi -framework Security
#include "quantumshield_pqc.h"
*/
import "C"
import (
	"errors"
	"fmt"
	"unsafe"
)

type KemAlgorithm uint8

const (
	MlKem512  KemAlgorithm = C.QSHIELD_ML_KEM_512
	MlKem768  KemAlgorithm = C.QSHIELD_ML_KEM_768
	MlKem1024 KemAlgorithm = C.QSHIELD_ML_KEM_1024
)

type AeadAlgorithm uint8

const (
	Aes256Gcm        AeadAlgorithm = C.QSHIELD_AEAD_AES_256_GCM
	ChaCha20Poly1305 AeadAlgorithm = C.QSHIELD_AEAD_CHACHA20_POLY1305
)

type DsaAlgorithm uint8

const (
	MlDsa44 DsaAlgorithm = C.QSHIELD_ML_DSA_44
	MlDsa65 DsaAlgorithm = C.QSHIELD_ML_DSA_65
	MlDsa87 DsaAlgorithm = C.QSHIELD_ML_DSA_87
)

func copyAndFree(ptr *C.uint8_t, length C.size_t) []byte {
	if ptr == nil || length == 0 {
		return nil
	}
	defer C.qshield_free_bytes(ptr, length)
	return C.GoBytes(unsafe.Pointer(ptr), C.int(length))
}

func ptrLen(b []byte) (*C.uint8_t, C.size_t) {
	if len(b) == 0 {
		return nil, 0
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0])), C.size_t(len(b))
}

// MlKemGenerateKeyPair generates an ML-KEM (FIPS 203) public and private keypair.
func MlKemGenerateKeyPair(alg KemAlgorithm) (publicKey []byte, privateKey []byte, err error) {
	var pkPtr, skPtr *C.uint8_t
	var pkLen, skLen C.size_t
	rc := C.qshield_ml_kem_generate_keypair(C.uint8_t(alg), &pkPtr, &pkLen, &skPtr, &skLen)
	if rc != 0 {
		return nil, nil, fmt.Errorf("quantumshield: ml-kem keygen failed (%d)", rc)
	}
	return copyAndFree(pkPtr, pkLen), copyAndFree(skPtr, skLen), nil
}

// Encrypt encrypts plaintext into a versioned QSHD hybrid envelope.
func Encrypt(kem KemAlgorithm, aead AeadAlgorithm, recipientPublicKey, plaintext, keyID, aad []byte) ([]byte, error) {
	pkPtr, pkLen := ptrLen(recipientPublicKey)
	ptPtr, ptLen := ptrLen(plaintext)
	kidPtr, kidLen := ptrLen(keyID)
	aadPtr, aadLen := ptrLen(aad)

	var outPtr *C.uint8_t
	var outLen C.size_t
	rc := C.qshield_hybrid_encrypt(
		C.uint8_t(kem), C.uint8_t(aead),
		pkPtr, pkLen,
		ptPtr, ptLen,
		kidPtr, kidLen,
		aadPtr, aadLen,
		&outPtr, &outLen,
	)
	if rc != 0 {
		return nil, fmt.Errorf("quantumshield: hybrid encrypt failed (%d)", rc)
	}
	return copyAndFree(outPtr, outLen), nil
}

// Decrypt decrypts a QSHD hybrid envelope using the recipient's ML-KEM private key.
func Decrypt(kem KemAlgorithm, recipientPrivateKey, ciphertext, aad []byte) ([]byte, error) {
	skPtr, skLen := ptrLen(recipientPrivateKey)
	ctPtr, ctLen := ptrLen(ciphertext)
	aadPtr, aadLen := ptrLen(aad)

	var outPtr *C.uint8_t
	var outLen C.size_t
	rc := C.qshield_hybrid_decrypt(
		C.uint8_t(kem),
		skPtr, skLen,
		ctPtr, ctLen,
		aadPtr, aadLen,
		&outPtr, &outLen,
	)
	if rc != 0 {
		return nil, fmt.Errorf("quantumshield: hybrid decrypt failed (%d)", rc)
	}
	return copyAndFree(outPtr, outLen), nil
}

// MlDsaGenerateKeyPair generates an ML-DSA (FIPS 204) public and private keypair.
func MlDsaGenerateKeyPair(alg DsaAlgorithm) (publicKey []byte, privateKey []byte, err error) {
	var pkPtr, skPtr *C.uint8_t
	var pkLen, skLen C.size_t
	rc := C.qshield_ml_dsa_generate_keypair(C.uint8_t(alg), &pkPtr, &pkLen, &skPtr, &skLen)
	if rc != 0 {
		return nil, nil, fmt.Errorf("quantumshield: ml-dsa keygen failed (%d)", rc)
	}
	return copyAndFree(pkPtr, pkLen), copyAndFree(skPtr, skLen), nil
}

// MlDsaSign signs a message with an optional FIPS 204 context string.
func MlDsaSign(alg DsaAlgorithm, privateKey, message, context []byte) ([]byte, error) {
	skPtr, skLen := ptrLen(privateKey)
	msgPtr, msgLen := ptrLen(message)
	ctxPtr, ctxLen := ptrLen(context)

	var outPtr *C.uint8_t
	var outLen C.size_t
	rc := C.qshield_ml_dsa_sign(C.uint8_t(alg), skPtr, skLen, msgPtr, msgLen, ctxPtr, ctxLen, &outPtr, &outLen)
	if rc != 0 {
		return nil, fmt.Errorf("quantumshield: ml-dsa sign failed (%d)", rc)
	}
	return copyAndFree(outPtr, outLen), nil
}

// MlDsaVerify verifies an ML-DSA signature.
func MlDsaVerify(alg DsaAlgorithm, publicKey, message, signature, context []byte) (bool, error) {
	pkPtr, pkLen := ptrLen(publicKey)
	msgPtr, msgLen := ptrLen(message)
	sigPtr, sigLen := ptrLen(signature)
	ctxPtr, ctxLen := ptrLen(context)

	rc := C.qshield_ml_dsa_verify(C.uint8_t(alg), pkPtr, pkLen, msgPtr, msgLen, sigPtr, sigLen, ctxPtr, ctxLen)
	if rc < 0 {
		return false, errors.New("quantumshield: ml-dsa verify error")
	}
	return rc == 1, nil
}
