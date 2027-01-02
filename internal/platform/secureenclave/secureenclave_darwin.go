// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

//go:build darwin && !nfltr_fakeenclave

package secureenclave

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"sync"
	"unsafe"

	"github.com/ebitengine/purego"
	"github.com/ebitengine/purego/objc"
)

// The Security.framework calls, as CryptoKit's SecureEnclave.P256 makes
// them: SecKeyCreateRandomKey with kSecAttrTokenIDSecureEnclave and no
// keychain item (an unsigned binary may not write the data protection
// keychain), its "toid" attribute as the reference, SecKeyCreateWithData
// to use it again, and an LAContext per approval.
const (
	cfUTF8                = 0x08000100 // kCFStringEncodingUTF8
	cfSInt32              = 3          // kCFNumberSInt32Type
	acUserPresence        = 1 << 0     // kSecAccessControlUserPresence: biometry or the password
	acPrivateKeyUsage     = 1 << 30    // kSecAccessControlPrivateKeyUsage
	errSecUserCanceled    = -128
	errSecAuthFailed      = -25293
	errSecNotInteractive  = -25308
	laUserCancel          = -2
	laSystemCancel        = -4
	laAppCancel           = -9
	laAuthenticationFails = -1
	laNotInteractive      = -1004
)

func refuseInTest() error {
	if os.Getenv(FakeEnv) != "" {
		return ErrRealInTest
	}
	return nil
}

var (
	loadOnce sync.Once
	loadErr  error

	cfRelease                  func(uintptr)
	cfDataCreate               func(alloc uintptr, b *byte, n int) uintptr
	cfDataGetLength            func(uintptr) int
	cfDataGetBytePtr           func(uintptr) unsafe.Pointer
	cfDictionaryCreate         func(alloc uintptr, keys, vals *uintptr, n int, kcb, vcb uintptr) uintptr
	cfDictionaryGetValue       func(dict, key uintptr) uintptr
	cfStringCreateWithCString  func(alloc uintptr, s *byte, enc uint32) uintptr
	cfNumberCreate             func(alloc uintptr, typ int, v *int32) uintptr
	cfErrorGetCode             func(uintptr) int
	secAccessControlCreate     func(alloc, prot uintptr, flags uint64, err *uintptr) uintptr
	secKeyCreateRandomKey      func(params uintptr, err *uintptr) uintptr
	secKeyCopyAttributes       func(key uintptr) uintptr
	secKeyCopyPublicKey        func(key uintptr) uintptr
	secKeyCopyExternalRep      func(key uintptr, err *uintptr) uintptr
	secKeyCreateWithData       func(data, attrs uintptr, err *uintptr) uintptr
	secKeyCreateSignature      func(key, alg, data uintptr, err *uintptr) uintptr
	keyCallBacks, valCallBacks uintptr

	kCFBooleanFalse, kSecAttrKeyType, kSecAttrKeyTypeEC, kSecAttrKeySizeInBits, kSecAttrTokenID,
	kSecAttrTokenIDSecureEnclave, kSecPrivateKeyAttrs, kSecAttrIsPermanent, kSecAttrAccessControl,
	kSecAttrAccessibleWhenUnlockedThisDeviceOnly, kSecAttrKeyClass, kSecAttrKeyClassPrivate,
	kSecUseAuthenticationContext, kSecAlgDigestSHA256, toidKey uintptr
)

func load() error {
	if err := refuseInTest(); err != nil {
		return err
	}
	loadOnce.Do(func() { loadErr = loadFrameworks() })
	return loadErr
}

func loadFrameworks() error {
	open := func(name string) (uintptr, error) {
		return purego.Dlopen("/System/Library/Frameworks/"+name+".framework/"+name, purego.RTLD_NOW|purego.RTLD_GLOBAL)
	}
	cf, err := open("CoreFoundation")
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	sec, err := open("Security")
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	if _, err := open("LocalAuthentication"); err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	purego.RegisterLibFunc(&cfRelease, cf, "CFRelease")
	purego.RegisterLibFunc(&cfDataCreate, cf, "CFDataCreate")
	purego.RegisterLibFunc(&cfDataGetLength, cf, "CFDataGetLength")
	purego.RegisterLibFunc(&cfDataGetBytePtr, cf, "CFDataGetBytePtr")
	purego.RegisterLibFunc(&cfDictionaryCreate, cf, "CFDictionaryCreate")
	purego.RegisterLibFunc(&cfDictionaryGetValue, cf, "CFDictionaryGetValue")
	purego.RegisterLibFunc(&cfStringCreateWithCString, cf, "CFStringCreateWithCString")
	purego.RegisterLibFunc(&cfNumberCreate, cf, "CFNumberCreate")
	purego.RegisterLibFunc(&cfErrorGetCode, cf, "CFErrorGetCode")
	purego.RegisterLibFunc(&secAccessControlCreate, sec, "SecAccessControlCreateWithFlags")
	purego.RegisterLibFunc(&secKeyCreateRandomKey, sec, "SecKeyCreateRandomKey")
	purego.RegisterLibFunc(&secKeyCopyAttributes, sec, "SecKeyCopyAttributes")
	purego.RegisterLibFunc(&secKeyCopyPublicKey, sec, "SecKeyCopyPublicKey")
	purego.RegisterLibFunc(&secKeyCopyExternalRep, sec, "SecKeyCopyExternalRepresentation")
	purego.RegisterLibFunc(&secKeyCreateWithData, sec, "SecKeyCreateWithData")
	purego.RegisterLibFunc(&secKeyCreateSignature, sec, "SecKeyCreateSignature")
	if keyCallBacks, err = purego.Dlsym(cf, "kCFTypeDictionaryKeyCallBacks"); err != nil {
		return err
	}
	if valCallBacks, err = purego.Dlsym(cf, "kCFTypeDictionaryValueCallBacks"); err != nil {
		return err
	}
	for _, g := range []struct {
		lib  uintptr
		name string
		to   *uintptr
	}{
		{cf, "kCFBooleanFalse", &kCFBooleanFalse},
		{sec, "kSecAttrKeyType", &kSecAttrKeyType},
		{sec, "kSecAttrKeyTypeECSECPrimeRandom", &kSecAttrKeyTypeEC},
		{sec, "kSecAttrKeySizeInBits", &kSecAttrKeySizeInBits},
		{sec, "kSecAttrTokenID", &kSecAttrTokenID},
		{sec, "kSecAttrTokenIDSecureEnclave", &kSecAttrTokenIDSecureEnclave},
		{sec, "kSecPrivateKeyAttrs", &kSecPrivateKeyAttrs},
		{sec, "kSecAttrIsPermanent", &kSecAttrIsPermanent},
		{sec, "kSecAttrAccessControl", &kSecAttrAccessControl},
		{sec, "kSecAttrAccessibleWhenUnlockedThisDeviceOnly", &kSecAttrAccessibleWhenUnlockedThisDeviceOnly},
		{sec, "kSecAttrKeyClass", &kSecAttrKeyClass},
		{sec, "kSecAttrKeyClassPrivate", &kSecAttrKeyClassPrivate},
		{sec, "kSecUseAuthenticationContext", &kSecUseAuthenticationContext},
		{sec, "kSecKeyAlgorithmECDSASignatureDigestX962SHA256", &kSecAlgDigestSHA256},
	} {
		p, err := purego.Dlsym(g.lib, g.name)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrUnavailable, err)
		}
		*g.to = **(**uintptr)(unsafe.Pointer(&p)) // #nosec G103 -- the global's value (a CFStringRef or CFBooleanRef) at the address dlsym gave // nosemgrep: use-of-unsafe-block -- same reason
	}
	toidKey = cfString("toid") // the token object id: the Enclave's wrapped key (kSecAttrTokenOID)
	return nil
}

func cfString(s string) uintptr {
	b := append([]byte(s), 0)
	return cfStringCreateWithCString(0, &b[0], cfUTF8)
}

func cfData(b []byte) uintptr {
	if len(b) == 0 {
		return cfDataCreate(0, nil, 0)
	}
	r := cfDataCreate(0, &b[0], len(b))
	runtime.KeepAlive(b)
	return r
}

func goBytes(data uintptr) []byte {
	n := cfDataGetLength(data)
	if n == 0 {
		return nil
	}
	return append([]byte(nil), unsafe.Slice((*byte)(cfDataGetBytePtr(data)), n)...) // #nosec G103 -- a copy of the CFData's n bytes, while data is held // nosemgrep: use-of-unsafe-block -- same reason
}

func cfDict(kv ...uintptr) uintptr {
	var keys, vals []uintptr
	for i := 0; i < len(kv); i += 2 {
		keys, vals = append(keys, kv[i]), append(vals, kv[i+1]) // #nosec G602 -- kv is key, value pairs: i+1 < len(kv)
	}
	return cfDictionaryCreate(0, &keys[0], &vals[0], len(keys), keyCallBacks, valCallBacks)
}

// cfErr releases e and is its error, kind where the code says nothing
// more precise.
func cfErr(e uintptr, kind error, what string) error {
	if e == 0 {
		return fmt.Errorf("%w (%s)", kind, what)
	}
	defer cfRelease(e)
	code := cfErrorGetCode(e)
	switch code {
	case errSecUserCanceled, errSecAuthFailed, laUserCancel, laSystemCancel, laAppCancel, laAuthenticationFails:
		kind = ErrCancelled
	case errSecNotInteractive, laNotInteractive:
		kind = ErrNoDesktop
	}
	return fmt.Errorf("%w (%s: %d)", kind, what, code)
}

func available() error {
	if err := load(); err != nil {
		return err
	}
	_, _, err := create(false) // a throwaway key: no prompt, nothing kept
	return err
}

func create(presence bool) ([]byte, []byte, error) {
	if err := load(); err != nil {
		return nil, nil, err
	}
	flags := uint64(acPrivateKeyUsage)
	if presence {
		flags |= acUserPresence
	}
	var e uintptr
	ac := secAccessControlCreate(0, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &e)
	if ac == 0 {
		return nil, nil, cfErr(e, ErrUnavailable, "access control")
	}
	defer cfRelease(ac)
	priv := cfDict(kSecAttrIsPermanent, kCFBooleanFalse, kSecAttrAccessControl, ac)
	defer cfRelease(priv)
	size := int32(256)
	bits := cfNumberCreate(0, cfSInt32, &size)
	defer cfRelease(bits)
	params := cfDict(kSecAttrKeyType, kSecAttrKeyTypeEC, kSecAttrKeySizeInBits, bits,
		kSecAttrTokenID, kSecAttrTokenIDSecureEnclave, kSecPrivateKeyAttrs, priv)
	defer cfRelease(params)
	key := secKeyCreateRandomKey(params, &e)
	if key == 0 {
		return nil, nil, cfErr(e, ErrUnavailable, "SecKeyCreateRandomKey")
	}
	defer cfRelease(key)
	attrs := secKeyCopyAttributes(key)
	if attrs == 0 {
		return nil, nil, fmt.Errorf("%w: the new key has no attributes", ErrUnavailable)
	}
	defer cfRelease(attrs)
	toid := cfDictionaryGetValue(attrs, toidKey) // not retained: attrs owns it
	if toid == 0 {
		return nil, nil, fmt.Errorf("%w: the new key has no reference", ErrUnavailable)
	}
	pub, err := pubOf(key)
	if err != nil {
		return nil, nil, err
	}
	return goBytes(toid), pub, nil
}

func pubOf(key uintptr) ([]byte, error) {
	pk := secKeyCopyPublicKey(key)
	if pk == 0 {
		return nil, fmt.Errorf("%w: no public key", ErrNotHere)
	}
	defer cfRelease(pk)
	var e uintptr
	d := secKeyCopyExternalRep(pk, &e)
	if d == 0 {
		return nil, cfErr(e, ErrNotHere, "the public key")
	}
	defer cfRelease(d)
	return goBytes(d), nil
}

// open is the referenced key, with ctx (an LAContext, or 0) as its approval.
func open(ref []byte, ctx uintptr) (uintptr, error) {
	if err := load(); err != nil {
		return 0, err
	}
	data := cfData(ref)
	defer cfRelease(data)
	kv := []uintptr{kSecAttrKeyType, kSecAttrKeyTypeEC, kSecAttrKeyClass, kSecAttrKeyClassPrivate, kSecAttrTokenID, kSecAttrTokenIDSecureEnclave, toidKey, data} // without toid the Enclave makes a new key
	if ctx != 0 {
		kv = append(kv, kSecUseAuthenticationContext, ctx)
	}
	attrs := cfDict(kv...)
	defer cfRelease(attrs)
	var e uintptr
	key := secKeyCreateWithData(data, attrs, &e)
	if key == 0 {
		return 0, cfErr(e, ErrNotHere, "SecKeyCreateWithData")
	}
	return key, nil
}

func publicKey(ref []byte) ([]byte, error) {
	key, err := open(ref, 0)
	if err != nil {
		return nil, err
	}
	defer cfRelease(key)
	return pubOf(key)
}

type approval struct{ ctx objc.ID }

func approve(reason string) (Approval, error) {
	if err := load(); err != nil {
		return nil, err
	}
	ctx := objc.ID(objc.GetClass("LAContext")).Send(objc.RegisterName("new"))
	if ctx == 0 {
		return nil, fmt.Errorf("%w: no LocalAuthentication context", ErrUnavailable)
	}
	r := cfString(reason) // CFString is NSString (toll-free bridged)
	ctx.Send(objc.RegisterName("setLocalizedReason:"), objc.ID(r))
	cfRelease(r)
	return &approval{ctx: ctx}, nil
}

func (a *approval) Sign(ref, digest []byte) ([]byte, error) {
	if a.ctx == 0 {
		return nil, errors.New("the approval is closed")
	}
	key, err := open(ref, uintptr(a.ctx))
	if err != nil {
		return nil, err
	}
	defer cfRelease(key)
	d := cfData(digest)
	defer cfRelease(d)
	var e uintptr
	sig := secKeyCreateSignature(key, kSecAlgDigestSHA256, d, &e)
	if sig == 0 {
		return nil, cfErr(e, ErrNotHere, "SecKeyCreateSignature")
	}
	defer cfRelease(sig)
	return goBytes(sig), nil
}

// Close invalidates the context: no later signature uses its approval.
func (a *approval) Close() {
	if a.ctx == 0 {
		return
	}
	a.ctx.Send(objc.RegisterName("invalidate"))
	a.ctx.Send(objc.RegisterName("release"))
	a.ctx = 0
}
