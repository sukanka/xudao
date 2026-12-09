// Command h2-go-peer is an independent Go reference peer used to check the
// bytes that xudao's outbound HTTP/2 PUT transport emits.
//
// It is a hand-written fixture, not xray, v2ray, mihomo, or any other upstream
// proxy. It implements only the small subset needed by the interop test: a TLS
// HTTP/2 server that accepts PUT streams, parses the VLESS or VMess request
// header carried in the request body, and echoes the remaining payload. It
// deliberately withholds the HTTP/2 response until it has read that first proxy
// write, so a client that waited for the response before writing would deadlock
// and be caught by the harness.
//
// The server reports the observed HTTP/2 envelope, ALPN, handshake, half-close,
// and echo byte counts as line-oriented `case.field=value` records so the Rust
// test can assert on the peer's view of the wire without extra dependencies.
package main

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"hash/crc32"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	expectedAuthority = "h2.example.invalid:8443"
	vlessPath         = "/vless"
	vmessPath         = "/vmess"
	vlessUUID         = "22222222-2222-4222-8222-222222222222"
	vmessUUID         = "11111111-1111-4111-8111-111111111111"
	readTimeout       = 15 * time.Second
)

// VLESS and VMess address type bytes. These are not the SOCKS5 type bytes.
const (
	addrDomain = 0x02
	addrIPv4   = 0x01
	addrIPv6   = 0x03
)

// VMess AEAD KDF labels, matching v2ray's construction.
var (
	kdfSalt            = []byte("VMess AEAD KDF")
	kdfAuthID          = []byte("AES Auth ID Encryption")
	kdfHeaderLengthKey = []byte("VMess Header AEAD Key_Length")
	kdfHeaderLengthIV  = []byte("VMess Header AEAD Nonce_Length")
	kdfHeaderKey       = []byte("VMess Header AEAD Key")
	kdfHeaderIV        = []byte("VMess Header AEAD Nonce")
	kdfRespLengthKey   = []byte("AEAD Resp Header Len Key")
	kdfRespLengthIV    = []byte("AEAD Resp Header Len IV")
	kdfRespHeaderKey   = []byte("AEAD Resp Header Key")
	kdfRespHeaderIV    = []byte("AEAD Resp Header IV")
	vmessUUIDsuffix    = []byte("c48619fe-8f02-49e0-b9e9-edf763e17e21")
)

// report is the peer's view of one proxy stream.
type report struct {
	protocol        string
	alpn            string
	method          string
	authority       string
	path            string
	userAgent       string
	acceptEncoding  string
	firstWriteLen   int
	firstWriteHex   string
	handshakeOK     bool
	handshakeError  string
	command         int
	target          string
	payloadEchoed   int
	requestHalfDone bool
	responseClosed  bool
	streamError     string
}

// recorder stores one report per protocol and rewrites the whole file
// atomically so the Rust side never observes a partial update.
type recorder struct {
	mu      sync.Mutex
	path    string
	reports map[string]report
}

func (r *recorder) record(name string, rep report) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reports[name] = rep

	var out strings.Builder
	for _, key := range []string{"vless", "vmess"} {
		current, ok := r.reports[key]
		if !ok {
			continue
		}
		for _, line := range current.lines(key) {
			out.WriteString(line)
			out.WriteByte('\n')
		}
	}
	tmp := r.path + ".tmp"
	if err := os.WriteFile(tmp, []byte(out.String()), 0o644); err != nil {
		log.Printf("write report: %v", err)
		return
	}
	if err := os.Rename(tmp, r.path); err != nil {
		log.Printf("replace report: %v", err)
	}
}

func (r report) lines(prefix string) []string {
	lines := []string{
		prefix + ".protocol=" + r.protocol,
		prefix + ".alpn=" + r.alpn,
		prefix + ".method=" + r.method,
		prefix + ".authority=" + r.authority,
		prefix + ".path=" + r.path,
		prefix + ".user_agent=" + r.userAgent,
		prefix + ".accept_encoding=" + r.acceptEncoding,
		prefix + ".first_write_len=" + strconv.Itoa(r.firstWriteLen),
		prefix + ".first_write_hex=" + r.firstWriteHex,
		prefix + ".handshake_ok=" + strconv.FormatBool(r.handshakeOK),
		prefix + ".command=" + strconv.Itoa(r.command),
		prefix + ".target=" + r.target,
		prefix + ".payload_echoed=" + strconv.Itoa(r.payloadEchoed),
		prefix + ".request_half_close=" + strconv.FormatBool(r.requestHalfDone),
		prefix + ".response_closed=" + strconv.FormatBool(r.responseClosed),
	}
	if r.handshakeError != "" {
		lines = append(lines, prefix+".handshake_error="+r.handshakeError)
	}
	if r.streamError != "" {
		lines = append(lines, prefix+".stream_error="+r.streamError)
	}
	return lines
}

type fixture struct {
	recorder *recorder
}

func (f *fixture) handle(w http.ResponseWriter, req *http.Request) {
	rep := report{
		alpn:           negotiatedALPN(req),
		method:         req.Method,
		authority:      req.Host,
		path:           req.URL.Path,
		userAgent:      req.UserAgent(),
		acceptEncoding: req.Header.Get("Accept-Encoding"),
	}
	name := ""
	switch req.URL.Path {
	case vlessPath:
		name = "vless"
		rep.protocol = "vless"
	case vmessPath:
		name = "vmess"
		rep.protocol = "vmess"
	}

	if name == "" {
		rep.streamError = "unexpected path " + req.URL.Path
		f.recorder.record("unknown", rep)
		http.Error(w, rep.streamError, http.StatusNotFound)
		return
	}
	if req.Method != http.MethodPut {
		rep.streamError = "unexpected method " + req.Method
		f.recorder.record(name, rep)
		http.Error(w, rep.streamError, http.StatusMethodNotAllowed)
		return
	}
	if req.Host != expectedAuthority {
		rep.streamError = "unexpected authority " + req.Host
		f.recorder.record(name, rep)
		http.Error(w, rep.streamError, http.StatusBadRequest)
		return
	}
	if rep.alpn != "h2" {
		rep.streamError = "unexpected ALPN " + rep.alpn
		f.recorder.record(name, rep)
		http.Error(w, rep.streamError, http.StatusBadRequest)
		return
	}

	br := bufio.NewReaderSize(req.Body, 32*1024)
	// Go's HTTP/2 server keeps the request body readable across this deadline.
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(readTimeout))

	var err error
	switch name {
	case "vless":
		err = f.serveVLESS(w, br, &rep)
	case "vmess":
		err = f.serveVMess(w, br, &rep)
	}
	if err != nil {
		rep.streamError = err.Error()
		if !rep.handshakeOK {
			http.Error(w, "fixture: "+err.Error(), http.StatusBadGateway)
		}
	}
	f.recorder.record(name, rep)
}

// serveVLESS parses the plaintext VLESS request header and echoes the payload.
func (f *fixture) serveVLESS(w http.ResponseWriter, br *bufio.Reader, rep *report) error {
	// version(1) + UUID(16) + addons length(1)
	prefix := make([]byte, 18)
	if _, err := io.ReadFull(br, prefix); err != nil {
		return fmt.Errorf("read VLESS prefix: %w", err)
	}
	addonsLen := int(prefix[17])
	addons := make([]byte, addonsLen)
	if _, err := io.ReadFull(br, addons); err != nil {
		return fmt.Errorf("read VLESS addons: %w", err)
	}
	// command(1) + port(2)
	tail := make([]byte, 3)
	if _, err := io.ReadFull(br, tail); err != nil {
		return fmt.Errorf("read VLESS command: %w", err)
	}
	command := tail[0]
	port := binary.BigEndian.Uint16(tail[1:3])
	addressType := make([]byte, 1)
	if _, err := io.ReadFull(br, addressType); err != nil {
		return fmt.Errorf("read VLESS address type: %w", err)
	}
	host, rawAddress, err := readAddress(addressType[0], br)
	if err != nil {
		return fmt.Errorf("read VLESS address: %w", err)
	}

	first := bytes.Join([][]byte{prefix, addons, tail, addressType, rawAddress}, nil)
	rep.firstWriteLen = len(first)
	rep.firstWriteHex = hex.EncodeToString(first)
	rep.command = int(command)

	if prefix[0] != 0x00 {
		return fmt.Errorf("unexpected VLESS version %d", prefix[0])
	}
	wantUUID, err := parseUUID(vlessUUID)
	if err != nil {
		return err
	}
	if !bytes.Equal(prefix[1:17], wantUUID) {
		return errors.New("VLESS UUID did not match the expected fixture UUID")
	}
	if addonsLen != 0 {
		return fmt.Errorf("unexpected VLESS addons length %d", addonsLen)
	}
	if command != 0x01 {
		return fmt.Errorf("unexpected VLESS command %d", command)
	}
	rep.target = net.JoinHostPort(host, strconv.Itoa(int(port)))
	rep.handshakeOK = true

	// The VLESS client reads the response header before the payload, and the
	// fixture sends it only after consuming the request header above.
	flusher, _ := w.(http.Flusher)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write([]byte{0x00, 0x00}); err != nil {
		return fmt.Errorf("write VLESS response header: %w", err)
	}
	flusher.Flush()

	return echoPayload(w, br, flusher, rep)
}

// serveVMess authenticates and decrypts the VMess request header, emits a valid
// VMess response header, and echoes the decrypted payload.
func (f *fixture) serveVMess(w http.ResponseWriter, br *bufio.Reader, rep *report) error {
	uuid, err := parseUUID(vmessUUID)
	if err != nil {
		return err
	}
	cmdKey := md5.Sum(append(append([]byte{}, uuid...), vmessUUIDsuffix...))

	authID := make([]byte, 16)
	if _, err := io.ReadFull(br, authID); err != nil {
		return fmt.Errorf("read VMess auth id: %w", err)
	}
	authPlain, err := decryptBlock(kdf16(cmdKey[:], kdfAuthID), authID)
	if err != nil {
		return fmt.Errorf("decrypt VMess auth id: %w", err)
	}
	if crc32.ChecksumIEEE(authPlain[:12]) != binary.BigEndian.Uint32(authPlain[12:16]) {
		return errors.New("VMess auth id checksum did not match")
	}

	encryptedLength := make([]byte, 18)
	if _, err := io.ReadFull(br, encryptedLength); err != nil {
		return fmt.Errorf("read VMess length: %w", err)
	}
	connectionNonce := make([]byte, 8)
	if _, err := io.ReadFull(br, connectionNonce); err != nil {
		return fmt.Errorf("read VMess nonce: %w", err)
	}
	length, err := openGCM(
		kdf16(cmdKey[:], kdfHeaderLengthKey, authID, connectionNonce),
		kdf12(cmdKey[:], kdfHeaderLengthIV, authID, connectionNonce),
		authID,
		encryptedLength,
	)
	if err != nil {
		return fmt.Errorf("decrypt VMess header length: %w", err)
	}
	if len(length) != 2 {
		return errors.New("VMess header length is not two bytes")
	}
	headerLen := int(binary.BigEndian.Uint16(length))
	if headerLen < 42 || headerLen > 1024 {
		return fmt.Errorf("VMess header length %d is out of range", headerLen)
	}
	encryptedHeader := make([]byte, headerLen+16)
	if _, err := io.ReadFull(br, encryptedHeader); err != nil {
		return fmt.Errorf("read VMess header: %w", err)
	}
	header, err := openGCM(
		kdf16(cmdKey[:], kdfHeaderKey, authID, connectionNonce),
		kdf12(cmdKey[:], kdfHeaderIV, authID, connectionNonce),
		authID,
		encryptedHeader,
	)
	if err != nil {
		return fmt.Errorf("decrypt VMess header: %w", err)
	}
	first := bytes.Join([][]byte{authID, encryptedLength, connectionNonce, encryptedHeader}, nil)
	rep.firstWriteLen = len(first)
	rep.firstWriteHex = hex.EncodeToString(first)

	if len(header) != headerLen {
		return fmt.Errorf("VMess header length %d decrypted to %d bytes", headerLen, len(header))
	}
	if header[0] != 0x01 {
		return fmt.Errorf("unexpected VMess version %d", header[0])
	}
	if header[34] != 0x01 {
		return fmt.Errorf("unexpected VMess option %d", header[34])
	}
	if header[35] != 0x03 {
		return fmt.Errorf("unexpected VMess security %d; fixture expects AES-128-GCM", header[35])
	}
	if header[36] != 0x00 {
		return fmt.Errorf("unexpected VMess reserved byte %d", header[36])
	}
	requestIV := append([]byte{}, header[1:17]...)
	requestKey := append([]byte{}, header[17:33]...)
	responseAuth := header[33]
	command := header[37]
	port := binary.BigEndian.Uint16(header[38:40])
	host, rawAddress, err := readAddress(header[40], bytes.NewReader(header[41:]))
	if err != nil {
		return fmt.Errorf("read VMess address: %w", err)
	}
	// The address starts after command(1), port(2), and type(1); four
	// checksum bytes follow it, and nothing else is permitted.
	checksumEnd := 41 + len(rawAddress)
	if checksumEnd+4 != len(header) {
		return fmt.Errorf("VMess header has %d trailing bytes", len(header)-checksumEnd-4)
	}
	if fnv1a(header[:checksumEnd]) != binary.BigEndian.Uint32(header[checksumEnd:]) {
		return errors.New("VMess header checksum did not match")
	}
	rep.command = int(command)
	rep.target = net.JoinHostPort(host, strconv.Itoa(int(port)))
	rep.handshakeOK = true

	responseKey := sha256.Sum256(requestKey)
	responseIV := sha256.Sum256(requestIV)
	respKey := responseKey[:16]
	respIV := responseIV[:16]
	responseHeader := []byte{responseAuth, 0x01, 0x00, 0x00}
	encryptedRespLength, err := sealGCM(
		kdf16(respKey, kdfRespLengthKey),
		kdf12(respIV, kdfRespLengthIV),
		nil,
		[]byte{0x00, 0x04},
	)
	if err != nil {
		return fmt.Errorf("encrypt VMess response length: %w", err)
	}
	encryptedRespHeader, err := sealGCM(
		kdf16(respKey, kdfRespHeaderKey),
		kdf12(respIV, kdfRespHeaderIV),
		nil,
		responseHeader,
	)
	if err != nil {
		return fmt.Errorf("encrypt VMess response header: %w", err)
	}

	flusher, _ := w.(http.Flusher)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	if _, err := w.Write(encryptedRespLength); err != nil {
		return fmt.Errorf("write VMess response length: %w", err)
	}
	if _, err := w.Write(encryptedRespHeader); err != nil {
		return fmt.Errorf("write VMess response header: %w", err)
	}
	flusher.Flush()

	requestCount := uint16(0)
	responseCount := uint16(0)
	for {
		var lengthBytes [2]byte
		if _, err := io.ReadFull(br, lengthBytes[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				rep.requestHalfDone = true
				rep.responseClosed = true
				return nil
			}
			return fmt.Errorf("read VMess chunk length: %w", err)
		}
		chunkLen := int(binary.BigEndian.Uint16(lengthBytes[:]))
		if chunkLen == 0 {
			rep.requestHalfDone = true
			rep.responseClosed = true
			return nil
		}
		if chunkLen < 16 || chunkLen > 65535 {
			return fmt.Errorf("invalid VMess chunk length %d", chunkLen)
		}
		ciphertext := make([]byte, chunkLen)
		if _, err := io.ReadFull(br, ciphertext); err != nil {
			return fmt.Errorf("read VMess chunk: %w", err)
		}
		plaintext, err := openGCM(requestKey, chunkNonce(requestIV, requestCount), nil, ciphertext)
		if err != nil {
			return fmt.Errorf("decrypt VMess chunk %d: %w", requestCount, err)
		}
		requestCount++
		// The client sends a zero-length plaintext chunk as its stream
		// terminator before the HTTP/2 END_STREAM.
		if len(plaintext) == 0 {
			rep.requestHalfDone = true
			rep.responseClosed = true
			return nil
		}
		responseCiphertext, err := sealGCM(respKey, chunkNonce(respIV, responseCount), nil, plaintext)
		if err != nil {
			return fmt.Errorf("encrypt VMess response chunk %d: %w", responseCount, err)
		}
		responseCount++
		binary.BigEndian.PutUint16(lengthBytes[:], uint16(len(responseCiphertext)))
		if _, err := w.Write(lengthBytes[:]); err != nil {
			return fmt.Errorf("write VMess response chunk length: %w", err)
		}
		if _, err := w.Write(responseCiphertext); err != nil {
			return fmt.Errorf("write VMess response chunk: %w", err)
		}
		flusher.Flush()
		rep.payloadEchoed += len(plaintext)
	}
}

// echoPayload relays request bytes back to the client until the request stream
// ends, then returns so the HTTP/2 response also ends.
func echoPayload(w http.ResponseWriter, br *bufio.Reader, flusher http.Flusher, rep *report) error {
	buffer := make([]byte, 32*1024)
	for {
		read, err := br.Read(buffer)
		if read > 0 {
			if _, writeErr := w.Write(buffer[:read]); writeErr != nil {
				return fmt.Errorf("echo payload: %w", writeErr)
			}
			flusher.Flush()
			rep.payloadEchoed += read
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				rep.requestHalfDone = true
				rep.responseClosed = true
				return nil
			}
			return fmt.Errorf("read payload: %w", err)
		}
	}
}

// readAddress reads a VMess/VLESS address after its type byte. It returns the
// host and the raw bytes that follow the type byte, so callers can include the
// exact wire form in the first-write report.
func readAddress(addressType byte, reader io.Reader) (string, []byte, error) {
	switch addressType {
	case addrIPv4:
		raw := make([]byte, 4)
		if _, err := io.ReadFull(reader, raw); err != nil {
			return "", nil, err
		}
		return net.IP(raw).String(), raw, nil
	case addrIPv6:
		raw := make([]byte, 16)
		if _, err := io.ReadFull(reader, raw); err != nil {
			return "", nil, err
		}
		return net.IP(raw).String(), raw, nil
	case addrDomain:
		length := make([]byte, 1)
		if _, err := io.ReadFull(reader, length); err != nil {
			return "", nil, err
		}
		domain := make([]byte, int(length[0]))
		if _, err := io.ReadFull(reader, domain); err != nil {
			return "", nil, err
		}
		raw := append(append([]byte{}, length...), domain...)
		return string(domain), raw, nil
	default:
		return "", nil, fmt.Errorf("unsupported address type %d", addressType)
	}
}

func negotiatedALPN(req *http.Request) string {
	if req.TLS == nil {
		return ""
	}
	return req.TLS.NegotiatedProtocol
}

func parseUUID(value string) ([]byte, error) {
	raw, err := hex.DecodeString(strings.ReplaceAll(value, "-", ""))
	if err != nil || len(raw) != 16 {
		return nil, fmt.Errorf("invalid UUID %q", value)
	}
	return raw, nil
}

// kdf16 and kdf12 reproduce v2ray's nested-HMAC KDF with the documented salt.
func kdf16(key []byte, path ...[]byte) []byte {
	return kdf(key, path)[:16]
}

func kdf12(key []byte, path ...[]byte) []byte {
	return kdf(key, path)[:12]
}

func kdf(key []byte, path [][]byte) []byte {
	keys := make([][]byte, 0, len(path)+1)
	keys = append(keys, kdfSalt)
	keys = append(keys, path...)
	return nestedHMAC(keys, key)
}

// nestedHMAC applies HMAC-SHA256, using the recursive result as the hash for
// each outer stage, exactly as v2ray's KDF construction does.
func nestedHMAC(keys [][]byte, data []byte) []byte {
	if len(keys) == 0 {
		digest := sha256.Sum256(data)
		return digest[:]
	}
	key := keys[len(keys)-1]
	inner := keys[:len(keys)-1]

	var block [64]byte
	if len(key) > len(block) {
		copy(block[:], nestedHMAC(inner, key))
	} else {
		copy(block[:], key)
	}

	innerInput := make([]byte, len(block)+len(data))
	for index := range block {
		innerInput[index] = block[index] ^ 0x36
	}
	copy(innerInput[len(block):], data)
	innerDigest := nestedHMAC(inner, innerInput)

	outerInput := make([]byte, len(block)+len(innerDigest))
	for index := range block {
		outerInput[index] = block[index] ^ 0x5c
	}
	copy(outerInput[len(block):], innerDigest)
	return nestedHMAC(inner, outerInput)
}

func chunkNonce(iv []byte, count uint16) []byte {
	nonce := make([]byte, 12)
	binary.BigEndian.PutUint16(nonce[:2], count)
	copy(nonce[2:], iv[2:12])
	return nonce
}

func decryptBlock(key, block []byte) ([]byte, error) {
	cipher, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, aes.BlockSize)
	cipher.Decrypt(out, block)
	return out, nil
}

func sealGCM(key, nonce, additionalData, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nonce, plaintext, additionalData), nil
}

func openGCM(key, nonce, additionalData, ciphertext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nonce, ciphertext, additionalData)
}

func fnv1a(data []byte) uint32 {
	hash := uint32(0x811c9dc5)
	for _, value := range data {
		hash ^= uint32(value)
		hash *= 0x01000193
	}
	return hash
}

func selfSignedCertificate() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "h2.example.invalid"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"h2.example.invalid", "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func main() {
	log.SetFlags(0)
	addr := flag.String("addr", "127.0.0.1:0", "loopback address to listen on")
	reportPath := flag.String("report", "", "path to write the line-oriented report")
	flag.Parse()
	if *reportPath == "" {
		log.Fatal("-report is required")
	}

	certificate, err := selfSignedCertificate()
	if err != nil {
		log.Fatalf("generate certificate: %v", err)
	}
	listener, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatalf("listen on %s: %v", *addr, err)
	}

	f := &fixture{recorder: &recorder{path: *reportPath, reports: map[string]report{}}}
	server := &http.Server{
		Handler: http.HandlerFunc(f.handle),
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{certificate},
			NextProtos:   []string{"h2"},
			MinVersion:   tls.VersionTLS12,
		},
		ReadHeaderTimeout: 10 * time.Second,
	}

	// The harness waits for this line to learn the ephemeral port.
	fmt.Printf("LISTEN=%s\n", listener.Addr().String())
	if err := server.Serve(tls.NewListener(listener, server.TLSConfig)); err != nil &&
		!errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("serve: %v", err)
	}
}
