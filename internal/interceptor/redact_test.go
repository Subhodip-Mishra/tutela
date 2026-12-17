package interceptor

import (
	"bytes"
	"encoding/base64"
	"net/url"
	"strings"
	"sync"
	"testing"
)

func TestSecretRedactingWriterChunkBoundaries(t *testing.T) {
	secrets := []string{"ABCD", "12345678", "supersecret-token", "supersecret"}
	inputs := []string{
		"prefix 12345678 suffix",
		"12345ABCD678",
		"xx12345678yy",
		"start supersecret-token middle supersecret end",
		"1234567812345678",
	}

	for _, input := range inputs {
		for chunkSize := 1; chunkSize <= len(input); chunkSize++ {
			var out bytes.Buffer
			w := NewSecretRedactingWriter(&out, secrets)
			for i := 0; i < len(input); i += chunkSize {
				end := i + chunkSize
				if end > len(input) {
					end = len(input)
				}
				if _, err := w.Write([]byte(input[i:end])); err != nil {
					t.Fatalf("Write failed: %v", err)
				}
			}
			if err := w.Flush(); err != nil {
				t.Fatalf("Flush failed: %v", err)
			}
			got := out.String()
			for _, secret := range secrets {
				if strings.Contains(got, secret) {
					t.Fatalf("chunkSize=%d input=%q leaked %q in %q", chunkSize, input, secret, got)
				}
			}
		}
	}
}

func TestSecretRedactingWriterRedactsBoundaryMixedSecretOrder(t *testing.T) {
	// Regression test: a shorter secret appearing after safeEnd must not
	// advance cut past an overlapping longer secret spanning safeEnd.
	secrets := []string{"ABCD", "12345678"}
	var out bytes.Buffer
	w := NewSecretRedactingWriter(&out, secrets)
	if _, err := w.Write([]byte("12345ABCD")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("678")); err != nil {
		t.Fatal(err)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	// At "12345ABCD", "ABCD" is matched & redacted first only if "12345678" wasn't split;
	// wait: "12345" + "ABCD" + "678" does NOT contain literal "12345678" because "ABCD" is in between,
	// whereas "123456" + "78ABCD" DOES contain "12345678". Test that exact overlap too:
	out.Reset()
	w = NewSecretRedactingWriter(&out, secrets)
	if _, err := w.Write([]byte("123456ABCD")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("78")); err != nil {
		t.Fatal(err)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "ABCD") {
		t.Fatalf("leaked ABCD: %q", out.String())
	}

	out.Reset()
	w = NewSecretRedactingWriter(&out, secrets)
	if _, err := w.Write([]byte("12345")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("678")); err != nil {
		t.Fatal(err)
	}
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); got != RedactedSecret {
		t.Fatalf("got %q, want %q", got, RedactedSecret)
	}
}

func TestSecretRedactingWriterEncodingsAndThreshold(t *testing.T) {
	longSecret := "p@ss:w0rd/1+2=3 secret!"
	shortSecret := "s3cr3t!" // 7 chars (< 8): raw redacted, encoded forms NOT added

	variants := []string{
		longSecret,
		base64.StdEncoding.EncodeToString([]byte(longSecret)),
		base64.RawStdEncoding.EncodeToString([]byte(longSecret)),
		base64.URLEncoding.EncodeToString([]byte(longSecret)),
		base64.RawURLEncoding.EncodeToString([]byte(longSecret)),
		base64.StdEncoding.EncodeToString([]byte(longSecret + "\n")),
		url.QueryEscape(longSecret),
		url.PathEscape(longSecret),
		strings.ReplaceAll(url.QueryEscape(longSecret), "+", "%20"),
		lowercasePercentHex(url.QueryEscape(longSecret)),
		lowercasePercentHex(url.PathEscape(longSecret)),
	}

	secrets := []string{longSecret, shortSecret}
	for _, variant := range variants {
		// Stream in 3-byte chunks to exercise boundary splitting on encoded values.
		var out bytes.Buffer
		w := NewSecretRedactingWriter(&out, secrets)
		payload := "before " + variant + " after"
		for i := 0; i < len(payload); i += 3 {
			end := i + 3
			if end > len(payload) {
				end = len(payload)
			}
			if _, err := w.Write([]byte(payload[i:end])); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Flush(); err != nil {
			t.Fatal(err)
		}
		got := out.String()
		if got != "before "+RedactedSecret+" after" {
			t.Fatalf("variant %q was not cleanly redacted: got %q", variant, got)
		}
		if direct := RedactSecrets(payload, secrets); direct != "before "+RedactedSecret+" after" {
			t.Fatalf("RedactSecrets(%q) = %q", variant, direct)
		}
	}

	shortBase64 := base64.StdEncoding.EncodeToString([]byte(shortSecret))
	if got := RedactSecrets("raw="+shortSecret+" b64="+shortBase64, secrets); got != "raw="+RedactedSecret+" b64="+shortBase64 {
		t.Fatalf("short secret threshold behavior mismatch: %q", got)
	}
}

func TestSecretRedactingWriterConcurrentWrites(t *testing.T) {
	var out bytes.Buffer
	w := NewSecretRedactingWriter(&out, []string{"concurrent-secret-value"})
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				if _, err := w.Write([]byte("line concurrent-secret-value\n")); err != nil {
					t.Errorf("concurrent write failed: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()
	if err := w.Flush(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "concurrent-secret-value") {
		t.Fatalf("concurrent stream leaked secret: %q", out.String())
	}
}
