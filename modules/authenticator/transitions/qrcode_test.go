package transitions

import (
	"bytes"
	"encoding/base64"
	"image/png"
	"strings"
	"testing"
)

func TestQrPNGDataURL_ProducesDecodablePNG(t *testing.T) {
	dataURL, err := qrPNGDataURL("otpauth://totp/Zmist:alice@example.com?secret=ABCDEFGHIJKLMNOP&issuer=Zmist")
	if err != nil {
		t.Fatalf("qrPNGDataURL: %v", err)
	}
	const prefix = "data:image/png;base64,"
	if !strings.HasPrefix(dataURL, prefix) {
		t.Fatalf("qrPNGDataURL doesn't start with %q: %q", prefix, dataURL[:min(len(dataURL), 40)])
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(dataURL, prefix))
	if err != nil {
		t.Fatalf("base64 decode: %v", err)
	}
	img, err := png.Decode(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("the payload isn't a valid PNG: %v", err)
	}
	b := img.Bounds()
	if b.Dx() < 21 || b.Dy() < 21 {
		// A QR code is never smaller than a 21x21 (version 1) matrix.
		t.Fatalf("decoded QR image implausibly small: %dx%d", b.Dx(), b.Dy())
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
