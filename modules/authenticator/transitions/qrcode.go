package transitions

import (
	"encoding/base64"

	"rsc.io/qr"
)

// qrPNGDataURL renders text (an otpauth:// URI) as a QR code PNG and
// returns it as a data: URL the frontend can drop straight into an <img
// src="..."> with no extra endpoint round-trip. Level M (recovers ~15%
// damage) is generous for a URI this short and keeps the printed matrix
// small enough to still scan comfortably at phone-camera distance; Scale
// bumps it from 1px/module (illegible) to a comfortably-scannable size.
func qrPNGDataURL(text string) (string, error) {
	code, err := qr.Encode(text, qr.M)
	if err != nil {
		return "", err
	}
	code.Scale = 6
	return "data:image/png;base64," + base64.StdEncoding.EncodeToString(code.PNG()), nil
}
