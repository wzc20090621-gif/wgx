package tray

import (
	"bytes"
	"encoding/binary"
	"image/png"
	"testing"
)

func TestRenderShieldRGBAAndICOAndSYSO(t *testing.T) {
	states := []IconState{
		IconAppBrand,
		IconStandby,
		IconConnecting,
		IconConnected,
		IconOffline,
	}
	for _, st := range states {
		img := RenderShieldRGBA(32, st)
		if img.Bounds().Dx() != 32 || img.Bounds().Dy() != 32 {
			t.Fatalf("unexpected bounds for state %d: %v", st, img.Bounds())
		}
		nonZeroAlpha := 0
		whitePixels := 0
		for y := 0; y < 32; y++ {
			for x := 0; x < 32; x++ {
				px := img.NRGBAAt(x, y)
				if px.A > 0 {
					nonZeroAlpha++
				}
				if px.A > 200 && px.R > 235 && px.G > 235 && px.B > 235 {
					whitePixels++
				}
			}
		}
		if nonZeroAlpha < 300 || whitePixels < 25 {
			t.Fatalf("state %d produced sparse image (opaque=%d, white=%d)", st, nonZeroAlpha, whitePixels)
		}

		rawPNG, err := EncodeStateIconPNG(32, st)
		if err != nil {
			t.Fatalf("EncodeStateIconPNG(32, %d): %v", st, err)
		}
		decoded, err := png.Decode(bytes.NewReader(rawPNG))
		if err != nil {
			t.Fatalf("png.Decode(32, %d): %v", st, err)
		}
		if decoded.Bounds().Dx() != 32 || decoded.Bounds().Dy() != 32 {
			t.Fatalf("decoded PNG bounds for state %d = %v, want 32x32", st, decoded.Bounds())
		}
	}

	ico, err := BuildICOBytes()
	if err != nil {
		t.Fatalf("BuildICOBytes: %v", err)
	}
	if len(ico) < 70 {
		t.Fatalf("ico too short: %d", len(ico))
	}
	wantHdr := []byte{0x00, 0x00, 0x01, 0x00, 0x04, 0x00}
	if !bytes.Equal(ico[:6], wantHdr) {
		t.Fatalf("unexpected ICO header: %x, want %x", ico[:6], wantHdr)
	}
	firstOff := binary.LittleEndian.Uint32(ico[6+12 : 6+16])
	if int(firstOff)+8 > len(ico) || !bytes.Equal(ico[firstOff:firstOff+4], []byte{0x89, 'P', 'N', 'G'}) {
		t.Fatalf("first ICO frame does not point to PNG signature (offset=%d)", firstOff)
	}

	syso, err := BuildWin64ResourceSYSO()
	if err != nil {
		t.Fatalf("BuildWin64ResourceSYSO: %v", err)
	}
	if len(syso) < 400 {
		t.Fatalf("syso unexpectedly small: %d", len(syso))
	}
	machine := binary.LittleEndian.Uint16(syso[0:2])
	numSections := binary.LittleEndian.Uint16(syso[2:4])
	numRelocs := binary.LittleEndian.Uint16(syso[20+32 : 20+34])
	if machine != 0x8664 || numSections != 1 || numRelocs != 5 {
		t.Fatalf("unexpected COFF header fields: machine=0x%x sections=%d relocs=%d", machine, numSections, numRelocs)
	}
}
