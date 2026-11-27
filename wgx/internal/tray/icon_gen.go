package tray

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
)

// IconState selects the visual appearance of the WGX shield icon.
type IconState int

const (
	IconAppBrand IconState = iota
	IconStandby
	IconConnecting
	IconConnected
	IconOffline
)

type statePalette struct {
	fillTop    color.NRGBA
	fillBottom color.NRGBA
	border     color.NRGBA
	hasDot     bool
	dotColor   color.NRGBA
}

func paletteForState(state IconState) statePalette {
	switch state {
	case IconConnected:
		return statePalette{
			fillTop:    color.NRGBA{R: 22, G: 199, B: 132, A: 255},
			fillBottom: color.NRGBA{R: 5, G: 150, B: 105, A: 255}, // #10B981
			border:     color.NRGBA{R: 4, G: 112, B: 79, A: 255},
			hasDot:     true,
			dotColor:   color.NRGBA{R: 209, G: 250, B: 229, A: 255},
		}
	case IconConnecting:
		return statePalette{
			fillTop:    color.NRGBA{R: 251, G: 191, B: 36, A: 255},
			fillBottom: color.NRGBA{R: 217, G: 119, B: 6, A: 255}, // #F59E0B
			border:     color.NRGBA{R: 180, G: 83, B: 9, A: 255},
		}
	case IconOffline:
		return statePalette{
			fillTop:    color.NRGBA{R: 248, G: 113, B: 113, A: 255},
			fillBottom: color.NRGBA{R: 220, G: 38, B: 38, A: 255}, // #EF4444
			border:     color.NRGBA{R: 153, G: 27, B: 27, A: 255},
		}
	case IconStandby:
		return statePalette{
			fillTop:    color.NRGBA{R: 120, G: 135, B: 155, A: 255},
			fillBottom: color.NRGBA{R: 71, G: 85, B: 105, A: 255}, // #64748B
			border:     color.NRGBA{R: 51, G: 65, B: 85, A: 255},
		}
	default: // IconAppBrand
		return statePalette{
			fillTop:    color.NRGBA{R: 59, G: 130, B: 246, A: 255},
			fillBottom: color.NRGBA{R: 29, G: 78, B: 216, A: 255}, // #2563EB
			border:     color.NRGBA{R: 30, G: 64, B: 175, A: 255},
		}
	}
}

// RenderShieldRGBA renders a crisp anti-aliased WGX shield icon using 4x supersampling.
func RenderShieldRGBA(size int, state IconState) *image.NRGBA {
	if size < 16 {
		size = 16
	}
	const ss = 4
	hiSize := size * ss
	hi := make([]color.NRGBA, hiSize*hiSize)
	pal := paletteForState(state)

	wHalfRadius := 0.062
	wPts := [][2]float64{
		{0.27, 0.34},
		{0.37, 0.67},
		{0.50, 0.44},
		{0.63, 0.67},
		{0.73, 0.34},
	}

	for py := 0; py < hiSize; py++ {
		ny := (float64(py) + 0.5) / float64(hiSize)
		for px := 0; px < hiSize; px++ {
			nx := (float64(px) + 0.5) / float64(hiSize)

			sdf := shieldSDF(nx, ny)
			if sdf > 0.015 {
				continue
			}

			// Vertical gradient fill inside the shield with subtle top sheen & outer rim.
			t := clamp01((ny - 0.08) / 0.84)
			c := lerpNRGBA(pal.fillTop, pal.fillBottom, t)
			if ny < 0.28 {
				sheen := (0.28 - ny) / 0.20 * 0.14
				c = lerpNRGBA(c, color.NRGBA{R: 255, G: 255, B: 255, A: 255}, sheen)
			}
			if sdf > -0.040 {
				c = pal.border
			}

			// Bold white "W" centered in the shield.
			minDist := math.MaxFloat64
			for i := 0; i < len(wPts)-1; i++ {
				d := distToSegment(nx, ny, wPts[i][0], wPts[i][1], wPts[i+1][0], wPts[i+1][1])
				if d < minDist {
					minDist = d
				}
			}
			if minDist <= wHalfRadius {
				c = color.NRGBA{R: 255, G: 255, B: 255, A: 255}
			} else if minDist < wHalfRadius+0.018 {
				alpha := 1.0 - (minDist-wHalfRadius)/0.018
				c = lerpNRGBA(c, color.NRGBA{R: 255, G: 255, B: 255, A: 255}, clamp01(alpha))
			}

			// Optional status dot in the bottom-right corner for IconConnected.
			if pal.hasDot {
				dx := nx - 0.79
				dy := ny - 0.79
				r := math.Hypot(dx, dy)
				if r <= 0.105 {
					c = pal.dotColor
				} else if r <= 0.145 {
					c = pal.border
				}
			}

			// Smooth edge anti-aliasing at the outer boundary.
			if sdf > -0.015 {
				edgeAlpha := clamp01((0.015 - sdf) / 0.030)
				c.A = uint8(math.Round(float64(c.A) * edgeAlpha))
			}

			hi[py*hiSize+px] = c
		}
	}

	out := image.NewNRGBA(image.Rect(0, 0, size, size))
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			var sumR, sumG, sumB, sumA float64
			for sy := 0; sy < ss; sy++ {
				row := (y*ss + sy) * hiSize
				for sx := 0; sx < ss; sx++ {
					px := hi[row+x*ss+sx]
					a := float64(px.A)
					sumR += float64(px.R) * a
					sumG += float64(px.G) * a
					sumB += float64(px.B) * a
					sumA += a
				}
			}
			avgA := sumA / float64(ss*ss)
			if avgA <= 0.5 {
				out.SetNRGBA(x, y, color.NRGBA{})
				continue
			}
			out.SetNRGBA(x, y, color.NRGBA{
				R: uint8(clampByte(sumR / sumA)),
				G: uint8(clampByte(sumG / sumA)),
				B: uint8(clampByte(sumB / sumA)),
				A: uint8(clampByte(avgA)),
			})
		}
	}
	return out
}

// shieldSDF returns <= 0 inside a rounded shield/badge centered around (0.5, 0.5).
func shieldSDF(x, y float64) float64 {
	// Outer margin ~7%, so shield spans ~86% of canvas.
	topY := 0.07
	botY := 0.93
	if y < topY {
		return topY - y + math.Abs(x-0.5)*0.15
	}
	if y > botY {
		return y - botY + math.Abs(x-0.5)*0.15
	}
	halfW := 0.43
	if y > 0.56 {
		// Taper smoothly into a shield point at y=0.93.
		t := (y - 0.56) / (botY - 0.56)
		halfW = 0.43 * (1.0 - 0.84*t*t)
	}
	dx := math.Abs(x-0.5) - halfW
	// Round top corners cleanly.
	const cornerR = 0.11
	if y < topY+cornerR {
		cx := 0.43 - cornerR
		cy := topY + cornerR
		ax := math.Abs(x - 0.5)
		if ax > cx {
			return math.Hypot(ax-cx, cy-y) - cornerR
		}
	}
	// Smooth bottom point rounding.
	if y > botY-0.06 {
		return math.Max(dx, y-botY)
	}
	return math.Max(dx, topY-y)
}

func distToSegment(px, py, ax, ay, bx, by float64) float64 {
	vx := bx - ax
	vy := by - ay
	lenSq := vx*vx + vy*vy
	if lenSq <= 1e-12 {
		return math.Hypot(px-ax, py-ay)
	}
	t := clamp01(((px-ax)*vx + (py-ay)*vy) / lenSq)
	cx := ax + t*vx
	cy := ay + t*vy
	return math.Hypot(px-cx, py-cy)
}

func lerpNRGBA(a, b color.NRGBA, t float64) color.NRGBA {
	t = clamp01(t)
	return color.NRGBA{
		R: uint8(clampByte(float64(a.R)*(1-t) + float64(b.R)*t)),
		G: uint8(clampByte(float64(a.G)*(1-t) + float64(b.G)*t)),
		B: uint8(clampByte(float64(a.B)*(1-t) + float64(b.B)*t)),
		A: uint8(clampByte(float64(a.A)*(1-t) + float64(b.A)*t)),
	}
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func clampByte(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 255 {
		return 255
	}
	return math.Round(v)
}

var icoSizes = []int{16, 32, 48, 256}

// EncodeStateIconPNG renders state at size x size and returns its PNG-encoded bytes.
func EncodeStateIconPNG(size int, state IconState) ([]byte, error) {
	img := RenderShieldRGBA(size, state)
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, fmt.Errorf("encode %dx%d png frame: %w", size, size, err)
	}
	return buf.Bytes(), nil
}

func encodeBrandPNGFrames() ([][]byte, error) {
	frames := make([][]byte, len(icoSizes))
	for i, sz := range icoSizes {
		b, err := EncodeStateIconPNG(sz, IconAppBrand)
		if err != nil {
			return nil, err
		}
		frames[i] = b
	}
	return frames, nil
}

// BuildICOBytes encodes the brand shield icon as a multi-size PNG-compressed .ico file.
func BuildICOBytes() ([]byte, error) {
	frames, err := encodeBrandPNGFrames()
	if err != nil {
		return nil, err
	}

	var out bytes.Buffer
	// ICONDIR (6 bytes)
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))
	_ = binary.Write(&out, binary.LittleEndian, uint16(1))
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(frames)))

	offset := uint32(6 + len(frames)*16)
	for i, sz := range icoSizes {
		dim := byte(sz)
		if sz >= 256 {
			dim = 0
		}
		out.WriteByte(dim) // bWidth
		out.WriteByte(dim) // bHeight
		out.WriteByte(0)   // bColorCount
		out.WriteByte(0)   // bReserved
		_ = binary.Write(&out, binary.LittleEndian, uint16(1))                // wPlanes
		_ = binary.Write(&out, binary.LittleEndian, uint16(32))               // wBitCount
		_ = binary.Write(&out, binary.LittleEndian, uint32(len(frames[i])))   // dwBytesInRes
		_ = binary.Write(&out, binary.LittleEndian, offset)                   // dwImageOffset
		offset += uint32(len(frames[i]))
	}
	for _, f := range frames {
		out.Write(f)
	}
	return out.Bytes(), nil
}

// BuildWin64ResourceSYSO generates a Windows amd64 COFF .syso containing the multi-resolution app icon.
func BuildWin64ResourceSYSO() ([]byte, error) {
	frames, err := encodeBrandPNGFrames()
	if err != nil {
		return nil, err
	}

	// Build RT_GROUP_ICON blob (6-byte GRPICONDIR + 4 * 14-byte GRPICONDIRENTRY).
	var grp bytes.Buffer
	_ = binary.Write(&grp, binary.LittleEndian, uint16(0))
	_ = binary.Write(&grp, binary.LittleEndian, uint16(1))
	_ = binary.Write(&grp, binary.LittleEndian, uint16(len(frames)))
	for i, sz := range icoSizes {
		dim := byte(sz)
		if sz >= 256 {
			dim = 0
		}
		grp.WriteByte(dim)
		grp.WriteByte(dim)
		grp.WriteByte(0)
		grp.WriteByte(0)
		_ = binary.Write(&grp, binary.LittleEndian, uint16(1))
		_ = binary.Write(&grp, binary.LittleEndian, uint16(32))
		_ = binary.Write(&grp, binary.LittleEndian, uint32(len(frames[i])))
		_ = binary.Write(&grp, binary.LittleEndian, uint16(i+1)) // nID 1..4
	}

	blobs := make([][]byte, 0, len(frames)+1)
	blobs = append(blobs, frames...)
	blobs = append(blobs, grp.Bytes())

	// Calculate fixed offsets inside .rsrc section:
	// [0]   Root dir (16 + 2*8 = 32)
	// [32]  RT_ICON type dir (16 + 4*8 = 48)
	// [80]  RT_GROUP_ICON type dir (16 + 1*8 = 24)
	// [104] 5 lang dirs (5 * (16 + 8) = 120)
	// [224] 5 IMAGE_RESOURCE_DATA_ENTRY (5 * 16 = 80)
	// [304] aligned resource blobs
	const (
		rootOff        = 0
		iconTypeOff    = 32
		groupTypeOff   = 80
		langDirsOff    = 104
		dataEntriesOff = 224
		blobsStartOff  = 304
	)

	var rsrc bytes.Buffer
	writeResDir := func(numID uint16) {
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0)) // Characteristics
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0)) // TimeDateStamp
		_ = binary.Write(&rsrc, binary.LittleEndian, uint16(0)) // MajorVersion
		_ = binary.Write(&rsrc, binary.LittleEndian, uint16(0)) // MinorVersion
		_ = binary.Write(&rsrc, binary.LittleEndian, uint16(0)) // NumberOfNamedEntries
		_ = binary.Write(&rsrc, binary.LittleEndian, numID)     // NumberOfIdEntries
	}
	writeResEntry := func(id uint32, offsetOrSub uint32, isDir bool) {
		_ = binary.Write(&rsrc, binary.LittleEndian, id)
		val := offsetOrSub
		if isDir {
			val |= 0x80000000
		}
		_ = binary.Write(&rsrc, binary.LittleEndian, val)
	}

	// Root directory: RT_ICON (3) and RT_GROUP_ICON (14)
	writeResDir(2)
	writeResEntry(3, iconTypeOff, true)
	writeResEntry(14, groupTypeOff, true)

	// RT_ICON name/ID directory: IDs 1..4
	writeResDir(uint16(len(frames)))
	for i := range frames {
		writeResEntry(uint32(i+1), uint32(langDirsOff+i*24), true)
	}

	// RT_GROUP_ICON name/ID directory: ID 1
	writeResDir(1)
	writeResEntry(1, uint32(langDirsOff+len(frames)*24), true)

	// 5 language directories (lang 0x0409 -> dataEntry[i])
	for i := range blobs {
		writeResDir(1)
		writeResEntry(0x0409, uint32(dataEntriesOff+i*16), false)
	}

	// Compute aligned blob offsets starting at blobsStartOff.
	blobOffsets := make([]uint32, len(blobs))
	cursor := uint32(blobsStartOff)
	for i, b := range blobs {
		blobOffsets[i] = cursor
		cursor += uint32(len(b))
		cursor = (cursor + 7) &^ 7
	}

	// Write 5 IMAGE_RESOURCE_DATA_ENTRY records and track relocation offsets.
	relocOffsets := make([]uint32, len(blobs))
	for i, b := range blobs {
		relocOffsets[i] = uint32(rsrc.Len())
		_ = binary.Write(&rsrc, binary.LittleEndian, blobOffsets[i]) // OffsetToData (relocated via ADDR32NB)
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(len(b))) // Size
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0))      // CodePage
		_ = binary.Write(&rsrc, binary.LittleEndian, uint32(0))      // Reserved
	}

	// Write resource blobs padded to 8-byte alignment.
	for _, b := range blobs {
		rsrc.Write(b)
		for rsrc.Len()%8 != 0 {
			rsrc.WriteByte(0)
		}
	}

	rsrcBytes := rsrc.Bytes()
	const (
		fileHdrSize    = 20
		secHdrSize     = 40
		rawDataPtr     = fileHdrSize + secHdrSize
		relocEntrySize = 10
		symEntrySize   = 18
	)
	relocsPtr := uint32(rawDataPtr + len(rsrcBytes))
	symsPtr := relocsPtr + uint32(len(relocOffsets)*relocEntrySize)

	var syso bytes.Buffer
	// IMAGE_FILE_HEADER (20 bytes)
	_ = binary.Write(&syso, binary.LittleEndian, uint16(0x8664))            // Machine: AMD64
	_ = binary.Write(&syso, binary.LittleEndian, uint16(1))                 // NumberOfSections
	_ = binary.Write(&syso, binary.LittleEndian, uint32(0))                 // TimeDateStamp
	_ = binary.Write(&syso, binary.LittleEndian, symsPtr)                   // PointerToSymbolTable
	_ = binary.Write(&syso, binary.LittleEndian, uint32(1))                 // NumberOfSymbols
	_ = binary.Write(&syso, binary.LittleEndian, uint16(0))                 // SizeOfOptionalHeader
	_ = binary.Write(&syso, binary.LittleEndian, uint16(0))                 // Characteristics

	// IMAGE_SECTION_HEADER ".rsrc" (40 bytes)
	syso.Write([]byte{'.', 'r', 's', 'r', 'c', 0, 0, 0})
	_ = binary.Write(&syso, binary.LittleEndian, uint32(0))                 // VirtualSize
	_ = binary.Write(&syso, binary.LittleEndian, uint32(0))                 // VirtualAddress
	_ = binary.Write(&syso, binary.LittleEndian, uint32(len(rsrcBytes)))    // SizeOfRawData
	_ = binary.Write(&syso, binary.LittleEndian, uint32(rawDataPtr))        // PointerToRawData
	_ = binary.Write(&syso, binary.LittleEndian, relocsPtr)                 // PointerToRelocations
	_ = binary.Write(&syso, binary.LittleEndian, uint32(0))                 // PointerToLinenumbers
	_ = binary.Write(&syso, binary.LittleEndian, uint16(len(relocOffsets))) // NumberOfRelocations
	_ = binary.Write(&syso, binary.LittleEndian, uint16(0))                 // NumberOfLinenumbers
	_ = binary.Write(&syso, binary.LittleEndian, uint32(0x40000040))        // IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ

	// Raw .rsrc data
	syso.Write(rsrcBytes)

	// Explicitly packed 10-byte IMAGE_RELOCATION records (IMAGE_REL_AMD64_ADDR32NB = 0x0003)
	for _, rOff := range relocOffsets {
		_ = binary.Write(&syso, binary.LittleEndian, rOff)         // VirtualAddress (4)
		_ = binary.Write(&syso, binary.LittleEndian, uint32(0))    // SymbolTableIndex (4)
		_ = binary.Write(&syso, binary.LittleEndian, uint16(0x03)) // Type (2)
	}

	// Explicitly packed 18-byte IMAGE_SYMBOL for section ".rsrc"
	syso.Write([]byte{'.', 'r', 's', 'r', 'c', 0, 0, 0})             // ShortName (8)
	_ = binary.Write(&syso, binary.LittleEndian, uint32(0))          // Value (4)
	_ = binary.Write(&syso, binary.LittleEndian, int16(1))           // SectionNumber (2)
	_ = binary.Write(&syso, binary.LittleEndian, uint16(0))          // Type (2)
	syso.WriteByte(3)                                                // StorageClass: IMAGE_SYM_CLASS_STATIC (1)
	syso.WriteByte(0)                                                // NumberOfAuxSymbols (1)

	// Empty COFF string table (uint32 length = 4)
	_ = binary.Write(&syso, binary.LittleEndian, uint32(4))

	expectedLen := int(symsPtr) + symEntrySize + 4
	if syso.Len() != expectedLen {
		return nil, fmt.Errorf("internal syso size mismatch: got %d, want %d", syso.Len(), expectedLen)
	}
	return syso.Bytes(), nil
}
