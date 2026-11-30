package tray

import (
	"bytes"
	"encoding/binary"
	"errors"
	"image"
	"image/color"
	"image/draw"
	"image/png"
)

// badgeColor is the dot's, flashColor that of one for a moment, and badgeRim the ring that sets it off from the icon.
var (
	badgeColor = color.NRGBA{0xd1, 0x34, 0x38, 0xff}
	flashColor = color.NRGBA{0x10, 0x9c, 0x3e, 0xff}
	badgeRim   = color.NRGBA{0xff, 0xff, 0xff, 0xff}
)

// badged is ico, whose images are PNGs, with a red dot in the lower right
// corner of each: doctor found something that fails.
func badged(ico []byte) ([]byte, error) { return dotted(ico, badgeColor) }

// flashed is ico with a green dot: a key is being used.
func flashed(ico []byte) ([]byte, error) { return dotted(ico, flashColor) }

func dotted(ico []byte, c color.NRGBA) ([]byte, error) {
	if len(ico) < 6 || binary.LittleEndian.Uint16(ico[2:]) != 1 {
		return nil, errors.New("tray: not an icon file")
	}
	count := int(binary.LittleEndian.Uint16(ico[4:]))
	if len(ico) < 6+16*count {
		return nil, errors.New("tray: icon directory is cut short")
	}
	head := bytes.Clone(ico[:6+16*count])
	var body []byte
	for i := range count {
		e := head[6+16*i:]
		n, off := int(binary.LittleEndian.Uint32(e[8:])), int(binary.LittleEndian.Uint32(e[12:]))
		if off < 0 || n < 0 || off+n > len(ico) {
			return nil, errors.New("tray: icon image lies outside the file")
		}
		src, err := png.Decode(bytes.NewReader(ico[off : off+n]))
		if err != nil {
			return nil, err
		}
		img := image.NewNRGBA(src.Bounds())
		draw.Draw(img, img.Bounds(), src, src.Bounds().Min, draw.Src)
		drawDot(img, c)
		var out bytes.Buffer
		if err := png.Encode(&out, img); err != nil {
			return nil, err
		}
		binary.LittleEndian.PutUint32(e[8:], uint32(out.Len()))
		binary.LittleEndian.PutUint32(e[12:], uint32(len(head)+len(body)))
		body = append(body, out.Bytes()...)
	}
	return append(head, body...), nil
}

// drawDot puts the dot over half of img's width, in its lower right corner.
func drawDot(img *image.NRGBA, c color.NRGBA) {
	b := img.Bounds()
	r := float64(b.Dx()) / 4
	cx, cy := float64(b.Max.X)-r, float64(b.Max.Y)-r
	rim := max(r/4, 1)
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			dx, dy := float64(x)+0.5-cx, float64(y)+0.5-cy
			switch d := dx*dx + dy*dy; {
			case d <= (r-rim)*(r-rim):
				img.SetNRGBA(x, y, c)
			case d <= r*r:
				img.SetNRGBA(x, y, badgeRim)
			}
		}
	}
}
