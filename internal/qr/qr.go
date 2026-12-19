// Package qr encodes QR codes (ISO/IEC 18004) and draws them as SVG, for
// TOTP enrollment (ADR 0020). It supports byte mode only, which is all an
// otpauth:// URI needs.
//
// It is a Go port of part of Project Nayuki's QR Code generator library
// (https://www.nayuki.io/page/qr-code-generator-library), whose licence
// follows. The tests check the port against the C++ original, module by
// module.
//
// Copyright (c) Project Nayuki. (MIT License)
//
// Permission is hereby granted, free of charge, to any person obtaining a copy of
// this software and associated documentation files (the "Software"), to deal in
// the Software without restriction, including without limitation the rights to
// use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of
// the Software, and to permit persons to whom the Software is furnished to do so,
// subject to the following conditions:
//   - The above copyright notice and this permission notice shall be included in
//     all copies or substantial portions of the Software.
//   - The Software is provided "as is", without warranty of any kind, express or
//     implied, including but not limited to the warranties of merchantability,
//     fitness for a particular purpose and noninfringement. In no event shall the
//     authors or copyright holders be liable for any claim, damages or other
//     liability, whether in an action of contract, tort or otherwise, arising from,
//     out of or in connection with the Software or the use or other dealings in the
//     Software.
package qr

import (
	"errors"
	"fmt"
	"strings"
)

// ECC is an error correction level.
type ECC int

// Error correction levels, in the order of the tables below.
const (
	Low      ECC = iota // tolerates about 7% erroneous codewords
	Medium              // about 15%
	Quartile            // about 25%
	High                // about 30%
)

// formatBits are the two bits that encode the level in format information.
func (e ECC) formatBits() int { return [...]int{1, 0, 3, 2}[e] }

const (
	minVersion = 1
	maxVersion = 40
)

// ErrTooLong is returned when the data does not fit in a version 40 code.
var ErrTooLong = errors.New("qr: data too long")

// Code is an encoded QR code: a square grid of dark and light modules.
type Code struct {
	Version int
	Size    int
	ECC     ECC
	Mask    int

	modules    []bool
	isFunction []bool
}

// Dark reports whether the module at column x, row y is dark. Coordinates
// outside the code are light.
func (c *Code) Dark(x, y int) bool {
	return 0 <= x && x < c.Size && 0 <= y && y < c.Size && c.modules[y*c.Size+x]
}

// Encode returns the smallest code that holds data in byte mode with at
// least the given error correction level. The level is raised while the
// data still fits the same version, and the mask with the lowest penalty
// is chosen.
func Encode(data []byte, ecl ECC) (*Code, error) {
	// Mode indicator, character count and data.
	usedBits := func(ver int) int {
		cc := 8
		if ver >= 10 {
			cc = 16
		}
		if len(data) >= 1<<cc {
			return -1
		}
		return 4 + cc + 8*len(data)
	}
	version := minVersion
	used := 0
	for ; ; version++ {
		used = usedBits(version)
		if used != -1 && used <= numDataCodewords(version, ecl)*8 {
			break
		}
		if version >= maxVersion {
			return nil, ErrTooLong
		}
	}
	for _, e := range []ECC{Medium, Quartile, High} {
		if used <= numDataCodewords(version, e)*8 {
			ecl = max(ecl, e)
		}
	}

	var bb bitBuffer
	bb.append(0x4, 4)
	cc := 8
	if version >= 10 {
		cc = 16
	}
	bb.append(uint32(len(data)), cc)
	for _, b := range data {
		bb.append(uint32(b), 8)
	}
	capacity := numDataCodewords(version, ecl) * 8
	bb.append(0, min(4, capacity-len(bb)))
	bb.append(0, (8-len(bb)%8)%8)
	for pad := uint32(0xEC); len(bb) < capacity; pad ^= 0xEC ^ 0x11 {
		bb.append(pad, 8)
	}
	codewords := make([]byte, len(bb)/8)
	for i, bit := range bb {
		if bit {
			codewords[i>>3] |= 1 << (7 - i&7)
		}
	}
	return newCode(version, ecl, codewords), nil
}

func newCode(ver int, ecl ECC, dataCodewords []byte) *Code {
	size := ver*4 + 17
	c := &Code{Version: ver, Size: size, ECC: ecl,
		modules: make([]bool, size*size), isFunction: make([]bool, size*size)}
	c.drawFunctionPatterns()
	c.drawCodewords(c.addECCAndInterleave(dataCodewords))

	best, minPenalty := 0, int(^uint(0)>>1)
	for m := range 8 {
		c.applyMask(m)
		c.drawFormatBits(m)
		if p := c.penaltyScore(); p < minPenalty {
			best, minPenalty = m, p
		}
		c.applyMask(m) // XOR undoes it
	}
	c.Mask = best
	c.applyMask(best)
	c.drawFormatBits(best)
	c.isFunction = nil
	return c
}

func (c *Code) get(x, y int) bool { return c.modules[y*c.Size+x] }

func (c *Code) setFunction(x, y int, dark bool) {
	c.modules[y*c.Size+x] = dark
	c.isFunction[y*c.Size+x] = true
}

func bit(x, i int) bool { return (x>>i)&1 != 0 }

func (c *Code) drawFunctionPatterns() {
	for i := range c.Size {
		c.setFunction(6, i, i%2 == 0)
		c.setFunction(i, 6, i%2 == 0)
	}
	c.drawFinder(3, 3)
	c.drawFinder(c.Size-4, 3)
	c.drawFinder(3, c.Size-4)

	pos := c.alignmentPositions()
	n := len(pos)
	for i := range n {
		for j := range n {
			if !(i == 0 && j == 0 || i == 0 && j == n-1 || i == n-1 && j == 0) {
				c.drawAlignment(pos[i], pos[j])
			}
		}
	}
	c.drawFormatBits(0)
	c.drawVersion()
}

func (c *Code) drawFormatBits(mask int) {
	data := c.ECC.formatBits()<<3 | mask
	rem := data
	for range 10 {
		rem = rem<<1 ^ (rem>>9)*0x537
	}
	bits := (data<<10 | rem) ^ 0x5412

	for i := 0; i <= 5; i++ {
		c.setFunction(8, i, bit(bits, i))
	}
	c.setFunction(8, 7, bit(bits, 6))
	c.setFunction(8, 8, bit(bits, 7))
	c.setFunction(7, 8, bit(bits, 8))
	for i := 9; i < 15; i++ {
		c.setFunction(14-i, 8, bit(bits, i))
	}
	for i := range 8 {
		c.setFunction(c.Size-1-i, 8, bit(bits, i))
	}
	for i := 8; i < 15; i++ {
		c.setFunction(8, c.Size-15+i, bit(bits, i))
	}
	c.setFunction(8, c.Size-8, true)
}

func (c *Code) drawVersion() {
	if c.Version < 7 {
		return
	}
	rem := c.Version
	for range 12 {
		rem = rem<<1 ^ (rem>>11)*0x1F25
	}
	bits := c.Version<<12 | rem
	for i := range 18 {
		a, b := c.Size-11+i%3, i/3
		c.setFunction(a, b, bit(bits, i))
		c.setFunction(b, a, bit(bits, i))
	}
}

func abs(x int) int { return max(x, -x) }

func (c *Code) drawFinder(x, y int) {
	for dy := -4; dy <= 4; dy++ {
		for dx := -4; dx <= 4; dx++ {
			dist := max(abs(dx), abs(dy))
			if xx, yy := x+dx, y+dy; 0 <= xx && xx < c.Size && 0 <= yy && yy < c.Size {
				c.setFunction(xx, yy, dist != 2 && dist != 4)
			}
		}
	}
}

func (c *Code) drawAlignment(x, y int) {
	for dy := -2; dy <= 2; dy++ {
		for dx := -2; dx <= 2; dx++ {
			c.setFunction(x+dx, y+dy, max(abs(dx), abs(dy)) != 1)
		}
	}
}

func (c *Code) addECCAndInterleave(data []byte) []byte {
	numBlocks := int(numErrorCorrectionBlocks[c.ECC][c.Version])
	blockECCLen := int(eccCodewordsPerBlock[c.ECC][c.Version])
	raw := numRawDataModules(c.Version) / 8
	numShort := numBlocks - raw%numBlocks
	shortLen := raw / numBlocks

	div := rsDivisor(blockECCLen)
	blocks := make([][]byte, numBlocks)
	for i, k := 0, 0; i < numBlocks; i++ {
		n := shortLen - blockECCLen
		if i >= numShort {
			n++
		}
		dat := append([]byte(nil), data[k:k+n]...)
		k += n
		ecc := rsRemainder(dat, div)
		if i < numShort {
			dat = append(dat, 0)
		}
		blocks[i] = append(dat, ecc...)
	}
	result := make([]byte, 0, raw)
	for i := range blocks[0] {
		for j, b := range blocks {
			// Skip the padding byte of short blocks.
			if i != shortLen-blockECCLen || j >= numShort {
				result = append(result, b[i])
			}
		}
	}
	return result
}

func (c *Code) drawCodewords(data []byte) {
	i := 0
	for right := c.Size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		for vert := range c.Size {
			for j := range 2 {
				x := right - j
				y := vert
				if (right+1)&2 == 0 {
					y = c.Size - 1 - vert
				}
				if !c.isFunction[y*c.Size+x] && i < len(data)*8 {
					c.modules[y*c.Size+x] = bit(int(data[i>>3]), 7-i&7)
					i++
				}
				// Remainder bits (0 to 7) stay light.
			}
		}
	}
}

func (c *Code) applyMask(mask int) {
	for y := range c.Size {
		for x := range c.Size {
			var invert bool
			switch mask {
			case 0:
				invert = (x+y)%2 == 0
			case 1:
				invert = y%2 == 0
			case 2:
				invert = x%3 == 0
			case 3:
				invert = (x+y)%3 == 0
			case 4:
				invert = (x/3+y/2)%2 == 0
			case 5:
				invert = x*y%2+x*y%3 == 0
			case 6:
				invert = (x*y%2+x*y%3)%2 == 0
			case 7:
				invert = ((x+y)%2+x*y%3)%2 == 0
			}
			i := y*c.Size + x
			c.modules[i] = c.modules[i] != (invert && !c.isFunction[i])
		}
	}
}

const (
	penaltyN1 = 3
	penaltyN2 = 3
	penaltyN3 = 40
	penaltyN4 = 10
)

func (c *Code) penaltyScore() int {
	result := 0
	// Runs of one colour and finder-like patterns, in rows and then in
	// columns.
	for _, rows := range []bool{true, false} {
		for a := range c.Size {
			runColor := false
			run := 0
			var history [7]int
			for b := range c.Size {
				m := c.get(b, a)
				if !rows {
					m = c.get(a, b)
				}
				if m == runColor {
					run++
					if run == 5 {
						result += penaltyN1
					} else if run > 5 {
						result++
					}
				} else {
					c.finderAddHistory(run, &history)
					if !runColor {
						result += c.finderCount(&history) * penaltyN3
					}
					runColor = m
					run = 1
				}
			}
			result += c.finderTerminateAndCount(runColor, run, &history) * penaltyN3
		}
	}
	for y := 0; y < c.Size-1; y++ {
		for x := 0; x < c.Size-1; x++ {
			col := c.get(x, y)
			if col == c.get(x+1, y) && col == c.get(x, y+1) && col == c.get(x+1, y+1) {
				result += penaltyN2
			}
		}
	}
	dark := 0
	for _, m := range c.modules {
		if m {
			dark++
		}
	}
	total := c.Size * c.Size
	k := (abs(dark*20-total*10)+total-1)/total - 1
	return result + k*penaltyN4
}

func (c *Code) finderCount(h *[7]int) int {
	n := h[1]
	core := n > 0 && h[2] == n && h[3] == n*3 && h[4] == n && h[5] == n
	r := 0
	if core && h[0] >= n*4 && h[6] >= n {
		r++
	}
	if core && h[6] >= n*4 && h[0] >= n {
		r++
	}
	return r
}

func (c *Code) finderTerminateAndCount(runColor bool, run int, h *[7]int) int {
	if runColor {
		c.finderAddHistory(run, h)
		run = 0
	}
	run += c.Size // light border after the last run
	c.finderAddHistory(run, h)
	return c.finderCount(h)
}

func (c *Code) finderAddHistory(run int, h *[7]int) {
	if h[0] == 0 {
		run += c.Size // light border before the first run
	}
	copy(h[1:], h[:6])
	h[0] = run
}

func (c *Code) alignmentPositions() []int {
	if c.Version == 1 {
		return nil
	}
	n := c.Version/7 + 2
	step := (c.Version*8 + n*3 + 5) / (n*4 - 4) * 2
	pos := make([]int, n)
	pos[0] = 6
	for i, p := n-1, c.Size-7; i >= 1; i, p = i-1, p-step {
		pos[i] = p
	}
	return pos
}

func numRawDataModules(ver int) int {
	result := (16*ver+128)*ver + 64
	if ver >= 2 {
		n := ver/7 + 2
		result -= (25*n-10)*n - 55
		if ver >= 7 {
			result -= 36
		}
	}
	return result
}

func numDataCodewords(ver int, ecl ECC) int {
	return numRawDataModules(ver)/8 - int(eccCodewordsPerBlock[ecl][ver])*int(numErrorCorrectionBlocks[ecl][ver])
}

// rsDivisor returns the Reed–Solomon generator polynomial of the given
// degree over GF(2⁸/0x11D), highest power first, without the leading 1.
func rsDivisor(degree int) []byte {
	result := make([]byte, degree)
	result[degree-1] = 1
	root := byte(1)
	for range degree {
		for j := range result {
			result[j] = rsMultiply(result[j], root)
			if j+1 < len(result) {
				result[j] ^= result[j+1]
			}
		}
		root = rsMultiply(root, 0x02)
	}
	return result
}

func rsRemainder(data, divisor []byte) []byte {
	result := make([]byte, len(divisor))
	for _, b := range data {
		factor := b ^ result[0]
		copy(result, result[1:])
		result[len(result)-1] = 0
		for i := range result {
			result[i] ^= rsMultiply(divisor[i], factor)
		}
	}
	return result
}

func rsMultiply(x, y byte) byte {
	z := 0
	for i := 7; i >= 0; i-- {
		z = z<<1 ^ (z>>7)*0x11D
		z ^= int(y>>i&1) * int(x)
	}
	return byte(z)
}

type bitBuffer []bool

func (bb *bitBuffer) append(val uint32, n int) {
	for i := n - 1; i >= 0; i-- {
		*bb = append(*bb, val>>i&1 != 0)
	}
}

var eccCodewordsPerBlock = [4][41]int8{
	// Version: index 0 is padding.
	{-1, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18, 20, 24, 26, 30, 22, 24, 28, 30, 28, 28, 28, 28, 30, 30, 26, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30},  // Low
	{-1, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26, 30, 22, 22, 24, 24, 28, 28, 26, 26, 26, 26, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28, 28}, // Medium
	{-1, 13, 22, 18, 26, 18, 24, 18, 22, 20, 24, 28, 26, 24, 20, 30, 24, 28, 28, 26, 30, 28, 30, 30, 30, 30, 28, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30}, // Quartile
	{-1, 17, 28, 22, 16, 22, 28, 26, 26, 24, 28, 24, 28, 22, 24, 24, 30, 28, 28, 26, 28, 30, 24, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30, 30}, // High
}

var numErrorCorrectionBlocks = [4][41]int8{
	{-1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4, 4, 4, 4, 4, 6, 6, 6, 6, 7, 8, 8, 9, 9, 10, 12, 12, 12, 13, 14, 15, 16, 17, 18, 19, 19, 20, 21, 22, 24, 25},              // Low
	{-1, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5, 5, 8, 9, 9, 10, 10, 11, 13, 14, 16, 17, 17, 18, 20, 21, 23, 25, 26, 28, 29, 31, 33, 35, 37, 38, 40, 43, 45, 47, 49},     // Medium
	{-1, 1, 1, 2, 2, 4, 4, 6, 6, 8, 8, 8, 10, 12, 16, 12, 17, 16, 18, 21, 20, 23, 23, 25, 27, 29, 34, 34, 35, 38, 40, 43, 45, 48, 51, 53, 56, 59, 62, 65, 68},  // Quartile
	{-1, 1, 1, 2, 4, 4, 4, 5, 6, 8, 8, 11, 11, 16, 16, 18, 16, 19, 21, 25, 25, 25, 34, 30, 32, 35, 37, 40, 42, 45, 48, 51, 54, 57, 60, 63, 66, 70, 74, 77, 81}, // High
}

// SVG draws the code with a light border of the given number of modules
// (the standard asks for 4). The result scales to its container: every
// dark module is one unit of a single path, so it stays sharp at any size.
func (c *Code) SVG(border int) string {
	dim := c.Size + 2*border
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges">`, dim, dim)
	b.WriteString(`<rect width="100%" height="100%" fill="#fff"/><path fill="#000" d="`)
	for y := range c.Size {
		for x := range c.Size {
			if c.get(x, y) {
				fmt.Fprintf(&b, "M%d,%dh1v1h-1z", x+border, y+border)
			}
		}
	}
	b.WriteString(`"/></svg>`)
	return b.String()
}
