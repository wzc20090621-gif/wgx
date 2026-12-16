package chainnat

import (
	"encoding/binary"
	"math/bits"
)

// updateChecksum16 incrementally updates a 1's-complement checksum when a 16-bit
// word at an even offset changes from oldVal to newVal (RFC 1624).
func updateChecksum16(oldCsum, oldVal, newVal uint16) uint16 {
	sum := uint32(^oldCsum) + uint32(^oldVal) + uint32(newVal)
	for (sum >> 16) != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// updateChecksum16AtOffset incrementally updates a 1's-complement checksum when a
// big-endian uint16 changes at byte offset relOff relative to the checksummed region.
func updateChecksum16AtOffset(oldCsum, oldVal, newVal uint16, relOff int) uint16 {
	if relOff%2 != 0 {
		oldVal = bits.RotateLeft16(oldVal, 8)
		newVal = bits.RotateLeft16(newVal, 8)
	}
	return updateChecksum16(oldCsum, oldVal, newVal)
}

// updateChecksum32 incrementally updates a 1's-complement checksum when an
// even-aligned 4-byte field (such as an IPv4 address) changes from old4 to new4.
func updateChecksum32(oldCsum uint16, old4, new4 [4]byte) uint16 {
	c := updateChecksum16(oldCsum, binary.BigEndian.Uint16(old4[0:2]), binary.BigEndian.Uint16(new4[0:2]))
	return updateChecksum16(c, binary.BigEndian.Uint16(old4[2:4]), binary.BigEndian.Uint16(new4[2:4]))
}

// updateUDPChecksum16 updates a UDP checksum while honoring RFC 768 zero rules:
// checksum 0 means disabled (kept as 0); computed 0x0000 is encoded as 0xFFFF.
func updateUDPChecksum16(oldCsum, oldVal, newVal uint16) uint16 {
	if oldCsum == 0 {
		return 0
	}
	c := updateChecksum16(oldCsum, oldVal, newVal)
	if c == 0 {
		return 0xffff
	}
	return c
}

// updateUDPChecksum32 updates a UDP checksum for a 4-byte IPv4 address rewrite.
func updateUDPChecksum32(oldCsum uint16, old4, new4 [4]byte) uint16 {
	if oldCsum == 0 {
		return 0
	}
	c := updateChecksum32(oldCsum, old4, new4)
	if c == 0 {
		return 0xffff
	}
	return c
}

// onesComplementSum accumulates the 16-bit 1's-complement sum over data.
func onesComplementSum(sum uint32, data []byte) uint32 {
	n := len(data)
	i := 0
	for i+1 < n {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
		i += 2
	}
	if i < n {
		sum += uint32(data[i]) << 8
	}
	return sum
}

func finishChecksum(sum uint32) uint16 {
	for (sum >> 16) != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// ipv4HeaderChecksum computes the standard IPv4 header checksum over hdr (with bytes 10..12 skipped).
func ipv4HeaderChecksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(hdr); i += 2 {
		if i == 10 {
			continue
		}
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	return finishChecksum(sum)
}

// icmpChecksum computes the ICMPv4 checksum over icmpPayload (with bytes 2..4 skipped).
func icmpChecksum(icmpPayload []byte) uint16 {
	var sum uint32
	if len(icmpPayload) >= 2 {
		sum = onesComplementSum(sum, icmpPayload[0:2])
	}
	if len(icmpPayload) > 4 {
		sum = onesComplementSum(sum, icmpPayload[4:])
	}
	return finishChecksum(sum)
}

// transportChecksum computes the full IPv4 pseudo-header + TCP/UDP checksum.
// The checksum field inside l4 MUST already be zeroed by the caller (or skipped via csumOff).
func transportChecksum(srcIP, dstIP [4]byte, proto byte, l4 []byte, csumOff int) uint16 {
	var sum uint32
	sum += uint32(binary.BigEndian.Uint16(srcIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(srcIP[2:4]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[0:2]))
	sum += uint32(binary.BigEndian.Uint16(dstIP[2:4]))
	sum += uint32(proto)
	sum += uint32(len(l4))

	n := len(l4)
	i := 0
	for i+1 < n {
		if i != csumOff {
			sum += uint32(binary.BigEndian.Uint16(l4[i : i+2]))
		}
		i += 2
	}
	if i < n {
		sum += uint32(l4[i]) << 8
	}
	c := finishChecksum(sum)
	if proto == protoUDP && c == 0 {
		return 0xffff
	}
	return c
}
