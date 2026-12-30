// LOC Resource Record (RFC 1876)
//
// Wire format (RFC 1876 §2):
//   VERSION(1) + SIZE(1) + HORIZ_PRE(1) + VERT_PRE(1)
//   + LATITUDE(4) + LONGITUDE(4) + ALTITUDE(4)
//   Total: 16 octets (fixed)
//
// Latitude/Longitude: uint32 in thousandths of arc-second.
//   2^31 (2147483648) = equator/prime meridian. North/East > 2^31.
//
// Altitude: uint32 in centimeters, offset by 10,000,000 (= 100,000m below WGS84).
//
// Size/precision: encoded as XeY in one byte (high nibble=mantissa, low nibble=exponent).
//   Represents mantissa * 10^exponent centimeters.
//
// Presentation format (RFC 1876 §3):
//   d1 [m1 [s1.frac]] {N|S} d2 [m2 [s2.frac]] {E|W} alt["m"] [siz["m"] [hp["m"] [vp["m"]]]]

import { WireBuilder } from '../../wire/dns_wire_util';
import { parse_uint } from '../../wire/uint';
import { ResourceRecord, ResourceRecordHandler } from '../dns_zone';
import { DNSZonePresentationFormatError } from '../../dns_exception';

const EQUATOR = 2147483648;  // 2^31
const ALT_OFFSET = 10000000; // 100,000m in centimeters
const MAX_PRECISION = 9e9;   // 90,000,000.00m in centimeters (RFC 1876 §3)

// roundHalfAway rounds a half away from zero, as Go's math.Round does.
// Math.round takes it up: -12.5 to -12.
function roundHalfAway(n: number): number {
    return n < 0 ? -Math.round(-n) : Math.round(n);
}

// RFC 1876 §2: Encode size/precision value as one byte (mantissa * 10^exponent centimeters)
function encodeSizePrecision(meters: number): number {
    let cm = roundHalfAway(meters * 100);
    if (cm < 0 || cm > MAX_PRECISION) {
        throw new DNSZonePresentationFormatError(`LOC: size or precision ${meters} m is not in the range of the field`);
    }

    let exp = 0;
    while (cm >= 10) {
        cm = Math.round(cm / 10);
        exp++;
    }
    return (cm << 4) | exp;
}

// Parse a coordinate string: "d [m [s.frac]] {N|S|E|W}"
// Returns [value_in_thousandths_of_arc_second, tokens_consumed, is_positive]
function parseCoordinate(tokens: string[], startIdx: number, posChar: string, negChar: string): [number, number] {
    let idx = startIdx;
    let degrees = 0, minutes = 0, seconds = 0;

    degrees = parse_uint(tokens[idx++], 16, 'LOC degrees');

    // Check if next token is a direction indicator
    if (idx < tokens.length && (tokens[idx] === posChar || tokens[idx] === negChar)) {
        // Only degrees provided
    } else if (idx < tokens.length) {
        minutes = parse_uint(tokens[idx++], 16, 'LOC minutes');
        if (idx < tokens.length && (tokens[idx] === posChar || tokens[idx] === negChar)) {
            // degrees + minutes
        } else if (idx < tokens.length) {
            seconds = parseDecimal(tokens[idx++], 'seconds');
        }
    }

    // Direction
    if (idx >= tokens.length) {
        throw new DNSZonePresentationFormatError("LOC: missing direction indicator");
    }
    const dir = tokens[idx++];
    const positive = dir === posChar;
    if (!positive && dir !== negChar) {
        throw new DNSZonePresentationFormatError("LOC: expected " + posChar + " or " + negChar + ", got " + dir);
    }

    // Convert to thousandths of arc-second
    const totalMilliseconds = roundHalfAway(
        ((degrees * 3600) + (minutes * 60) + seconds) * 1000
    );

    // Encode as offset from equator/prime meridian
    const wireValue = positive ? EQUATOR + totalMilliseconds : EQUATOR - totalMilliseconds;
    return [inUint32(wireValue, 'coordinate'), idx - startIdx];
}

// inUint32 returns n, a value computed for the 32-bit field named what, or
// throws when the field does not hold it.
function inUint32(n: number, what: string): number {
    if (n >= 0 && n < 2 ** 32) return n;
    throw new DNSZonePresentationFormatError(`LOC: ${what} is not in the range of the field`);
}

// Parse a decimal number, all of s
function parseDecimal(s: string, what: string): number {
    if (!/^[+-]?(\d+\.?\d*|\.\d+)$/.test(s)) {
        throw new DNSZonePresentationFormatError(`LOC: ${what} "${s}" is not a number`);
    }
    return Number(s);
}

// Parse altitude: number optionally followed by "m", in meters
function parseAltitude(s: string): number {
    return parseDecimal(s.endsWith('m') ? s.slice(0, -1) : s, 'altitude');
}

// Parse size/precision: number optionally followed by "m", in meters
function parseSizePrec(s: string): number {
    return parseDecimal(s.endsWith('m') ? s.slice(0, -1) : s, 'size or precision');
}

export class DNSRR_LOC extends ResourceRecordHandler {
    readonly version: number;
    readonly size: number;        // encoded byte
    readonly horiz_pre: number;   // encoded byte
    readonly vert_pre: number;    // encoded byte
    readonly latitude: number;    // uint32
    readonly longitude: number;   // uint32
    readonly altitude: number;    // uint32

    constructor(rr: ResourceRecord | null, value: string) {
        super(rr);
        // RFC 1876 §3: Parse presentation format
        const tokens = value.trim().split(/\s+/);
        let idx = 0;

        // Parse latitude: d [m [s]] {N|S}
        const [lat, latConsumed] = parseCoordinate(tokens, idx, 'N', 'S');
        idx += latConsumed;

        // Parse longitude: d [m [s]] {E|W}
        const [lon, lonConsumed] = parseCoordinate(tokens, idx, 'E', 'W');
        idx += lonConsumed;

        // Parse altitude (required)
        if (idx >= tokens.length) {
            throw new DNSZonePresentationFormatError("LOC: missing altitude");
        }
        const altMeters = parseAltitude(tokens[idx++]);
        this.altitude = inUint32(roundHalfAway(altMeters * 100) + ALT_OFFSET, 'altitude');

        // RFC 1876 §3: Optional fields with defaults
        // Size default: 1m, horiz_pre default: 10000m, vert_pre default: 10m
        const sizeMeters = idx < tokens.length ? parseSizePrec(tokens[idx++]) : 1;
        const hpMeters = idx < tokens.length ? parseSizePrec(tokens[idx++]) : 10000;
        const vpMeters = idx < tokens.length ? parseSizePrec(tokens[idx++]) : 10;

        this.version = 0;
        this.size = encodeSizePrecision(sizeMeters);
        this.horiz_pre = encodeSizePrecision(hpMeters);
        this.vert_pre = encodeSizePrecision(vpMeters);
        this.latitude = lat;
        this.longitude = lon;
    }

    // RFC 1876 §2: Fixed 16-byte RDATA
    get_wire_body(builder: WireBuilder): void {
        builder.append_uint16(16);  // rdlen
        builder.append_uint8(this.version);
        builder.append_uint8(this.size);
        builder.append_uint8(this.horiz_pre);
        builder.append_uint8(this.vert_pre);
        builder.append_uint32(this.latitude);
        builder.append_uint32(this.longitude);
        builder.append_uint32(this.altitude);
    }

    clone(): DNSRR_LOC {
        return new DNSRR_LOC(this._rr, this.source_value);
    }
}

