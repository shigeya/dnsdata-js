// RDATA presentation-form decoders.
//
// Ports the dnsdata-go `wire/rdata.go` module (originated in
// dnsdata-go v0.1.0; tracked here as UP-002 / shigeya/dnsdata-js#6).
//
// rdata_to_string takes the per-type binary RDATA payload (typically
// produced by parse_message) and returns the same presentation-form
// value that ResourceRecord (dns_zone.ts) and the DNSSEC handlers
// (dnssec_rr.ts) consume. The decoder lives in the wire layer with
// NO dependency on dns_zone / dnssec_* — keeping the architectures
// of dnsdata-js and dnsdata-go in sync so future port-backs map
// file-to-file. The duplication of per-type RDATA layouts (also
// known to each handler's constructor and get_wire_body) is the
// deliberate cost of that sync; it is bounded to ~19 types and
// stable RFC-frozen formats.
//
// Types handled: A, AAAA, NS, CNAME, PTR, DNAME, MX, TXT, SOA, SRV,
// CAA, DNSKEY, CDNSKEY, DS, CDS, RRSIG, NSEC, NSEC3, NSEC3PARAM, TLSA,
// SMIMEA, SVCB, HTTPS (the last four in rdata_svcb.ts). Anything else
// returns the RFC 3597 §5 unknown-type generic form `\# <rdlen> <hex>`,
// as do TLSA / SVCB RDATA that is malformed or that the zone parser
// could not read back.

import { parse_domain_name } from './dns_wire';
import { RRTypeName, StringToRRType } from '../types/dns_type_table';
import { DNSRDataDecodeError } from '../dns_exception';
import { format_ipv4, format_ipv6, IPV4_LENGTH, IPV6_LENGTH } from './ip_format';
import { svcb_presentation, tlsa_presentation } from './rdata_svcb';

const TYPE_A          = StringToRRType('A');
const TYPE_AAAA       = StringToRRType('AAAA');
const TYPE_NS         = StringToRRType('NS');
const TYPE_CNAME      = StringToRRType('CNAME');
const TYPE_PTR        = StringToRRType('PTR');
const TYPE_DNAME      = StringToRRType('DNAME');
const TYPE_MX         = StringToRRType('MX');
const TYPE_TXT        = StringToRRType('TXT');
const TYPE_SOA        = StringToRRType('SOA');
const TYPE_SRV        = StringToRRType('SRV');
const TYPE_CAA        = StringToRRType('CAA');
const TYPE_DNSKEY     = StringToRRType('DNSKEY');
const TYPE_CDNSKEY    = StringToRRType('CDNSKEY');
const TYPE_DS         = StringToRRType('DS');
const TYPE_CDS        = StringToRRType('CDS');
const TYPE_RRSIG      = StringToRRType('RRSIG');
const TYPE_NSEC       = StringToRRType('NSEC');
const TYPE_NSEC3      = StringToRRType('NSEC3');
const TYPE_NSEC3PARAM = StringToRRType('NSEC3PARAM');
const TYPE_TLSA       = StringToRRType('TLSA');
const TYPE_SMIMEA     = StringToRRType('SMIMEA');
const TYPE_SVCB       = StringToRRType('SVCB');
const TYPE_HTTPS      = StringToRRType('HTTPS');

// Converts the RDATA section of a resource record into its
// presentation-form value (the right-hand side of a zone-file line).
//
// msg is the full DNS message; rrtype is the RR-type code; rdata is
// a sub-view of msg and rdataStart its offset within msg. The
// (msg, rdataStart) pair lets per-type decoders follow compression
// pointers that escape rdata (RRSIG signer, SOA mname / rname, MX
// exchange, etc.).
export function rdata_to_string(msg: Uint8Array, rrtype: number, rdata: Uint8Array, rdataStart: number): string {
    switch (rrtype) {
        case TYPE_A:          return decode_a(rdata);
        case TYPE_AAAA:       return decode_aaaa(rdata);
        case TYPE_NS:
        case TYPE_CNAME:
        case TYPE_PTR:
        case TYPE_DNAME:      return decode_single_name(msg, rdata, rdataStart);
        case TYPE_MX:         return decode_mx(msg, rdata, rdataStart);
        case TYPE_TXT:        return decode_txt(rdata);
        case TYPE_SOA:        return decode_soa(msg, rdata, rdataStart);
        case TYPE_SRV:        return decode_srv(msg, rdata, rdataStart);
        case TYPE_CAA:        return decode_caa(rdata);
        case TYPE_DNSKEY:
        case TYPE_CDNSKEY:    return decode_dnskey(rdata);
        case TYPE_DS:
        case TYPE_CDS:        return decode_ds(rdata);
        case TYPE_RRSIG:      return decode_rrsig(msg, rdata, rdataStart);
        case TYPE_NSEC:       return decode_nsec(msg, rdata, rdataStart);
        case TYPE_NSEC3:      return decode_nsec3(rdata);
        case TYPE_NSEC3PARAM: return decode_nsec3param(rdata);
        case TYPE_TLSA:
        case TYPE_SMIMEA:     return tlsa_presentation(rdata) ?? format_generic_rdata(rdata);
        case TYPE_SVCB:
        case TYPE_HTTPS:      return svcb_presentation(rdata) ?? format_generic_rdata(rdata);
        default:              return format_generic_rdata(rdata);
    }
}

// format_generic_rdata emits the unknown-type generic form per RFC 3597
// §5: `\# <rdlen> <hex>` (or `\# 0` for empty RDATA). The zone module
// accepts this form for any RR type, known or not, and writes the
// bytes back verbatim.
export function format_generic_rdata(rdata: Uint8Array): string {
    if (rdata.length === 0) return `\\# 0`;
    return `\\# ${rdata.length} ${to_hex_lower(rdata)}`;
}

// Former name of format_generic_rdata, kept for existing callers.
export const rfc3597 = format_generic_rdata;

function decode_a(rdata: Uint8Array): string {
    if (rdata.length !== IPV4_LENGTH) {
        throw new DNSRDataDecodeError(`A rdata length ${rdata.length}, want 4`);
    }
    return format_ipv4(rdata);
}

function decode_aaaa(rdata: Uint8Array): string {
    if (rdata.length !== IPV6_LENGTH) {
        throw new DNSRDataDecodeError(`AAAA rdata length ${rdata.length}, want 16`);
    }
    return format_ipv6(rdata);
}

// Returns the offset just past rdata in msg, or throws when rdata does
// not lie within msg. Decoders that read names from msg call it first,
// so an inconsistent (msg, rdata, rdataStart) is a decode error rather
// than a read past the message. dnsdata-go UPSTREAM_FEEDBACK.md UF-009.
function rdata_end(msg: Uint8Array, rdata: Uint8Array, rdataStart: number): number {
    const end = rdataStart + rdata.length;
    if (!Number.isInteger(rdataStart) || rdataStart < 0 || end > msg.length) {
        throw new DNSRDataDecodeError(
            `rdata at offset ${rdataStart} (${rdata.length} octets) outside the ${msg.length}-octet message`);
    }
    return end;
}

// Decodes the name at pos in msg (following compression pointers) and
// throws unless the name, as it appears at pos, ends within the RDATA,
// which ends at end. dnsdata-go UPSTREAM_FEEDBACK.md UF-009.
function parse_rdata_name(msg: Uint8Array, pos: number, end: number, what: string): { name: string; next: number } {
    let parsed: { name: string; next: number };
    try {
        parsed = parse_domain_name(msg, pos);
    } catch (err) {
        throw new DNSRDataDecodeError(`${what}: ${error_message(err)}`);
    }
    if (parsed.next > end) {
        throw new DNSRDataDecodeError(`${what} extends past rdata`);
    }
    return parsed;
}

function decode_single_name(msg: Uint8Array, rdata: Uint8Array, rdataStart: number): string {
    const end = rdata_end(msg, rdata, rdataStart);
    return parse_rdata_name(msg, rdataStart, end, 'domain name').name;
}

function decode_mx(msg: Uint8Array, rdata: Uint8Array, rdataStart: number): string {
    if (rdata.length < 3) {
        throw new DNSRDataDecodeError(`MX rdata length ${rdata.length}`);
    }
    const end = rdata_end(msg, rdata, rdataStart);
    const pref = (rdata[0] << 8) | rdata[1];
    const { name } = parse_rdata_name(msg, rdataStart + 2, end, 'MX exchange');
    return `${pref} ${name}`;
}

function decode_txt(rdata: Uint8Array): string {
    const parts: string[] = [];
    let pos = 0;
    while (pos < rdata.length) {
        const len = rdata[pos];
        pos++;
        if (pos + len > rdata.length) {
            throw new DNSRDataDecodeError('TXT character-string truncated');
        }
        parts.push(txt_quote(rdata.subarray(pos, pos + len)));
        pos += len;
    }
    return parts.join(' ');
}

// UTF-8 that keeps a BOM; only ever given a validated sequence.
const UTF8 = new TextDecoder('utf-8', { ignoreBOM: true });

// Returns the length of the valid UTF-8 sequence starting at s[i]
// (RFC 3629 §4, as dnsdata-go's utf8.DecodeRune accepts it), or 0 when
// s[i] does not start one.
function utf8_sequence_length(s: Uint8Array, i: number): number {
    const c = s[i];
    let n: number;
    let lo = 0x80;
    let hi = 0xbf;
    if (c >= 0xc2 && c <= 0xdf) {
        n = 2;
    } else if (c >= 0xe0 && c <= 0xef) {
        n = 3;
        if (c === 0xe0) lo = 0xa0;
        if (c === 0xed) hi = 0x9f;
    } else if (c >= 0xf0 && c <= 0xf4) {
        n = 4;
        if (c === 0xf0) lo = 0x90;
        if (c === 0xf4) hi = 0x8f;
    } else {
        return 0;
    }
    if (i + n > s.length || s[i + 1] < lo || s[i + 1] > hi) return 0;
    for (let k = 2; k < n; k++) {
        if (s[i + k] < 0x80 || s[i + k] > 0xbf) return 0;
    }
    return n;
}

// Writes s as a quoted RFC 1035 §5.1 <character-string>: `"` and `\`
// are backslash-escaped, printable ASCII and valid UTF-8 are kept as
// they are, and every other octet is written as \DDD. Matches
// dnsdata-go txtQuote.
function txt_quote(s: Uint8Array): string {
    let out = '"';
    for (let i = 0; i < s.length;) {
        const c = s[i];
        if (c === 0x22 /* " */ || c === 0x5C /* \ */) {
            out += '\\' + String.fromCharCode(c);
            i++;
        } else if (c >= 0x20 && c < 0x7f) {
            out += String.fromCharCode(c);
            i++;
        } else {
            const n = c >= 0x80 ? utf8_sequence_length(s, i) : 0;
            out += n > 0 ? UTF8.decode(s.subarray(i, i + n)) : '\\' + String(c).padStart(3, '0');
            i += n > 0 ? n : 1;
        }
    }
    return out + '"';
}

function decode_soa(msg: Uint8Array, rdata: Uint8Array, rdataStart: number): string {
    const end = rdata_end(msg, rdata, rdataStart);
    const { name: mname, next: afterMname } = parse_rdata_name(msg, rdataStart, end, 'SOA mname');
    const { name: rname, next } = parse_rdata_name(msg, afterMname, end, 'SOA rname');
    if (next + 20 > end) {
        throw new DNSRDataDecodeError('SOA fixed fields truncated');
    }
    const view = new DataView(msg.buffer, msg.byteOffset, msg.byteLength);
    const serial  = view.getUint32(next);
    const refresh = view.getUint32(next + 4);
    const retry   = view.getUint32(next + 8);
    const expire  = view.getUint32(next + 12);
    const minimum = view.getUint32(next + 16);
    return `${mname} ${rname} ${serial} ${refresh} ${retry} ${expire} ${minimum}`;
}

function decode_srv(msg: Uint8Array, rdata: Uint8Array, rdataStart: number): string {
    if (rdata.length < 7) {
        throw new DNSRDataDecodeError(`SRV rdata length ${rdata.length}`);
    }
    const prio   = (rdata[0] << 8) | rdata[1];
    const weight = (rdata[2] << 8) | rdata[3];
    const port   = (rdata[4] << 8) | rdata[5];
    const end = rdata_end(msg, rdata, rdataStart);
    const { name: target } = parse_rdata_name(msg, rdataStart + 6, end, 'SRV target');
    return `${prio} ${weight} ${port} ${target}`;
}

function decode_caa(rdata: Uint8Array): string {
    if (rdata.length < 2) {
        throw new DNSRDataDecodeError(`CAA rdata length ${rdata.length}`);
    }
    const flags = rdata[0];
    const tagLen = rdata[1];
    if (2 + tagLen > rdata.length) {
        throw new DNSRDataDecodeError('CAA tag truncated');
    }
    const tag_octets = rdata.subarray(2, 2 + tagLen);
    if (tagLen === 0 || tag_octets.some((c) => c <= 0x20 || c >= 0x7f)) {
        return format_generic_rdata(rdata); // the zone parser would not read the tag back
    }
    const tag = String.fromCharCode(...tag_octets);
    return `${flags} ${tag} ${txt_quote(rdata.subarray(2 + tagLen))}`;
}

function decode_dnskey(rdata: Uint8Array): string {
    if (rdata.length < 4) {
        throw new DNSRDataDecodeError(`DNSKEY rdata length ${rdata.length}`);
    }
    const flags = (rdata[0] << 8) | rdata[1];
    const protocol = rdata[2];
    const algorithm = rdata[3];
    const keyData = Buffer.from(rdata.subarray(4)).toString('base64');
    return `${flags} ${protocol} ${algorithm} ${keyData}`;
}

function decode_ds(rdata: Uint8Array): string {
    if (rdata.length < 4) {
        throw new DNSRDataDecodeError(`DS rdata length ${rdata.length}`);
    }
    const keyTag = (rdata[0] << 8) | rdata[1];
    const algorithm = rdata[2];
    const digestType = rdata[3];
    const digest = to_hex_lower(rdata.subarray(4));
    return `${keyTag} ${algorithm} ${digestType} ${digest}`;
}

function decode_rrsig(msg: Uint8Array, rdata: Uint8Array, rdataStart: number): string {
    if (rdata.length < 18) {
        throw new DNSRDataDecodeError(`RRSIG rdata length ${rdata.length}`);
    }
    const end = rdata_end(msg, rdata, rdataStart);
    const view = new DataView(msg.buffer, msg.byteOffset + rdataStart, rdata.length);
    const typeCovered = view.getUint16(0);
    const algorithm   = rdata[2];
    const labels      = rdata[3];
    const originalTTL = view.getUint32(4);
    const expire      = view.getUint32(8);
    const inception   = view.getUint32(12);
    const keyTag      = view.getUint16(16);

    const { name: signer, next } = parse_rdata_name(msg, rdataStart + 18, end, 'RRSIG signer');
    const signature = Buffer.from(msg.subarray(next, end)).toString('base64');
    return `${RRTypeName(typeCovered)} ${algorithm} ${labels} ${originalTTL} ${expire} ${inception} ${keyTag} ${signer} ${signature}`;
}

function decode_nsec(msg: Uint8Array, rdata: Uint8Array, rdataStart: number): string {
    const end = rdata_end(msg, rdata, rdataStart);
    const { name: nextDomain, next } = parse_rdata_name(msg, rdataStart, end, 'NSEC next');
    const bitmap = msg.subarray(next, end);
    const types = decode_bitmap(bitmap);
    return [nextDomain, ...types.map(RRTypeName)].join(' ');
}

function decode_nsec3(rdata: Uint8Array): string {
    if (rdata.length < 5) {
        throw new DNSRDataDecodeError(`NSEC3 rdata length ${rdata.length}`);
    }
    const hashAlgo = rdata[0];
    const flags = rdata[1];
    const iterations = (rdata[2] << 8) | rdata[3];
    const saltLen = rdata[4];
    let pos = 5;
    if (pos + saltLen > rdata.length) {
        throw new DNSRDataDecodeError('NSEC3 salt truncated');
    }
    const salt = rdata.subarray(pos, pos + saltLen);
    pos += saltLen;
    if (pos + 1 > rdata.length) {
        throw new DNSRDataDecodeError('NSEC3 next-hash length missing');
    }
    const nextLen = rdata[pos];
    pos++;
    if (pos + nextLen > rdata.length) {
        throw new DNSRDataDecodeError('NSEC3 next-hash truncated');
    }
    const nextHash = rdata.subarray(pos, pos + nextLen);
    pos += nextLen;
    const bitmap = rdata.subarray(pos);
    const types = decode_bitmap(bitmap);
    const saltStr = salt.length === 0 ? '-' : to_hex_upper(salt);
    const parts = [
        `${hashAlgo}`,
        `${flags}`,
        `${iterations}`,
        saltStr,
        base32hex_encode(nextHash),
        ...types.map(RRTypeName),
    ];
    return parts.join(' ');
}

function decode_nsec3param(rdata: Uint8Array): string {
    if (rdata.length < 5) {
        throw new DNSRDataDecodeError(`NSEC3PARAM rdata length ${rdata.length}`);
    }
    const hashAlgo = rdata[0];
    const flags = rdata[1];
    const iterations = (rdata[2] << 8) | rdata[3];
    const saltLen = rdata[4];
    if (5 + saltLen > rdata.length) {
        throw new DNSRDataDecodeError('NSEC3PARAM salt truncated');
    }
    const salt = rdata.subarray(5, 5 + saltLen);
    const saltStr = salt.length === 0 ? '-' : to_hex_upper(salt);
    return `${hashAlgo} ${flags} ${iterations} ${saltStr}`;
}

// RFC 4034 §4.1.2 NSEC type bitmap decoder. Standalone copy of the
// same logic in dnssec_rr.ts; duplicated here so the wire layer has
// no dnssec dependency (matches the Go side's wire/rdata.go local
// copy with the same rationale).
function decode_bitmap(bitmap: Uint8Array): number[] {
    const out: number[] = [];
    let pos = 0;
    while (pos < bitmap.length) {
        if (pos + 2 > bitmap.length) {
            throw new DNSRDataDecodeError('bitmap window header truncated');
        }
        const window = bitmap[pos];
        const length = bitmap[pos + 1];
        pos += 2;
        if (length === 0 || length > 32) {
            throw new DNSRDataDecodeError(`bitmap window length ${length}`);
        }
        if (pos + length > bitmap.length) {
            throw new DNSRDataDecodeError('bitmap window data truncated');
        }
        for (let i = 0; i < length; i++) {
            const byte = bitmap[pos + i];
            for (let bit = 0; bit < 8; bit++) {
                if (byte & (0x80 >> bit)) {
                    out.push((window << 8) | (i * 8 + bit));
                }
            }
        }
        pos += length;
    }
    return out;
}

// Base32hex encode (RFC 4648 "Base 32 with Extended Hex Alphabet").
// Used by NSEC3 owner labels. Inverse of the existing
// base32hex_decode in dnssec_rr.ts; reproduced here so the wire
// layer has no dnssec dependency.
export function base32hex_encode(b: Uint8Array): string {
    const alphabet = '0123456789ABCDEFGHIJKLMNOPQRSTUV';
    if (b.length === 0) return '';
    const bits: number[] = [];
    for (let i = 0; i < b.length; i++) {
        for (let j = 7; j >= 0; j--) {
            bits.push((b[i] >> j) & 1);
        }
    }
    while (bits.length % 5 !== 0) bits.push(0);
    let out = '';
    for (let i = 0; i < bits.length; i += 5) {
        let v = 0;
        for (let j = 0; j < 5; j++) v = (v << 1) | bits[i + j];
        out += alphabet[v];
    }
    return out;
}

function to_hex_lower(b: Uint8Array): string {
    return Buffer.from(b).toString('hex');
}

function to_hex_upper(b: Uint8Array): string {
    return Buffer.from(b).toString('hex').toUpperCase();
}

function error_message(err: unknown): string {
    if (err instanceof Error) return err.message;
    return String(err);
}
