// The canonical form of RDATA held as octets.
// Ports dnsdata-go `internal/rdata/canonical.go`.

// A Layout is the fields that RDATA starts with, up to its last name: a
// name, a character-string, or a number of octets.
type Layout = ReadonlyArray<'name' | 'character-string' | number>;

// The types whose names are lowercase in the canonical form: the list of
// RFC 4034 §6.2 without NSEC (RFC 6840 §5.1) and HINFO, which holds no name.
// A6 is in layout_of. Later types are not on it, and none may be added (RFC
// 3597 §7).
const CANONICAL_LAYOUTS: ReadonlyMap<number, Layout> = new Map<number, Layout>([
    [2, ['name']],                    // NS
    [3, ['name']],                    // MD
    [4, ['name']],                    // MF
    [5, ['name']],                    // CNAME
    [6, ['name', 'name']],            // SOA
    [7, ['name']],                    // MB
    [8, ['name']],                    // MG
    [9, ['name']],                    // MR
    [12, ['name']],                   // PTR
    [14, ['name', 'name']],           // MINFO
    [15, [2, 'name']],                // MX
    [17, ['name', 'name']],           // RP
    [18, [2, 'name']],                // AFSDB
    [21, [2, 'name']],                // RT
    [24, [18, 'name']],               // SIG
    [26, [2, 'name', 'name']],        // PX
    [30, ['name']],                   // NXT
    [33, [6, 'name']],                // SRV
    [35, [4, 'character-string', 'character-string', 'character-string', 'name']], // NAPTR
    [36, [2, 'name']],                // KX
    [39, ['name']],                   // DNAME
    [46, [18, 'name']],               // RRSIG
]);

const TYPE_A6 = 38;
const A6_MAX_PREFIX = 128;
const A6_ADDRESS_OCTETS = 16;
const MAX_LABEL_OCTETS = 63;
const UPPER_A = 0x41;
const UPPER_Z = 0x5a;
const UPPER_TO_LOWER = 0x20;

// canonical_rdata returns the canonical form (RFC 4034 §6.2) of rdata, the
// uncompressed RDATA of a record of that type: the names in it with the
// letters A to Z in lowercase, for the types where the form asks for that.
// RDATA that does not have the shape of its type is returned as it is. Never
// writes to rdata.
export function canonical_rdata(rrtype: number, rdata: Uint8Array): Uint8Array {
    const names: Array<readonly [number, number]> = [];
    let pos = 0;
    for (const field of layout_of(rrtype, rdata)) {
        if (field === 'name') {
            const end = name_end(rdata, pos);
            if (end === null) return rdata;
            names.push([pos, end]);
            pos = end;
        } else if (field === 'character-string') {
            if (pos >= rdata.length) return rdata;
            pos += 1 + rdata[pos];
        } else {
            pos += field;
        }
    }
    if (names.length === 0) return rdata;
    const out = Uint8Array.from(rdata);
    for (const [start, end] of names) {
        for (let i = start; i < end; i++) {
            // The length of a label is below UPPER_A.
            if (out[i] >= UPPER_A && out[i] <= UPPER_Z) out[i] += UPPER_TO_LOWER;
        }
    }
    return out;
}

function layout_of(rrtype: number, rdata: Uint8Array): Layout {
    if (rrtype !== TYPE_A6) return CANONICAL_LAYOUTS.get(rrtype) ?? [];
    // RFC 2874 §3.1: the length of the prefix, the rest of the address, and
    // the name of the prefix unless its length is 0.
    if (rdata.length === 0 || rdata[0] === 0 || rdata[0] > A6_MAX_PREFIX) return [];
    return [1 + A6_ADDRESS_OCTETS - Math.floor(rdata[0] / 8), 'name'];
}

// name_end returns the offset just past the uncompressed name at pos, or
// null when there is none.
function name_end(rdata: Uint8Array, pos: number): number | null {
    let at = pos;
    while (at < rdata.length) {
        const n = rdata[at];
        if (n > MAX_LABEL_OCTETS) return null;
        at += 1 + n;
        if (n === 0) return at;
    }
    return null;
}
