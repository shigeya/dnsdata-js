// A name in RDATA that runs past the end of the RDATA, and RDATA that
// does not lie within the message, are RDATA decode errors. Shared
// vectors with dnsdata-go and dnsdata-rs (testdata/rdata_bounds.json);
// dnsdata-go UPSTREAM_FEEDBACK.md UF-009.

import * as fs from 'fs';
import * as path from 'path';
import { rdata_to_string } from '../../src/wire/rdata_decoder';
import { DNSRDataDecodeError } from '../../src/dns_exception';

interface BoundsVector {
    name: string;
    type: number;
    message: string;
    rdata: string;
    rdata_start: number;
    presentation?: string;
    error: boolean;
}

function load_vectors(): BoundsVector[] {
    const file = path.join(__dirname, '..', 'testdata', 'rdata_bounds.json');
    const doc = JSON.parse(fs.readFileSync(file, 'utf8')) as { vectors: BoundsVector[] };
    return doc.vectors;
}

function from_hex(s: string): Uint8Array {
    return Uint8Array.from(Buffer.from(s, 'hex'));
}

const VECTORS = load_vectors();

describe('rdata_to_string bounds (UF-009)', () => {
    it('has vectors', () => {
        expect(VECTORS.length).toBeGreaterThan(0);
    });

    it.each(VECTORS.map((v) => [v.name, v] as const))('%s', (_name, v) => {
        const msg = from_hex(v.message);
        const rdata = from_hex(v.rdata);
        const decode = () => rdata_to_string(msg, v.type, rdata, v.rdata_start);
        if (v.error) {
            expect(decode).toThrow(DNSRDataDecodeError);
        } else {
            expect(decode()).toBe(v.presentation);
        }
    });
});
