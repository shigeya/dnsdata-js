// The presentation form of RDATA compared with dnsdata-go, as dnsdata-rs does.
//
// tests/data/go_rdata_presentation.json is what dnsdata-go's
// `wire.RDataToString` gives for RDATA of every type it decodes, malformed
// RDATA included. The file is produced by the Go side and must not be changed
// here. Each RDATA is presented on its own, as the whole message.

import * as fs from 'fs';
import * as path from 'path';
import { DNSRDataDecodeError } from '../../src/dns_exception';
import { rdata_to_string } from '../../src/wire/rdata_decoder';

interface Case {
    name: string;
    type: number;
    rdata: string;
    presentation: string;
    error: boolean;
}

const cases = JSON.parse(fs.readFileSync(
    path.join(__dirname, '..', 'data', 'go_rdata_presentation.json'), 'utf8')) as Case[];

describe('the presentation form of dnsdata-go', () => {
    it.each(cases.map((c) => [c.name, c] as const))('%s', (_name, c) => {
        const rdata = Uint8Array.from(Buffer.from(c.rdata, 'hex'));
        const present = (): string => rdata_to_string(rdata, c.type, rdata, 0);
        if (c.error) {
            expect(present).toThrow(DNSRDataDecodeError);
        } else {
            expect(present()).toBe(c.presentation);
        }
    });
});

it('has cases to compare', () => {
    expect(cases.length).toBeGreaterThan(40);
});
