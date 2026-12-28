// The canonical form of RDATA held as octets, with the vectors shared with
// dnsdata-go (internal/rdata/canonical_test.go).

import * as fs from 'fs';
import * as path from 'path';
import { canonical_rdata } from '../../src/wire/canonical_rdata';

interface Vector { name: string; type: number; rdata: string; canonical: string }

const file = path.join(__dirname, '..', 'testdata', 'canonical_rdata.json');
const { vectors } = JSON.parse(fs.readFileSync(file, 'utf8')) as { vectors: Vector[] };

it('loads all shared vectors', () => {
    expect(vectors).toHaveLength(34);
});

it.each(vectors.map((v) => [v.name, v] as const))('%s', (_name, v) => {
    const given = new Uint8Array(Buffer.from(v.rdata, 'hex'));
    expect(Buffer.from(canonical_rdata(v.type, given)).toString('hex')).toBe(v.canonical);
    expect(Buffer.from(given).toString('hex')).toBe(v.rdata);
});
