// Large zones, and what a line of Zone.read_string ends with. Ports
// dnsdata-go `zone/large_test.go`.

import { StringToRRType } from '../../src/types/dns_type_table';
import { WireBuilder } from '../../src/wire/dns_wire_util';
import { Zone } from '../../src/zone/dns_zone';

const OCTETS = 65535;
const RECORDS = 12;
const RDLENGTH_OCTETS = 2;
const COLUMN = 1 << 20;

function read(reader: 'read_string' | 'read_string_strict', text: string): Zone {
    const z = new Zone();
    z[reader](text);
    return z;
}

describe('Zone.read_string', () => {
    const TYPE_TXT = StringToRRType('TXT');

    it.each([
        ['a comment', 'a. 60 IN TXT x ; y ; z', ['x']],
        ['a comment without a blank before it', 'a. 60 IN TXT x;y', ['x']],
        ['blanks', 'a. 60 IN TXT x  \t', ['x  \t']],
        ['a no-break space and a comment', 'a. 60 IN TXT x\u00a0;y', ['x']],
        ['a comment that is all', ' ; y', []],
        ['parentheses on one line', 'a. 60 IN TXT ( x ) y', []],
        ['a parenthesis in a comment', 'a. 60 IN TXT x ; ( y', ['x']],
    ])('reads a line that ends with %s', (_name, line, want) => {
        const z = read('read_string', `${line}\n`);
        expect(z.find_rrset('a.', TYPE_TXT).map((rr) => rr.value)).toEqual(want);
    });
});

describe.each(['read_string', 'read_string_strict'] as const)('Zone.%s', (reader) => {
    it('reads records of the most RDATA, with one octet on each line', () => {
        const rdata = 'AB ; an octet\n'.repeat(OCTETS);
        const text = Array.from({ length: RECORDS },
            (_, i) => `r${i}.example. 60 IN TYPE65400 \\# ${OCTETS} (\n${rdata})\n`).join('');
        const z = read(reader, text);
        for (let i = 0; i < RECORDS; i++) {
            const builder = new WireBuilder();
            z.find_rr(`r${i}.example.`, 65400)?.get_wire_body(builder);
            const body = builder.build().subarray(RDLENGTH_OCTETS);
            expect([i, body.length, body.every((b) => b === 0xab)]).toEqual([i, OCTETS, true]);
        }
    });

    it('reads fields and a comment in far columns', () => {
        const far = ' '.repeat(COLUMN);
        const z = read(reader, `a.example.${far}60${far}IN${far}A${far}192.0.2.1${far}; a comment\n`);
        expect(z.all_records().map((rr) => rr.to_string())).toEqual(['a.example. 60 IN A 192.0.2.1']);
    });
});
