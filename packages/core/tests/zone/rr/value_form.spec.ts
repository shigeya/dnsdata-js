// What a value may look like, for the forms that several types share: the
// length of a character-string, the digits of an address, white space around
// the fields, and data or a name that is not there.

import { DNSZoneRDataFormatError } from '../../../src/dns_exception';
import { registerAllHandlers } from '../../../src/index';
import { WireBuilder } from '../../../src/wire/dns_wire_util';
import { ResourceRecord, Zone } from '../../../src/zone/dns_zone';

const MOST = 'a'.repeat(255);
const MORE = 'a'.repeat(256);
// 128 characters, 256 octets.
const MORE_OCTETS = 'é'.repeat(128);

function encode(type: string, value: string): string {
    const builder = new WireBuilder();
    new ResourceRecord('a.test.', 3600, 'IN', type, value).get_wire_body(builder);
    return Buffer.from(builder.build()).toString('hex');
}

beforeAll(() => registerAllHandlers());

// RFC 1035 §3.3: one octet holds the length.
describe('a character-string of more than 255 octets', () => {
    // [type, value with # for the text]
    const FIELDS: ReadonlyArray<readonly [string, string]> = [
        ['HINFO', '"#" "os"'], ['HINFO', '"cpu" "#"'], ['HINFO', '# os'],
        ['NAPTR', '1 2 "#" "s" "r" .'], ['NAPTR', '1 2 "f" "#" "r" .'], ['NAPTR', '1 2 "f" "s" "#" .'],
    ];

    it.each(FIELDS)('%s %s is refused', (type, form) => {
        expect(encode(type, form.replace('#', MOST))).toContain(`ff${'61'.repeat(255)}`);
        for (const text of [MORE, MORE_OCTETS]) {
            expect(() => encode(type, form.replace('#', text))).toThrow(DNSZoneRDataFormatError);
        }
    });
});

// RFC 7043 §3.2 and §4.2: two digits for each octet.
it.each([
    ['EUI48', '0-00-5e-00-53-2a'], ['EUI48', '000-00-5e-00-53-2a'], ['EUI48', '00-00-5e-00-53-'],
    ['EUI64', '00-00-5e-ef-10-00-00-a'], ['EUI64', '00-00-5e-ef-010-00-00-2a'],
])('%s %s is refused', (type, value) => {
    expect(() => encode(type, value)).toThrow(DNSZoneRDataFormatError);
});

describe('white space around the fields', () => {
    it.each([
        ['SSHFP', '1 1 00ff'], ['TLSA', '3 1 1 00ff'], ['SMIMEA', '3 1 1 00ff'], ['EUI48', '00-00-5e-00-53-2a'],
        ['CERT', 'PGP 0 0 aGk='], ['HINFO', '"cpu" "os"'], ['NAPTR', '1 2 "f" "s" "r" .'], ['URI', '1 2 "x:y"'],
    ])('%s %s is read without it', (type, value) => {
        const plain = encode(type, value);
        for (const around of [` ${value}`, `${value} `, `\t${value}\t `, `\n${value}\n`]) {
            expect(encode(type, around)).toBe(plain);
        }
    });

    it('does not end a line between the strings of a NAPTR record', () => {
        for (const value of ['1 2 "f"\n"s" "r" .', '1 2 "f" "s"\n"r" .', '1 2 "f" "s"\r\n"r" .']) {
            expect(() => encode('NAPTR', value)).toThrow(DNSZoneRDataFormatError);
        }
        expect(encode('NAPTR', '1 2 "f"\t "s"  "r"\t.')).toBe(encode('NAPTR', '1 2 "f" "s" "r" .'));
    });

    // In parentheses a line end is white space (RFC 1035 §5.1).
    it.each([
        ['NAPTR', '1 2 "f" (\n "s"\n "r" . )', '1 2 "f" "s" "r" .'],
        ['SSHFP', '1 1 00ff (\n 1122\n )', '1 1 00ff1122'],
        ['TLSA', '3 1 1 00ff (\n 1122 )', '3 1 1 00ff1122'],
        ['SMIMEA', '3 1 1 ( 00ff\n 1122 )', '3 1 1 00ff1122'],
        ['HINFO', '( "cpu"\n "os" )', '"cpu" "os"'],
    ])('%s goes on over a line end in parentheses, with LF and with CR LF', (type, value, plain) => {
        for (const text of [value, value.replace(/\n/g, '\r\n')]) {
            for (const read of ['read_string', 'read_string_strict'] as const) {
                const zone = new Zone();
                zone[read](`$TTL 60\na.test. IN ${type} ${text}\n`);
                const [rr] = zone.all_records();
                expect(encode(type, rr.value)).toBe(encode(type, plain));
            }
        }
    });
});

it.each([
    ['CSYNC', '1 0 A NOSUCH'], ['CSYNC', '1 0 a'], ['RRSIG', 'NOSUCH 13 2 3600 1800000000 1700000000 1 test. AAEC'],
])('%s %s names a type that is not known', (type, value) => {
    expect(() => encode(type, value)).toThrow(DNSZoneRDataFormatError);
});

it.each([
    ['SSHFP', '1 1 '], ['TLSA', '3 1 1 '], ['SMIMEA', '3 1 1  '],
    ['NS', ''], ['CNAME', ' '], ['PTR', ''], ['DNAME', '\n'],
])('%s %j has nothing where data or a name belongs', (type, value) => {
    expect(() => encode(type, value)).toThrow(DNSZoneRDataFormatError);
});
