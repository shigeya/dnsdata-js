// A number in a presentation form is read only when its field holds it.

import { DNSZonePresentationFormatError } from '../../src/dns_exception';
import { registerAllHandlers } from '../../src/index';
import { WireBuilder } from '../../src/wire/dns_wire_util';
import { parse_uint, read_uint } from '../../src/wire/uint';
import { ResourceRecord } from '../../src/zone/dns_zone';

const KEY = '257 3 13 AAEC';
const HASH = '2t7b4g4vsa5smi47k61mv5bv1a22bojr';
const MAX_UINT32 = 2 ** 32 - 1;

function encode(type: string, value: string): Uint8Array {
    const builder = new WireBuilder();
    new ResourceRecord('a.test.', 3600, 'IN', type, value).get_wire_body(builder);
    return builder.build();
}

// [type, value with # for the number, largest number of the field]
const FIELDS: ReadonlyArray<readonly [string, string, number]> = [
    ['MX', '# mail.test.', 65535],
    ['SRV', '# 2 3 a.test.', 65535], ['SRV', '1 # 3 a.test.', 65535], ['SRV', '1 2 # a.test.', 65535],
    ['SOA', 'a. b. # 2 3 4 5', MAX_UINT32], ['SOA', 'a. b. 1 # 3 4 5', MAX_UINT32],
    ['SOA', 'a. b. 1 2 # 4 5', MAX_UINT32], ['SOA', 'a. b. 1 2 3 # 5', MAX_UINT32],
    ['SOA', 'a. b. 1 2 3 4 #', MAX_UINT32],
    ['CAA', '# issue "ca.test"', 255],
    ['A', '192.0.2.#', 255], ['A', '#.0.2.1', 255],
    ['DNSKEY', '# 3 13 AAEC', 65535], ['DNSKEY', '257 # 13 AAEC', 255], ['DNSKEY', '257 3 # AAEC', 255],
    ['CDNSKEY', '# 3 13 AAEC', 65535],
    ['DS', '# 13 2 0011', 65535], ['DS', '1 # 2 0011', 255], ['DS', '1 13 # 0011', 255],
    ['RRSIG', 'A # 2 3600 1800000000 1700000000 1 test. AAEC', 255],
    ['RRSIG', 'A 13 # 3600 1800000000 1700000000 1 test. AAEC', 255],
    ['RRSIG', 'A 13 2 # 1800000000 1700000000 1 test. AAEC', MAX_UINT32],
    ['RRSIG', 'A 13 2 3600 # 1700000000 1 test. AAEC', MAX_UINT32],
    ['RRSIG', 'A 13 2 3600 1800000000 # 1 test. AAEC', MAX_UINT32],
    ['RRSIG', 'A 13 2 3600 1800000000 1700000000 # test. AAEC', 65535],
    ['NSEC3', `# 0 0 - ${HASH} A`, 255], ['NSEC3', `1 # 0 - ${HASH} A`, 255], ['NSEC3', `1 0 # - ${HASH} A`, 65535],
    ['NSEC3PARAM', '# 0 0 -', 255], ['NSEC3PARAM', '1 # 0 -', 255], ['NSEC3PARAM', '1 0 # -', 65535],
    ['TLSA', '# 1 1 0011', 255], ['TLSA', '3 # 1 0011', 255], ['TLSA', '3 1 # 0011', 255],
    ['SMIMEA', '# 1 1 0011', 255], ['SMIMEA', '3 # 1 0011', 255], ['SMIMEA', '3 1 # 0011', 255],
    ['SSHFP', '# 2 0011', 255], ['SSHFP', '4 # 0011', 255],
    ['CERT', '# 1 8 AAEC', 65535], ['CERT', '1 # 8 AAEC', 65535], ['CERT', '1 1 # AAEC', 255],
    ['CSYNC', '# 3 A NS', MAX_UINT32], ['CSYNC', '66 # A NS', 65535],
    ['NAPTR', '# 10 "u" "s" "r" .', 65535], ['NAPTR', '100 # "u" "s" "r" .', 65535],
    ['URI', '# 1 "https://a.test/"', 65535], ['URI', '10 # "https://a.test/"', 65535],
    ['SVCB', '# a.test.', 65535], ['SVCB', '1 a.test. port=#', 65535], ['SVCB', '1 a.test. key#=00', 65535],
    ['SVCB', '1 a.test. ipv4hint=192.0.2.#', 255], ['HTTPS', '# . alpn=h2', 65535],
];

describe('the numbers of RDATA', () => {
    beforeAll(() => registerAllHandlers());

    it.each(FIELDS)('%s %s holds at most %i', (type, form, most) => {
        const largest = encode(type, form.replace('#', String(most)));
        expect(largest.length).toBeGreaterThan(2);
        if (!form.includes('.0.2.')) { // an IPv4 address has no zeros in front
            expect(encode(type, form.replace('#', `00${most}`))).toEqual(largest);
        }
        for (const other of [most + 1, 2 ** 40, '-1', '+1', '1x', '0x1', '1.5', '']) {
            expect(() => encode(type, form.replace('#', String(other)))).toThrow();
        }
    });

    it.each([
        ['AAAA', '2001:db8::1g'], ['AAAA', '2001:db8::10001'], ['AAAA', '2001:db8::-1'],
        ['EUI48', '00-00-5e-00-53-100'], ['EUI48', '00-00-5e-00-53-2g'],
        ['SVCB', '1 a.test. ipv4hint=192.0.2'], ['SVCB', '1 a.test. ipv6hint=2001:db8::1g'],
        ['SVCB', '1 a.test. ipv6hint=1:2:3'], ['SVCB', '1 a.test. mandatory=key65536'],
        ['LOC', '-1 N 139 E 10m'], ['LOC', '35x N 139 E 10m'], ['LOC', '35 N 1000 E 10m'],
        ['LOC', '35 N 139 E 10x'], ['LOC', '35 N 139 E 99999999m'], ['LOC', '35 N 139 E -200000m'],
    ])('%s %s does not encode', (type, value) => {
        expect(() => encode(type, value)).toThrow();
    });

    it('a whole record still encodes', () => {
        expect(encode('DNSKEY', KEY)).toEqual(Uint8Array.of(0, 7, 1, 1, 3, 13, 0, 1, 2));
    });
});

// The TTL, class and type of a record given as numbers: only what their
// fields hold.
describe('the numbers of a record', () => {
    const make = (ttl: number, rrclass: number, type: number): ResourceRecord =>
        new ResourceRecord('a.test.', ttl, rrclass, type, '192.0.2.1');

    it('takes the smallest and the largest of each field', () => {
        expect(() => [make(0, 0, 0), make(MAX_UINT32, 65535, 65535)]).not.toThrow();
    });

    it.each([-5, NaN, 1.5, Infinity, 2 ** 32, 2 ** 32 + 1])('refuses %p for each field', (n) => {
        expect(() => make(n, 1, 1)).toThrow(DNSZonePresentationFormatError);
        expect(() => make(3600, n, 1)).toThrow(DNSZonePresentationFormatError);
        expect(() => make(3600, 1, n)).toThrow(DNSZonePresentationFormatError);
    });

    it.each([65536, 65537])('refuses %i for the class and the type', (n) => {
        expect(() => make(n, 1, 1)).not.toThrow();
        expect(() => make(3600, n, 1)).toThrow(DNSZonePresentationFormatError);
        expect(() => make(3600, 1, n)).toThrow(DNSZonePresentationFormatError);
    });
});

it('read_uint reads digits only', () => {
    expect(read_uint('255', 8)).toBe(255);
    expect(read_uint('ff', 8, 16)).toBe(255);
    for (const text of ['256', '', ' 1', '1 ', '1e1', '١', undefined]) expect(read_uint(text, 8)).toBeNull();
    expect(() => parse_uint('256', 8, 'DS algorithm')).toThrow('DS algorithm: "256" is not a number of 8 bits');
});
