// Which texts of the records a chain is made of are read, and as what: the
// same as in dnsdata-go and dnsdata-rs.

import { DNSRR_DS } from '../../src/dnssec/ds';
import { DNSKey } from '../../src/dnssec/dnskey';
import { DNSRR_NSEC3 } from '../../src/dnssec/nsec3';
import { RRSig } from '../../src/dnssec/rrsig';
import { DNSSecZone } from '../../src/dnssec/dnssec_zone';
import { registerAllHandlers } from '../../src/index';
import { ResourceRecord } from '../../src/zone/dns_zone';

const hex = (octets: Uint8Array): string => Buffer.from(octets).toString('hex');

const DIGEST = 'ab'.repeat(32);
const KEY = 'AQIDBAUG/+8=';
const KEY_HEX = '010203040506ffef';

const ds = (text: string): string => hex(new DNSRR_DS(null, text).digest);
const key = (text: string): string => hex(new DNSKey(null, text).key_data);
const sig = (text: string): string => hex(new RRSig(null, text).signature);
const salt = (text: string): string => hex(new DNSRR_NSEC3(null, text).salt);

const DS = (digest: string): string => `1 13 2 ${digest}`;
const DNSKEY = (text: string): string => `257 3 13 ${text}`;
const RRSIG = (text: string): string => `A 13 2 60 2000000000 1 1 example. ${text}`;
const NSEC3 = (text: string): string => `1 0 1 ${text} 0123456789ABCDEFGHIJKLMNOPQRSTUV A`;

// What strings.TrimSpace takes away in Go. U+FEFF is not white space.
const AROUND = [' ', '\t', '\n', '\r\n', '\v', '\f', '\u0085', '\u00a0', '\u2003', '\u3000'];

describe('white space', () => {
    it.each(AROUND)('is left out around a value: %j', (s) => {
        expect(ds(`${s}${DS(DIGEST)}${s}`)).toBe(DIGEST);
        expect(key(`${s}${DNSKEY(KEY)}${s}`)).toBe(KEY_HEX);
        expect(sig(`${s}${RRSIG(KEY)}${s}`)).toBe(KEY_HEX);
        expect(salt(`${s}${NSEC3('abcd')}${s}`)).toBe('abcd');
    });

    it.each([' ', '\t', '\r', '  '])('may split a digest, a key and a signature: %j', (s) => {
        expect(ds(DS(DIGEST.slice(0, 7) + s + DIGEST.slice(7)))).toBe(DIGEST);
        expect(key(DNSKEY(KEY.slice(0, 7) + s + KEY.slice(7)))).toBe(KEY_HEX);
        expect(sig(RRSIG(KEY.slice(0, 7) + s + KEY.slice(7)))).toBe(KEY_HEX);
    });

    it.each(['\n', '\v', '\u00a0', '\ufeff'])('of other kinds may not: %j', (s) => {
        expect(() => ds(DS(DIGEST.slice(0, 8) + s + DIGEST.slice(8)))).toThrow('DS');
        expect(() => key(DNSKEY(KEY.slice(0, 4) + s + KEY.slice(4)))).toThrow('DNSKEY');
        expect(() => sig(RRSIG(KEY.slice(0, 4) + s + KEY.slice(4)))).toThrow('RRSIG');
    });
});

describe('hexadecimal', () => {
    it('is read in either case', () => {
        expect(ds(DS(DIGEST.toUpperCase()))).toBe(DIGEST);
        expect(salt(NSEC3('ABcd'))).toBe('abcd');
        expect(salt(NSEC3('-'))).toBe('');
    });

    // Buffer.from ends at the first of these.
    it.each(['zz', '0z', '0', '0x', ':', '\uff10'])('is refused, not cut short, with %j in it', (bad) => {
        for (const text of [DIGEST + bad, bad + DIGEST, DIGEST.slice(0, 20) + bad + DIGEST.slice(20), bad]) {
            expect(() => ds(DS(text))).toThrow('DS digest');
            expect(() => salt(NSEC3(text))).toThrow('NSEC3 salt');
        }
    });
});

describe('base64', () => {
    it.each([
        ['without padding', KEY.slice(0, -1)],
        ['with more padding', `${KEY}=`],
        ['with text after the padding', `${KEY}AAAA`],
        ['with another character', `AQID!${KEY.slice(4)}`],
        ['of the URL alphabet', KEY.replace('/', '_').replace('+', '-')],
        ['of padding alone', '===='],
        ['with padding inside', `AQ==${KEY}`],
    ])('is refused %s', (_what, text) => {
        expect(() => key(DNSKEY(text))).toThrow('DNSKEY key');
        expect(() => sig(RRSIG(text))).toThrow('RRSIG signature');
    });

    it('may have bits left over', () => {
        expect(key(DNSKEY('AQIDBAUG/+9='))).toBe(KEY_HEX);
    });
});

describe('find_rrsigs', () => {
    beforeAll(() => registerAllHandlers());

    it.each(['A 13', 'TYPE1 13', 'type1 13', 'TYPE01 13', 'A\t13', ' A 13', '\nA 13'])('finds an RRSIG written %j', (start) => {
        const z = new DNSSecZone();
        z.add_rr(new ResourceRecord('a.example.', 60, 1, 'RRSIG', RRSIG(KEY).replace('A 13', start)));
        expect(z.find_rrsigs('a.example.', 1)).toHaveLength(1);
        expect(z.find_rrsigs('a.example.', 1, 'example.')).toHaveLength(1);
        expect(z.find_rrsigs('a.example.', 2)).toHaveLength(0);
    });
});
