// Ports dnsdata-go `internal/dnsname/dnsname_test.go`.

import { equal_canonical_names } from '../../src/dnssec/dnssec_util';
import { ascii_lower, canonical_labels, canonical_name } from '../../src/wire/canonical_name';
import { domain_name2wire } from '../../src/wire/dns_wire';

describe('canonical_name', () => {
    it.each([
        ['', '.'],
        ['.', '.'],
        ['example.com.', 'example.com.'],
        ['example.com', 'example.com.'],
        ['Example.COM.', 'example.com.'],
        ['\\101xample.com.', 'example.com.'], // \101 is 'e'
        ['\\069xample.com.', 'example.com.'], // \069 is 'E'
        ['\\e\\xample.com.', 'example.com.'],
        ['a\\.b.com.', 'a\\.b.com.'],
        ['a\\046b.com.', 'a\\.b.com.'],
        ['a\\\\.com.', 'a\\\\.com.'],
        ['a\\.', 'a\\..'], // the dot belongs to the label
        ['a b.test.', 'a\\032b.test.'],
        // no wire form
        ['BAD\\25.test', 'bad\\25.test.'],
        ['Example..com.', 'example..com.'],
        ['.Example.com.', '.example.com.'],
        ['..', '..'],
        ['\u00ff.Test.', '\u00ff.test.'],
        ['\u212a.Test.', '\u212a.test.'], // no "k"
        ['\u016b.test.', '\u016b.test.'],
    ])('%j is %j', (name, want) => {
        expect(canonical_name(name)).toBe(want);
        expect(canonical_name(want)).toBe(want);
    });

    it('agrees with the canonical wire form on which names are equal', () => {
        const names = ['k.test.', 'K.test.', '\\107.test.', '\\075.test.', '\\k.test.', 'k\\.test.', 'k\\046test.',
            '\\197.test.', '\\229.test.', 'a'.repeat(63) + '.test.', 'A'.repeat(63) + '.test.'];
        for (const a of names) {
            for (const b of names) {
                expect([a, b, equal_canonical_names(a, b)])
                    .toEqual([a, b, Buffer.compare(domain_name2wire(a), domain_name2wire(b)) === 0]);
            }
        }
    });

    it.each(['a'.repeat(64) + '.test.', '\\999.test.', 'a.'.repeat(200), '\u212a.test.', '\u00ff.test.',
        'a..test.', '.a.test.', 'a.test..'])(
        'a name without a wire form equals only itself: %s', (name) => {
            expect(equal_canonical_names(name, name.replace('test', 'TEST'))).toBe(true);
            expect(['a.test.', 'k.test.', '\\255.test.'].some((n) => equal_canonical_names(name, n))).toBe(false);
        });

    it('splits the canonical spelling into labels', () => {
        expect(canonical_labels('.')).toEqual([]);
        expect(canonical_labels('')).toEqual([]);
        expect(canonical_labels('A\\.b.Test')).toEqual(['a\\.b', 'test']);
    });
});

// Letters outside ASCII that a Unicode mapping takes to an ASCII one, or to
// a lower-case one, are left as they are (RFC 4343).
it.each([
    ['aZ-9.', 'az-9.'], ['\u212a\u017fS', '\u212a\u017fs'], ['\u00c9T\u00c9', '\u00c9t\u00c9'], ['\u00c0A', '\u00c0a'],
])('ascii_lower of %j is %j', (s, want) => {
    expect(ascii_lower(s)).toBe(want);
});

it.each(['\u016b.test.', '\u00ff.test.', '\\\u00ff.test.'])('a character outside ASCII is refused: %s', (name) => {
    expect(() => domain_name2wire(name)).toThrow('is not ASCII');
});

it.each(['..', '.a.', 'a..b.', 'a..'])('an empty label is refused: %s', (name) => {
    expect(() => domain_name2wire(name)).toThrow('empty label');
});
