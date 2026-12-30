// parseRootAnchors: the shared ~/.dnsdata/root-anchors.json format.
// dnsdata-go writes an empty list as null (a nil slice), so a file it
// produced must read as an empty array here.

import * as fs from 'fs';
import * as path from 'path';
import {
    BUILTIN_ROOT_ANCHORS, builtinRootAnchors, parseRootAnchors, RootAnchors, RootAnchorsFormatError,
} from '../../src/dnssec/root_anchors';
import { Verifier } from '../../src/verifier/verifier';

describe('parseRootAnchors', () => {
    it('reads null lists as empty arrays', () => {
        const a = parseRootAnchors('{"lastUpdated":"","source":"x","ds":null,"dnskeys":null}');
        expect(a.ds).toEqual([]);
        expect(a.dnskeys).toEqual([]);
    });

    it('reads the shared vector written by dnsdata-go', () => {
        const file = path.join(__dirname, '..', 'testdata', 'signed', 'root-anchors.json');
        const a = parseRootAnchors(fs.readFileSync(file, 'utf8'));
        expect(a.ds).toHaveLength(1);
        expect(a.ds[0].keyTag).toBe(37756);
        expect(a.dnskeys).toEqual([]);
    });

    it('keeps present lists', () => {
        const text = JSON.stringify({
            lastUpdated: '2024-11-05', source: 'iana',
            ds: [{ keyTag: 1, algorithm: 8, digestType: 2, digest: 'AB' }],
            dnskeys: [{ flags: 257, protocol: 3, algorithm: 8, publicKey: 'AQAB' }],
        });
        const a = parseRootAnchors(text);
        expect(a.ds[0].keyTag).toBe(1);
        expect(a.dnskeys[0].flags).toBe(257);
    });

    it.each([
        ['not JSON', '{'],
        ['not an object', '[]'],
        ['ds not a list', '{"lastUpdated":"","source":"x","ds":{},"dnskeys":[]}'],
        ['dnskeys not a list', '{"lastUpdated":"","source":"x","ds":[],"dnskeys":"x"}'],
        ['an unknown field', '{"ds":[],"dsRecords":[]}'],
        ['an unknown field of a DS', '{"ds":[{"keyTag":1,"algorithm":8,"digestType":2,"digest":"AB","tag":1}]}'],
        ['an unknown field of a DNSKEY', '{"dnskeys":[{"flags":257,"key":"AQAB"}]}'],
        ['a source that is not a string', '{"source":1}'],
        ['a lastUpdated that is not a string', '{"lastUpdated":{}}'],
        ['a DS that is not an object', '{"ds":["20326 8 2 AB"]}'],
        ['a key tag that is a string', '{"ds":[{"keyTag":"20326"}]}'],
        ['a key tag out of range', '{"ds":[{"keyTag":65536}]}'],
        ['a key tag with a fraction', '{"ds":[{"keyTag":1.5}]}'],
        ['a negative algorithm', '{"ds":[{"algorithm":-1}]}'],
        ['a digest type out of range', '{"ds":[{"digestType":256}]}'],
        ['a digest that is not a string', '{"ds":[{"digest":1}]}'],
        ['a public key that is not a string', '{"dnskeys":[{"publicKey":["AQAB"]}]}'],
    ])('rejects %s', (_name, text) => {
        expect(() => parseRootAnchors(text)).toThrow(RootAnchorsFormatError);
    });

    // As encoding/json reads them: the zero value of the field.
    it('reads a missing field and null as empty', () => {
        expect(parseRootAnchors('{}')).toEqual({ lastUpdated: '', source: '', ds: [], dnskeys: [] });
        expect(parseRootAnchors('{"source":null,"ds":[{"keyTag":null,"digest":null}],"dnskeys":[{}]}')).toEqual({
            lastUpdated: '', source: '',
            ds: [{ keyTag: 0, algorithm: 0, digestType: 0, digest: '' }],
            dnskeys: [{ flags: 0, protocol: 0, algorithm: 0, publicKey: '' }],
        });
    });
});

describe('the built-in root anchors', () => {
    const resolver = { query: () => Promise.reject(new Error('no query')) };
    const spoil = (a: RootAnchors): void => { a.ds[0].digest = ''; a.ds.pop(); };

    it('are a copy for each caller', () => {
        const want = JSON.stringify(builtinRootAnchors());
        spoil(builtinRootAnchors());
        spoil(BUILTIN_ROOT_ANCHORS);
        spoil(new Verifier({ resolver }).anchors);
        expect(JSON.stringify(builtinRootAnchors())).toBe(want);
        expect(JSON.stringify(new Verifier({ resolver }).anchors)).toBe(want);
    });
});
