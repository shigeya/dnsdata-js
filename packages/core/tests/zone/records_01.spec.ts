// Fixed vectors for DNS key records (tests/testdata/records_01.json),
// shared with dnsdata-go and dnsdata-rs. KI is checked against the
// SHA-256 (1) and SHA-512 (2) digests of the DER SubjectPublicKeyInfo.
// MATCH (key matching against a TLSA RRset), NAME, RECNAME and PIN are
// checked for shape here: this package has no code that reads them.

import * as crypto from 'crypto';
import * as fs from 'fs';
import * as path from 'path';

/** Vectors per group. */
const GROUP_COUNTS: ReadonlyArray<readonly [string, number]> = [
    ['KI', 5],
    ['MATCH', 20],
    ['NAME', 7],
    ['RECNAME', 12],
    ['PIN', 41],
];
/** Vectors whose expected value rests on a point the draft leaves open, with the question each carries. */
const OPEN_QUESTIONS: ReadonlyArray<readonly [string, string]> = [['PIN-25', 'name-length']];
/** The PIN forms, as the data names them. */
const PIN_FORMS: readonly string[] = ['issuer', 'no-issuer', 'unusable', 'disregarded'];
/** Digest algorithm per key identifier (matching type). */
const DIGESTS: Readonly<Record<string, string>> = { '1': 'sha256', '2': 'sha512' };

interface Key {
    spki_der: string;
    key_identifier: Record<string, string>;
}

interface Vector {
    id: string;
    group: string;
    input: Record<string, unknown>;
    expected: Record<string, unknown>;
    open?: { question: string };
}

interface Doc {
    keys: Record<string, Key>;
    vectors: Vector[];
}

interface TlsaRR {
    usage: number;
    selector: number;
    mt: number;
    data: string;
}

function load_doc(): Doc {
    const file = path.join(__dirname, '..', 'testdata', 'records_01.json');
    return JSON.parse(fs.readFileSync(file, 'utf8')) as Doc;
}

const DOC = load_doc();

function group(name: string): Vector[] {
    return DOC.vectors.filter((v) => v.group === name);
}

function is_hex(s: string): boolean {
    return /^([0-9a-f]{2})*$/.test(s);
}

describe('records_01 vectors', () => {
    it('keeps the groups and open markers', () => {
        const counts = GROUP_COUNTS.map(([name]) => [name, group(name).length] as const);
        expect(counts).toEqual(GROUP_COUNTS);
        expect(DOC.vectors.length).toBe(GROUP_COUNTS.reduce((n, [, c]) => n + c, 0));
        const open = DOC.vectors.filter((v) => v.open !== undefined).map((v) => [v.id, v.open?.question] as const);
        expect(open).toEqual(OPEN_QUESTIONS);
    });

    it('uses only the known PIN forms', () => {
        for (const v of group('PIN')) {
            const forms = v.expected.forms as Array<{ form: string }>;
            expect(forms.length).toBeGreaterThan(0);
            for (const f of forms) {
                expect(PIN_FORMS).toContain(f.form);
            }
        }
    });

    // KI: the key identifiers are the SHA-256 (1) and SHA-512 (2) digests of
    // the DER SubjectPublicKeyInfo, as OPKEY matching types 1 and 2 carry them.
    it.each(group('KI').map((v) => [v.id, v] as const))('%s: key identifiers are SPKI digests', (_id, v) => {
        const key = DOC.keys[v.input.key as string];
        expect(key).toBeDefined();
        expect(v.expected.spki_der).toBe(key.spki_der);
        expect(v.expected.key_identifier).toEqual(key.key_identifier);
        const spki = Buffer.from(key.spki_der, 'hex');
        expect(Object.keys(key.key_identifier).sort()).toEqual(Object.keys(DIGESTS));
        for (const [mt, want] of Object.entries(key.key_identifier)) {
            expect(crypto.createHash(DIGESTS[mt]).update(spki).digest('hex')).toBe(want);
        }
    });

    // MATCH: shape only (no OPKEY matching in this package).
    it.each(group('MATCH').map((v) => [v.id, v] as const))('%s: MATCH vector is well formed', (_id, v) => {
        expect(DOC.keys[v.input.key as string]).toBeDefined();
        const rrset = v.input.rrset as TlsaRR[];
        expect(rrset.length).toBeGreaterThan(0);
        for (const rr of rrset) {
            for (const n of [rr.usage, rr.selector, rr.mt]) {
                expect(Number.isInteger(n) && n >= 0 && n <= 255).toBe(true);
            }
            expect(is_hex(rr.data)).toBe(true);
        }
        expect(v.input.verifier_matching_types).toEqual(expect.arrayContaining([1]));
        expect(typeof v.expected.current).toBe('boolean');
    });
});
