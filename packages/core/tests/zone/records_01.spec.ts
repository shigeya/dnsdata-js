// Fixed vectors for DNS key records (tests/testdata/records_01.json),
// shared with dnsdata-go and dnsdata-rs. The key identifiers (KI) and
// key matching against a TLSA RRset (MATCH) are checked through
// zone/opkey. NAME, RECNAME and PIN are checked for shape here: this
// package has no code that reads them.

import * as fs from 'fs';
import * as path from 'path';
import { OPKEY, match_opkey_spki, new_opkey_for_spki } from '../../src/zone/opkey';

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
/** The key identifiers (matching types) each KI vector carries. */
const KEY_IDENTIFIER_TYPES: readonly string[] = ['1', '2'];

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

function from_hex(id: string, s: string): Uint8Array {
    if (!/^([0-9a-f]{2})*$/.test(s)) {
        throw new Error(`${id}: bad hex ${s}`);
    }
    return Uint8Array.from(Buffer.from(s, 'hex'));
}

function to_hex(b: Uint8Array): string {
    return Buffer.from(b).toString('hex');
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
    it.each(group('KI').map((v) => [v.id, v] as const))('%s: key identifiers are SPKI digests', (id, v) => {
        const key = DOC.keys[v.input.key as string];
        expect(key).toBeDefined();
        expect(v.expected.spki_der).toBe(key.spki_der);
        expect(v.expected.key_identifier).toEqual(key.key_identifier);
        const spki = from_hex(id, key.spki_der);
        expect(Object.keys(key.key_identifier).sort()).toEqual(KEY_IDENTIFIER_TYPES);
        for (const [mt, want] of Object.entries(key.key_identifier)) {
            const k = new_opkey_for_spki(Number(mt), spki);
            expect(to_hex(k.certificate_association_data)).toBe(want);
        }
    });

    // MATCH: whether a key is valid against a TLSA RRset read as OPKEY RDATA.
    it.each(group('MATCH').map((v) => [v.id, v] as const))('%s: key matching gives the expected result', (id, v) => {
        const key = DOC.keys[v.input.key as string];
        expect(key).toBeDefined();
        const rrset: OPKEY[] = (v.input.rrset as TlsaRR[]).map((rr) => ({
            usage: rr.usage,
            selector: rr.selector,
            matching_type: rr.mt,
            certificate_association_data: from_hex(id, rr.data),
        }));
        const supported = v.input.verifier_matching_types as number[];
        expect(match_opkey_spki(from_hex(id, key.spki_der), rrset, supported)).toBe(v.expected.current);
    });
});
