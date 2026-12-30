// Root Trust Anchors for DNSSEC chain validation
//
// Contains built-in IANA root trust anchor data (DS records).
// External overrides can be stored in ~/.dnsdata/root-anchors.json.
// This location is shared with sibling implementations (e.g. dnsdata-go).

import * as fs from 'fs';
import * as path from 'path';
import * as os from 'os';
import { CustomError } from 'ts-custom-error';

export interface RootAnchorDS {
    keyTag: number;
    algorithm: number;
    digestType: number;
    digest: string;     // hex, in which white space is allowed
}

export interface RootAnchorDNSKEY {
    flags: number;
    protocol: number;
    algorithm: number;
    publicKey: string;  // base64
}

export interface RootAnchors {
    lastUpdated: string;        // ISO date
    source: string;             // "builtin" | "iana"
    ds: RootAnchorDS[];
    dnskeys: RootAnchorDNSKEY[];
}

export interface LoadedRootAnchors {
    anchors: RootAnchors;
    isExternal: boolean;
}

// Built-in default from IANA root-anchors.xml
// Key Tag 20326: Root KSK-2017 (active since 2017-02-02)
// Key Tag 38696: Root KSK-2024 (active since 2024-07-18)
//
// Returns a new copy each time, so a caller may change its own. Mirrors
// dnsdata-go `dnssec.BuiltinRootAnchors`.
export function builtinRootAnchors(): RootAnchors {
    return {
        lastUpdated: '2024-11-05',
        source: 'builtin',
        ds: [
            {
                keyTag: 20326,
                algorithm: 8,
                digestType: 2,
                digest: 'E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D',
            },
            {
                keyTag: 38696,
                algorithm: 8,
                digestType: 2,
                digest: '683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16',
            },
        ],
        dnskeys: [],  // DNSKEY records are fetched via DoH during chain verification
    };
}

// One copy of builtinRootAnchors(), to read. A change to it reaches no
// Verifier that is not given it as trustAnchors.
export const BUILTIN_ROOT_ANCHORS: RootAnchors = builtinRootAnchors();

// A root-anchors document that is not JSON or not of the RootAnchors
// shape. Mirrors dnsdata-go `dnssec.ErrAnchors`.
export class RootAnchorsFormatError extends CustomError {
    public constructor(message?: string) {
        super(message);
    }
}

// The readers of a field named what. As in dnsdata-go, a missing field and
// null (how it writes an empty list) read as empty, and any value that is not
// of the type of the field is an error.
type FieldReader<T> = (v: unknown, what: string) => T;

function text_field(v: unknown, what: string): string {
    if (v === null || v === undefined) return '';
    if (typeof v !== 'string') throw new RootAnchorsFormatError(`root anchors: ${what} is not a string`);
    return v;
}

function number_field(max: number): FieldReader<number> {
    return (v, what) => {
        if (v === null || v === undefined) return 0;
        if (typeof v !== 'number' || !Number.isInteger(v) || v < 0 || v > max) {
            throw new RootAnchorsFormatError(`root anchors: ${what} is not a number from 0 to ${max}`);
        }
        return v;
    };
}

function list_field<T>(item: FieldReader<T>): FieldReader<T[]> {
    return (v, what) => {
        if (v === null || v === undefined) return [];
        if (!Array.isArray(v)) throw new RootAnchorsFormatError(`root anchors: ${what} is not a list`);
        return v.map((e: unknown, i) => item(e, `${what}[${i}]`));
    };
}

// Reads an object that has the fields of readers and no other.
function object_field<T>(readers: { [K in keyof T]: FieldReader<T[K]> }): FieldReader<T> {
    return (v, what) => {
        if (v === null || typeof v !== 'object' || Array.isArray(v)) {
            throw new RootAnchorsFormatError(`root anchors: ${what} is not a JSON object`);
        }
        const doc = new Map<string, unknown>(Object.entries(v));
        const names = Object.keys(readers) as (keyof T & string)[];
        const unknown = [...doc.keys()].find((name) => !(names as string[]).includes(name));
        if (unknown !== undefined) {
            throw new RootAnchorsFormatError(`root anchors: ${what} has an unknown field "${unknown}"`);
        }
        const out: Partial<T> = {};
        for (const name of names) out[name] = readers[name](doc.get(name), `${what}.${name}`);
        return out as T;
    };
}

const UINT8 = number_field(0xff);
const UINT16 = number_field(0xffff);

const read_document: FieldReader<RootAnchors> = object_field<RootAnchors>({
    lastUpdated: text_field,
    source: text_field,
    ds: list_field(object_field<RootAnchorDS>({
        keyTag: UINT16, algorithm: UINT8, digestType: UINT8, digest: text_field,
    })),
    dnskeys: list_field(object_field<RootAnchorDNSKEY>({
        flags: UINT16, protocol: UINT8, algorithm: UINT8, publicKey: text_field,
    })),
});

// Parses a root-anchors JSON document, the format shared with
// dnsdata-go. Throws RootAnchorsFormatError for anything else: a field that
// the format does not have and a value of another type included.
export function parseRootAnchors(text: string): RootAnchors {
    let doc: unknown;
    try {
        doc = JSON.parse(text);
    } catch (e) {
        throw new RootAnchorsFormatError(`root anchors: ${(e as Error).message}`);
    }
    return read_document(doc, 'the document');
}

export function getRootAnchorsPath(): string {
    return path.join(os.homedir(), '.dnsdata', 'root-anchors.json');
}

export function loadRootAnchors(): LoadedRootAnchors {
    const extPath = getRootAnchorsPath();
    try {
        if (fs.existsSync(extPath)) {
            const anchors = parseRootAnchors(fs.readFileSync(extPath, 'utf-8'));
            return { anchors, isExternal: true };
        }
    } catch {
        // Fall through to built-in
    }
    return { anchors: builtinRootAnchors(), isExternal: false };
}

export function saveRootAnchors(anchors: RootAnchors): void {
    const extPath = getRootAnchorsPath();
    const dir = path.dirname(extPath);
    if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
    }
    fs.writeFileSync(extPath, JSON.stringify(anchors, null, 2), 'utf-8');
}
