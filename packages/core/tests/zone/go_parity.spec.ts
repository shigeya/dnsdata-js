// The zone handlers and the strict reader compared with dnsdata-go, as
// dnsdata-rs does.
//
// tests/data/go_zone_handlers.json holds what dnsdata-go makes of a set of
// values in presentation form (the RDATA octets behind RDLENGTH, or an error)
// and of a set of master files (the records, or the line and the kind of the
// error). The file is produced by the Go side and must not be changed here.

import * as fs from 'fs';
import * as path from 'path';
import {
    DNSZoneException, DNSZoneParseError, DNSZonePresentationFormatError, DNSZoneRDataFormatError,
} from '../../src/dns_exception';
import { registerAllHandlers } from '../../src/index';
import { WireBuilder } from '../../src/wire/dns_wire_util';
import { ResourceRecord, Zone } from '../../src/zone/dns_zone';

interface HandlerCase {
    name: string;
    type: number;
    value: string;
    wire: string;
    error: boolean;
}

interface ZoneRecord {
    label: string;
    ttl: number;
    class: number;
    type: number;
    value: string;
}

interface StrictCase {
    name: string;
    text: string;
    ok: boolean;
    line: number;
    presentation: boolean;
    rdata: boolean;
    records: ZoneRecord[];
}

const golden = JSON.parse(fs.readFileSync(
    path.join(__dirname, '..', 'data', 'go_zone_handlers.json'), 'utf8')) as { handlers: HandlerCase[]; strict: StrictCase[] };

// dnsdata-go leaves a name that it does not know out of the type list of a
// CSYNC record, and the record then says something else. It is refused here:
// a type without a mnemonic is written TYPEnnnnn (RFC 3597 §5).
const REFUSED_HERE: ReadonlySet<string> = new Set(['CSYNC unknown dropped', 'CSYNC lower']);

beforeAll(() => registerAllHandlers());

function wire_of(c: HandlerCase): string {
    const builder = new WireBuilder();
    new ResourceRecord('x.example.', 300, 1, c.type, c.value).get_wire_body(builder);
    return Buffer.from(builder.build()).toString('hex');
}

describe('the handlers of dnsdata-go', () => {
    it.each(golden.handlers.map((c) => [c.name, c] as const))('%s', (name, c) => {
        if (c.error || REFUSED_HERE.has(name)) {
            expect(() => wire_of(c)).toThrow(DNSZoneException);
        } else {
            expect(wire_of(c)).toBe(c.wire);
        }
    });
});

function read_strict(text: string): Omit<StrictCase, 'name' | 'text'> {
    const zone = new Zone();
    try {
        zone.read_string_strict(text);
    } catch (e) {
        if (!(e instanceof DNSZoneParseError)) throw e;
        return {
            ok: false,
            line: e.line,
            presentation: e.cause instanceof DNSZonePresentationFormatError,
            rdata: e.cause instanceof DNSZoneRDataFormatError,
            records: [],
        };
    }
    const records = zone.all_records().map((rr) => (
        { label: rr.label, ttl: rr.ttl, class: rr.rrclass, type: rr.type, value: rr.value }));
    return { ok: true, line: 0, presentation: false, rdata: false, records };
}

function in_order(records: readonly ZoneRecord[]): string[] {
    return records.map((r) => JSON.stringify([r.label, r.ttl, r.class, r.type, r.value])).sort();
}

describe('the strict reader of dnsdata-go', () => {
    it.each(golden.strict.map((c) => [c.name, c] as const))('%s', (_name, c) => {
        const { records, ...outcome } = read_strict(c.text);
        expect(outcome).toEqual({ ok: c.ok, line: c.line, presentation: c.presentation, rdata: c.rdata });
        expect(in_order(records)).toEqual(in_order(c.records));
    });
});

it('has cases to compare', () => {
    expect(golden.handlers.length).toBeGreaterThan(90);
    expect(golden.strict.length).toBeGreaterThan(30);
    expect(golden.handlers.filter((c) => REFUSED_HERE.has(c.name))).toHaveLength(REFUSED_HERE.size);
});
