// The verifier compared with dnsdata-go's `verifier`, as dnsdata-rs does.
//
// tests/data/go_verifier_results.json holds the resolver/memory test
// hierarchy (a fake root, `test.`, `example.test.`) as dnsdata-go's signer
// signed it, whole and broken on purpose, and for each query the Result
// dnsdata-go's verifier gave at a fixed clock, as JSON text. The file is
// produced by the Go side and must not be changed here.
//
// JSON.stringify of the Result here has to be that text byte for byte: the
// order of the fields, the reason codes, the chain, the evidence and the
// answer included. Two spellings of Go's encoder differ, and are read first:
// an empty chain is `null`, and `<`, `>` and `&` in a string are written as
// escapes.

import * as fs from 'fs';
import * as path from 'path';
import { parseRootAnchors } from '../../src/dnssec/root_anchors';
import { new_authority, with_zone } from '../../src/resolver/memory';
import { VerifierUnsupportedAlgoError } from '../../src/verifier/errors';
import type { Result } from '../../src/verifier/result';
import { Verifier } from '../../src/verifier/verifier';
import { readZone } from '../resolver/memory/helpers';

interface Case {
    qname: string;
    qtype: number;
    clock: number;          // Unix seconds
    cutDiscovery?: string;  // 'signer', or absent for 'label'
    verdict: string;
    error: boolean;
    result: string;
}

interface Scenario {
    name: string;
    anchors: unknown;
    zones: { apex: string; text: string }[];
    cases: Case[];
}

const { scenarios } = JSON.parse(fs.readFileSync(
    path.join(__dirname, '..', 'data', 'go_verifier_results.json'), 'utf8')) as { scenarios: Scenario[] };

function as_js_writes(go: string): string {
    return go
        .replace('"chain":null', '"chain":[]')
        .replace(/\\u003c/g, '<').replace(/\\u003e/g, '>').replace(/\\u0026/g, '&');
}

async function outcome(v: Verifier, c: Case): Promise<{ error: boolean; result?: Result }> {
    try {
        return { error: false, result: await v.validate(c.qname, c.qtype) };
    } catch (e) {
        if (e instanceof VerifierUnsupportedAlgoError) return { error: true, result: e.result };
        throw e;
    }
}

describe.each(scenarios.map((s) => [s.name, s] as const))('results of dnsdata-go: %s', (_name, s) => {
    const authority = new_authority(...s.zones.map((z) => with_zone(z.apex, readZone(z.text))));
    const trustAnchors = parseRootAnchors(JSON.stringify(s.anchors));

    it.each(s.cases.map((c, i) => [`${i} ${c.qname}/${c.qtype} ${c.verdict}`, c] as const))('%s', async (_n, c) => {
        const v = new Verifier({
            resolver: authority,
            trustAnchors,
            now: () => new Date(c.clock * 1000),
            cutDiscovery: c.cutDiscovery === 'signer' ? 'signer' : 'label',
        });
        const got = await outcome(v, c);
        expect(got.error).toBe(c.error);
        expect(got.result?.verdict).toBe(c.verdict);
        expect(JSON.stringify(got.result)).toBe(as_js_writes(c.result));
    });
});

it('has cases to compare', () => {
    expect(scenarios.flatMap((s) => s.cases).length).toBeGreaterThan(100);
});
