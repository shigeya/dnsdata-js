#!/usr/bin/env node
// dnsview: validate DNS queries against one server with the chain
// Verifier and print each Result as one line of JSON. A diagnostic
// tool: it shows, query by query, what the verifier concluded and why.
//
//   dnsview -server ADDR [-transport udp|dot|doh] [-type A,AAAA] [-anchors FILE] [-cd] [-cut-discovery label|signer] [-timeout 10s] NAME...
//
// Each NAME is queried for each -type, in order, and produces one line:
//
//   {"query":{"name":"…","type":"A"},"server":"…","error":"…","result":{…}}
//
// "error" is present only when validation threw; "result" is the
// verifier's Result as JSON.stringify renders it, or null when
// validate() threw. -transport chooses how the queries reach the server
// (dnsdata-go UP-023): udp (the default: plain DNS, UDP then TCP on
// truncation; -server is ip or ip:port, port 53), dot (DNS over TLS;
// -server is host or host:port, port 853, the certificate must match the
// host) or doh (DNS over HTTPS; -server is an https:// URL, the only
// provider). "server" is the server as normalised for its transport.
// DoT and DoH trust the system roots. Without -anchors the built-in IANA root
// anchors are used. -cut-discovery selects how the verifier finds the
// zone cuts: label (the default) or signer (VerifierOptions.cutDiscovery,
// dnsdata-go UP-026). Exit status: 0 when every query produced a result,
// 1 when at least one did not, 2 on a usage error.
//
// Ports dnsdata-go `cmd/dnsview` (UP-020). Flags are parsed the way Go's
// `flag` package does: `-name value`, `-name=value` or `--name`, and
// parsing stops at the first argument that is not a flag. The JSON is the
// text the Go command writes, but for an empty chain (`[]` here, `null`
// there) and for `<`, `>` and `&`, which Go writes as escapes.

import * as fs from 'fs';
import { registerAllHandlers } from '../index';
import { RRTypeName, StringToRRType } from '../types/dns_type_table';
import { BUILTIN_ROOT_ANCHORS, RootAnchors, parseRootAnchors } from '../dnssec/root_anchors';
import { AuthClient, normalize_addr } from '../resolver/auth';
import { DoHClient } from '../resolver/doh';
import { DoTClient, normalize_dot_addr } from '../resolver/dot';
import { CutDiscovery, Resolver, Result, Verifier } from '../verifier';
import { error_message } from '../verifier/verifier';
import { ascii_upper } from '../wire/canonical_name';

export const DEFAULT_TIMEOUT_MS = 10_000;

export const EXIT_OK = 0;
export const EXIT_QUERY_ERROR = 1;
export const EXIT_USAGE = 2;

export const USAGE = `usage: dnsview -server ADDR [-transport udp|dot|doh] [-type A,AAAA] [-anchors FILE] [-cd] [-cut-discovery label|signer] [-timeout 10s] NAME...
  -server ADDR    server to query: ip or ip:port (udp), host or host:port (dot), https:// URL (doh) (required)
  -transport T    udp (TCP on truncation), dot (DNS over TLS) or doh (DNS over HTTPS) (default udp)
  -type LIST      comma-separated RR types; mnemonics or TYPE<n>, any case (default A)
  -anchors FILE   root trust anchors JSON (default: built-in IANA root anchors)
  -cd             set the CD (checking disabled) bit on queries
  -cut-discovery MODE
                  how to find zone cuts: label (ask for DS at every name) or signer (follow RRSIG signer names) (default label)
  -timeout DUR    time limit for each query's validation, e.g. 10s, 500ms (default 10s)`;

export interface Query {
    name: string;
    type: string;
    qtype: number;
}

// How the queries reach the server (-transport).
export type Transport = 'udp' | 'dot' | 'doh';

const TRANSPORTS: readonly Transport[] = ['udp', 'dot', 'doh'];

export interface Config {
    transport: Transport;
    // Normalised for the transport: ip:port (udp), host:port (dot) or
    // the URL as given (doh).
    server: string;
    anchors: RootAnchors;
    cd: boolean;
    cut_discovery: CutDiscovery;
    timeout_ms: number;
    queries: Query[];
}

// What run() needs from the outside, so tests can swap the transport
// and the clock.
export interface Env {
    stdout(text: string): void;
    stderr(text: string): void;
    now(): Date;
    new_resolver(cfg: Config): Resolver;
}

export interface OutputLine {
    query: { name: string; type: string };
    server: string;
    error?: string;
    result: Result | null;
}

export type ParseOutcome =
    | { kind: 'config'; config: Config }
    | { kind: 'help' }
    | { kind: 'error'; message: string };

// The spellings Go's strconv.ParseBool reads.
const BOOL_VALUES: ReadonlyMap<string, boolean> = new Map([
    ...['1', 't', 'T', 'TRUE', 'true', 'True'].map((s): [string, boolean] => [s, true]),
    ...['0', 'f', 'F', 'FALSE', 'false', 'False'].map((s): [string, boolean] => [s, false]),
]);

const VALUE_FLAGS =new Set(['server', 'transport', 'anchors', 'type', 'timeout', 'cut-discovery']);
const BOOL_FLAGS = new Set(['cd']);

// The micro sign and the Greek letter are both read as µ.
const DURATION_UNITS_MS: ReadonlyMap<string, number> = new Map([
    ['ns', 1e-6], ['us', 1e-3], ['\u00b5s', 1e-3], ['\u03bcs', 1e-3],
    ['ms', 1], ['s', 1000], ['m', 60_000], ['h', 3_600_000],
]);
// 2^63 nanoseconds.
const MAX_DURATION_MS = 2 ** 63 / 1e6;

// Queries cfg.server directly: UDP with the client's default
// retransmissions, then TCP on truncation. cfg.timeout_ms bounds each
// validation through the signal (see run), not each attempt.
export function auth_resolver(cfg: Config): Resolver {
    const client = new AuthClient({
        servers: [cfg.server],
        checking_disabled: cfg.cd,
    });
    return { query: client.resolve.bind(client) };
}

// The resolver of cfg.transport to cfg.server, with the CD bit as
// configured: auth_resolver for udp, a DoT client for dot, a DoH client
// with cfg.server as its one provider for doh. Each client keeps its
// default per-attempt timeout; cfg.timeout_ms bounds each validation.
export function net_resolver(cfg: Config): Resolver {
    switch (cfg.transport) {
    case 'udp':
        return auth_resolver(cfg);
    case 'dot': {
        const client = new DoTClient({ servers: [cfg.server], checking_disabled: cfg.cd });
        return { query: client.resolve.bind(client) };
    }
    case 'doh': {
        const client = new DoHClient({ providers: [cfg.server], checking_disabled: cfg.cd });
        return { query: client.resolve.bind(client) };
    }
    }
}

export async function run(argv: readonly string[], env: Env): Promise<number> {
    // Handler registration is opt-in; the DNSKEY / DS / RRSIG / NSEC
    // records do not decode without it.
    registerAllHandlers();
    const parsed = parse_args(argv);
    if (parsed.kind === 'help') {
        env.stderr(`${USAGE}\n`);
        return EXIT_OK;
    }
    if (parsed.kind === 'error') {
        env.stderr(`dnsview: ${parsed.message}\n${USAGE}\n`);
        return EXIT_USAGE;
    }
    const cfg = parsed.config;
    const verifier = new Verifier({
        resolver: env.new_resolver(cfg), trustAnchors: cfg.anchors, now: env.now, cutDiscovery: cfg.cut_discovery,
    });
    let status = EXIT_OK;
    for (const q of cfg.queries) {
        const line = await validate_one(verifier, cfg, q);
        if (line.error !== undefined) status = EXIT_QUERY_ERROR;
        env.stdout(`${JSON.stringify(line)}\n`);
    }
    return status;
}

async function validate_one(v: Verifier, cfg: Config, q: Query): Promise<OutputLine> {
    const query = { name: q.name, type: q.type };
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), cfg.timeout_ms);
    try {
        const result = await v.validate(q.name, q.qtype, controller.signal);
        return { query, server: cfg.server, result };
    } catch (err) {
        return { query, server: cfg.server, error: error_message(err), result: null };
    } finally {
        clearTimeout(timer);
    }
}

export function parse_args(argv: readonly string[]): ParseOutcome {
    const values: Record<string, string> = { type: 'A', timeout: '10s', 'cut-discovery': 'label' };
    let cd = false;
    let i = 0;
    for (; i < argv.length; i++) {
        const arg = argv[i];
        if (arg === '--') { i++; break; }
        if (!arg.startsWith('-') || arg === '-') break;
        const body = arg.replace(/^--?/, '');
        const eq = body.indexOf('=');
        const name = eq < 0 ? body : body.slice(0, eq);
        if (name === 'h' || name === 'help') return { kind: 'help' };
        if (BOOL_FLAGS.has(name)) {
            const v = eq < 0 ? 'true' : body.slice(eq + 1);
            const value = BOOL_VALUES.get(v);
            if (value === undefined) return { kind: 'error', message: `invalid boolean value "${v}" for -${name}` };
            cd = value;
        } else if (VALUE_FLAGS.has(name)) {
            if (eq >= 0) {
                values[name] = body.slice(eq + 1);
            } else if (i + 1 < argv.length) {
                values[name] = argv[++i];
            } else {
                return { kind: 'error', message: `flag needs an argument: -${name}` };
            }
        } else {
            return { kind: 'error', message: `flag provided but not defined: -${name}` };
        }
    }
    return build_config(values, cd, argv.slice(i));
}

function build_config(values: Record<string, string>, cd: boolean, names: readonly string[]): ParseOutcome {
    const fail = (message: string): ParseOutcome => ({ kind: 'error', message });
    if (!values.server) return fail('-server is required');
    if (names.length === 0) return fail('at least one NAME is required');
    const transport = (values.transport ?? 'udp') as Transport;
    if (!TRANSPORTS.includes(transport)) {
        return fail(`-transport must be udp, dot or doh, got "${values.transport}"`);
    }
    const server = server_for(transport, values.server);
    if (server === null) {
        return fail(`-transport doh needs an https:// URL as -server, got "${values.server}"`);
    }
    const timeout_ms = parse_duration_ms(values.timeout);
    if (timeout_ms === null) return fail(`invalid value "${values.timeout}" for -timeout`);
    if (timeout_ms <= 0) return fail(`-timeout must be positive, got ${values.timeout}`);
    const cut_discovery = values['cut-discovery'];
    if (cut_discovery !== 'label' && cut_discovery !== 'signer') {
        return fail(`-cut-discovery must be label or signer, got "${cut_discovery}"`);
    }
    const qtypes: number[] = [];
    for (const s of values.type.split(',')) {
        try {
            qtypes.push(StringToRRType(ascii_upper(s.trim())));
        } catch (err) {
            return fail(`-type "${s}": ${error_message(err)}`);
        }
    }
    let anchors: RootAnchors;
    try {
        anchors = load_anchors(values.anchors);
    } catch (err) {
        return fail(`-anchors ${values.anchors}: ${error_message(err)}`);
    }
    return {
        kind: 'config',
        config: {
            transport,
            server,
            anchors,
            cd,
            cut_discovery,
            timeout_ms,
            queries: cross_queries(names, qtypes),
        },
    };
}

// server as transport reaches it: port 53 or 853 added when none is
// given; a DoH server must be an https:// URL (null when it is not).
function server_for(transport: Transport, server: string): string | null {
    switch (transport) {
    case 'udp': return normalize_addr(server);
    case 'dot': return normalize_dot_addr(server);
    case 'doh': return server.startsWith('https://') ? server : null;
    }
}

// The durations Go's time.ParseDuration reads: a sign or none, then one or
// more <number><unit> ("10s", "1m30s", "1.5s", ".5s"). A bare "0" is zero.
// null when malformed or beyond the range of a time.Duration.
export function parse_duration_ms(s: string): number | null {
    const sign = s.startsWith('-') ? -1 : 1;
    const body = s.replace(/^[-+]/, '');
    if (body === '0') return 0;
    if (!/^((\d+\.?\d*|\.\d+)(ns|us|\u00b5s|\u03bcs|ms|s|m|h))+$/.test(body)) return null;
    const total = (body.match(/[\d.]+[^\d.]+/g) ?? []).reduce((sum, part) => {
        const unit = part.replace(/^[\d.]+/, '');
        return sum + Number(part.slice(0, part.length - unit.length)) * (DURATION_UNITS_MS.get(unit) ?? NaN);
    }, 0);
    return total > MAX_DURATION_MS ? null : sign * total;
}

function cross_queries(names: readonly string[], qtypes: readonly number[]): Query[] {
    const out: Query[] = [];
    for (const name of names) {
        for (const qtype of qtypes) out.push({ name, type: RRTypeName(qtype), qtype });
    }
    return out;
}

function load_anchors(file: string | undefined): RootAnchors {
    if (!file) return BUILTIN_ROOT_ANCHORS;
    return parseRootAnchors(fs.readFileSync(file, 'utf8'));
}

if (require.main === module) {
    run(process.argv.slice(2), {
        stdout: (text) => process.stdout.write(text),
        stderr: (text) => process.stderr.write(text),
        now: () => new Date(),
        new_resolver: net_resolver,
    }).then((code) => {
        process.exitCode = code;
    }, (err: unknown) => {
        process.stderr.write(`dnsview: ${error_message(err)}\n`);
        process.exitCode = EXIT_QUERY_ERROR;
    });
}
