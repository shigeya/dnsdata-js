// UDP retransmission in AuthClient (UP-022). Ports dnsdata-go
// `resolver/auth/client_retry_test.go` against real loopback sockets.

import * as dgram from 'dgram';
import * as net from 'net';
import {
    AUTH_DEFAULT_UDP_ATTEMPTS,
    AuthAbortedError,
    AuthAllServersFailedError,
    AuthClient,
    AuthIDMismatchError,
    AuthResponseTooShortError,
    AuthTransportError,
    AuthUDPNoReplyError,
} from '../../../src/resolver/auth/resolver_auth';
import {
    CountingUdpServer,
    TYPE_A,
    UdpHandler,
    answer_a,
    build_response_to,
    start_counting_udp_server,
    start_dropping_udp_server,
} from './fixtures';

// Per-attempt wait used here: short enough to keep the specs fast,
// long enough for loopback.
const ATTEMPT_TIMEOUT_MS = 250;

// Node timers may fire a millisecond or so early against Date.now().
const TIMER_SLACK_MS = 10;

// Long enough for a loopback datagram in flight to reach the server.
const IN_FLIGHT_WAIT_MS = 50;

function sleep(ms: number): Promise<void> {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

const open: Array<{ close: () => void }> = [];

afterEach(() => {
    for (const s of open.splice(0)) s.close();
});

async function dropping(k: number): Promise<CountingUdpServer> {
    const s = await start_dropping_udp_server(k);
    open.push(s);
    return s;
}

async function serving(handler: UdpHandler): Promise<CountingUdpServer> {
    const s = await start_counting_udp_server(handler);
    open.push(s);
    return s;
}

function retry_client(udp_attempts: number, ...servers: string[]): AuthClient {
    return new AuthClient({ servers, timeout_ms: ATTEMPT_TIMEOUT_MS, udp_attempts });
}

// failure awaits a query that must fail and returns its error.
async function failure(p: Promise<unknown>): Promise<AuthAllServersFailedError> {
    try {
        await p;
    } catch (err) {
        expect(err).toBeInstanceOf(AuthAllServersFailedError);
        return err as AuthAllServersFailedError;
    }
    throw new Error("expected the query to fail");
}

// with_mismatched_id returns a copy of resp with its ID flipped.
function with_mismatched_id(resp: Uint8Array): Uint8Array {
    const out = new Uint8Array(resp);
    out[0] ^= 0xFF;
    out[1] ^= 0xFF;
    return out;
}

// Like a deadline-bound context in Go: the signal aborts with a
// TimeoutError reason, which AuthAbortedError carries.
function expect_aborted_by_timeout(err: AuthAllServersFailedError): void {
    expect(err.cause).toBeInstanceOf(AuthAbortedError);
    expect(((err.cause as AuthAbortedError).cause as Error).name).toBe('TimeoutError');
}

describe("AuthClient UDP retransmission (UP-022)", () => {
    // Fewer drops than attempts: the same server answers a retransmission.
    it.each([0, 1, 2])("succeeds on the same server after %i drops of 3 attempts", async (k) => {
        const srv = await dropping(k);
        const resp = await retry_client(3, srv.addr).query("example.com.", TYPE_A);
        expect(resp.length).toBeGreaterThan(12);
        expect(srv.count()).toBe(k + 1);
    });

    // As many drops as attempts: the client gives up on that server and
    // moves to the next one.
    it("moves to the next server after the attempts", async () => {
        const lossy = await dropping(3);
        const good = await dropping(0);
        await retry_client(3, lossy.addr, good.addr).query("example.com.", TYPE_A);
        expect(lossy.count()).toBe(3);
        expect(good.count()).toBe(1);
    });

    it("gives up after attempts × timeout when every datagram is lost", async () => {
        const srv = await dropping(1000);
        const start = Date.now();
        const err = await failure(retry_client(2, srv.addr).query("example.com.", TYPE_A));
        const elapsed = Date.now() - start;
        expect(err.cause).toBeInstanceOf(AuthUDPNoReplyError);
        expect((err.cause as AuthUDPNoReplyError).attempts).toBe(2);
        expect(srv.count()).toBe(2);
        expect(elapsed).toBeGreaterThanOrEqual(2 * ATTEMPT_TIMEOUT_MS - TIMER_SLACK_MS);
    });

    it("sends nothing when the signal was aborted before the query", async () => {
        const srv = await dropping(0);
        const err = await failure(retry_client(3, srv.addr, srv.addr).query("example.com.", TYPE_A, { signal: AbortSignal.abort() }));
        expect(err.cause).toBeInstanceOf(AuthAbortedError);
        // Give a datagram already on its way time to arrive before counting.
        await sleep(IN_FLIGHT_WAIT_MS);
        expect(srv.count()).toBe(0);
    });

    // The caller's signal bounds the whole query, retransmissions and
    // failover included.
    it("honours the signal's deadline across retransmissions and servers", async () => {
        const srv = await dropping(1000);
        const c = new AuthClient({ servers: [srv.addr, srv.addr], timeout_ms: 1000, udp_attempts: 3 });
        const start = Date.now();
        const err = await failure(c.query("example.com.", TYPE_A, { signal: AbortSignal.timeout(250) }));
        const elapsed = Date.now() - start;
        expect_aborted_by_timeout(err);
        expect(elapsed).toBeLessThan(750);
        // No further attempt or server after the deadline.
        expect(srv.count()).toBe(1);
    });

    it("returns promptly when the signal is aborted without a deadline", async () => {
        const srv = await dropping(1000);
        const c = new AuthClient({ servers: [srv.addr], timeout_ms: 1000, udp_attempts: 3 });
        const ctl = new AbortController();
        setTimeout(() => ctl.abort(), 100);
        const start = Date.now();
        const err = await failure(c.query("example.com.", TYPE_A, { signal: ctl.signal }));
        expect(err.cause).toBeInstanceOf(AuthAbortedError);
        expect(((err.cause as AuthAbortedError).cause as Error).name).toBe('AbortError');
        expect(Date.now() - start).toBeLessThan(600);
    });

    it("keeps the transaction ID on retransmissions", async () => {
        const srv = await dropping(2);
        await retry_client(3, srv.addr).query("example.com.", TYPE_A);
        const ids = srv.ids();
        expect(ids).toHaveLength(3);
        expect(new Set(ids).size).toBe(1);
    });

    // An answer to the first transmission that arrives during the
    // second attempt is accepted.
    it("accepts a late answer to an earlier transmission", async () => {
        const srv = await serving((n, query, reply) => {
            if (n !== 1) return;
            const resp = answer_a(query);
            setTimeout(() => reply(resp), ATTEMPT_TIMEOUT_MS * 1.5);
        });
        await retry_client(3, srv.addr).query("example.com.", TYPE_A);
        expect(srv.count()).toBe(2);
    });

    it("does not retransmit after a connection refused (ICMP unreachable)", async () => {
        const closed = await closed_udp_port();
        const good = await dropping(0);
        const c = new AuthClient({ servers: [closed, good.addr], timeout_ms: 1000, udp_attempts: 3 });
        const start = Date.now();
        await c.query("example.com.", TYPE_A);
        expect(Date.now() - start).toBeLessThan(1000);
        expect(good.count()).toBe(1);
    });

    it.each([0, -1, Number.NaN])("treats udp_attempts=%p as one attempt", async (n) => {
        const srv = await dropping(1);
        const err = await failure(retry_client(n, srv.addr).query("example.com.", TYPE_A));
        expect(err.cause).toBeInstanceOf(AuthUDPNoReplyError);
        expect(srv.count()).toBe(1);
    });

    // The default client retransmits: one lost datagram is not a failure.
    it("retransmits by default", async () => {
        expect(AUTH_DEFAULT_UDP_ATTEMPTS).toBeGreaterThanOrEqual(2);
        const srv = await dropping(1);
        const c = new AuthClient({ servers: [srv.addr], timeout_ms: ATTEMPT_TIMEOUT_MS });
        await c.query("example.com.", TYPE_A);
        expect(srv.count()).toBe(2);
    });
});

describe("AuthClient stray datagrams (UP-022)", () => {
    // A datagram with the wrong ID (or too short to carry one) is
    // skipped and the client keeps reading within the same attempt.
    it("skips stray datagrams and takes the real reply", async () => {
        const srv = await serving((_n, query, reply) => {
            const good = answer_a(query);
            reply(with_mismatched_id(good));
            reply(new Uint8Array([0x01]));
            reply(good);
        });
        await retry_client(1, srv.addr).query("example.com.", TYPE_A);
    });

    // A stray datagram does not restart the attempt's deadline. Strays
    // at 0, 100 and 200ms answer the first transmission; the second is
    // answered at once. The retransmission goes out at 250ms; a wait
    // that restarted on each stray would send it at 450ms. A client that
    // failed on the first stray does not succeed at all.
    it("does not restart the attempt's deadline for a stray datagram", async () => {
        const srv = await serving((n, query, reply) => {
            if (n !== 1) {
                reply(answer_a(query));
                return;
            }
            const stray = with_mismatched_id(answer_a(query));
            reply(stray);
            setTimeout(() => reply(stray), 100);
            setTimeout(() => reply(stray), 200);
        });
        const start = Date.now();
        await retry_client(2, srv.addr).query("example.com.", TYPE_A);
        expect(Date.now() - start).toBeLessThan(ATTEMPT_TIMEOUT_MS + 150);
        expect(srv.count()).toBe(2);
    });

    // When nothing but stray datagrams arrive, the timeout error still
    // says an ID mismatch was seen.
    it("reports an ID mismatch when only stray datagrams arrive", async () => {
        const srv = await serving((_n, query, reply) => reply(with_mismatched_id(answer_a(query))));
        const err = await failure(retry_client(2, srv.addr).query("example.com.", TYPE_A));
        const no_reply = err.cause as AuthUDPNoReplyError;
        expect(no_reply).toBeInstanceOf(AuthUDPNoReplyError);
        expect(no_reply.stray).toHaveLength(1);
        expect(no_reply.stray[0]).toBeInstanceOf(AuthIDMismatchError);
        expect(srv.count()).toBe(2);
    });

    it("keeps the ID mismatch when a short datagram came after it", async () => {
        const srv = await serving((_n, query, reply) => {
            reply(with_mismatched_id(answer_a(query)));
            reply(new Uint8Array([0x01]));
        });
        const err = await failure(retry_client(1, srv.addr).query("example.com.", TYPE_A));
        const stray = (err.cause as AuthUDPNoReplyError).stray;
        expect(stray[0]).toBeInstanceOf(AuthIDMismatchError);
        expect(stray[1]).toBeInstanceOf(AuthResponseTooShortError);
        expect(err.message).toContain('transaction ID mismatch');
    });
});

describe("AuthClient TCP retry after truncation (UP-022)", () => {
    // A signal that fires during the TCP retry is reported with its reason.
    it("honours the signal's deadline during the TCP retry", async () => {
        const addr = await start_truncating_udp_and_silent_tcp();
        const c = new AuthClient({ servers: [addr], timeout_ms: 1000 });
        const err = await failure(c.query("example.com.", TYPE_A, { signal: AbortSignal.timeout(200) }));
        expect_aborted_by_timeout(err);
    });

    it("does not try TCP after UDP timeouts", async () => {
        const srv = await dropping(1000);
        const err = await failure(retry_client(1, srv.addr).query("example.com.", TYPE_A));
        expect(err.cause).toBeInstanceOf(AuthUDPNoReplyError);
        expect(err.cause).not.toBeInstanceOf(AuthTransportError);
    });
});

// closed_udp_port binds a loopback UDP port, closes it, and returns
// its address: a datagram sent there draws ICMP port unreachable.
function closed_udp_port(): Promise<string> {
    return new Promise((resolve, reject) => {
        const socket = dgram.createSocket('udp4');
        socket.once('error', reject);
        socket.bind(0, '127.0.0.1', () => {
            const a = socket.address();
            socket.close(() => resolve(`${a.address}:${a.port}`));
        });
    });
}

// start_truncating_udp_and_silent_tcp answers UDP with TC set and, on
// the same port, accepts TCP connections without ever answering.
function start_truncating_udp_and_silent_tcp(): Promise<string> {
    return new Promise((resolve, reject) => {
        const conns: net.Socket[] = [];
        const tcp = net.createServer((conn) => {
            conns.push(conn);
            conn.on('error', () => { /* ignore */ });
        });
        tcp.once('error', reject);
        tcp.listen(0, '127.0.0.1', () => {
            const a = tcp.address() as net.AddressInfo;
            const udp = dgram.createSocket('udp4');
            udp.once('error', reject);
            udp.on('message', (msg, rinfo) => {
                const resp = build_response_to(new Uint8Array(msg), "example.com.", TYPE_A, 300, new Uint8Array(0), true);
                udp.send(resp, rinfo.port, rinfo.address);
            });
            udp.bind(a.port, '127.0.0.1', () => {
                open.push({
                    close: () => {
                        try { udp.close(); } catch { /* ignore */ }
                        for (const conn of conns) conn.destroy();
                        tcp.close();
                    },
                });
                resolve(`${a.address}:${a.port}`);
            });
        });
    });
}
