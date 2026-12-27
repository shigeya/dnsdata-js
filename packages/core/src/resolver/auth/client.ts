// Plain DNS over UDP / TCP client for use against authoritative name
// servers, recursive resolvers, or a local stub. Mirrors the
// dnsdata-go `resolver/auth` package (UP-003 / shigeya/dnsdata-js#7).
//
// Transport behaviour:
//   - Queries are built with build_query / build_query_with_id from
//     wire/dns_wire (shared EDNS(0) / DO-bit shape with DoH).
//   - UDP is tried first. The query is sent up to `udp_attempts` times
//     on one socket with the same ID, waiting `timeout_ms` after each
//     transmission; a late reply to an earlier transmission is
//     accepted, and datagrams that are too short or carry another ID
//     are skipped (UP-022). The caller's AbortSignal bounds the whole
//     query.
//   - If the response has the TC (truncation) flag set, the same query
//     is replayed on TCP per RFC 1035 §4.2.1. A TCP response with the
//     flag is a failure of that server (AuthTruncatedError). TCP is not
//     tried after UDP timeouts.
//   - TCP frames are prefixed with a 2-byte big-endian length per
//     RFC 1035 §4.2.2 (../stream.ts, shared with the DoT client).
//   - Per DESIGN.md MUST 9 (carried over from dnsdata-go), the caller
//     supplies the server list. Nothing is read from /etc/resolv.conf,
//     no filesystem touches.
//
// Multi-server failover is identical in shape to dnsdata-go's
// resolver/doh: the configured servers are tried in order; the first
// one that returns a usable response wins.
//
// Node-specific dgram / net socket wrappers (NodeDialer,
// NodeUdpConnection) live in this file by design: REFACTOR_PLAN.md §3
// P7 calls out that Go has no equivalent so keeping them as a separate
// file would not yield a 1:1 mapping. The TCP reader is the shared
// SocketStream of ../stream.ts, which the DoT client also uses.

import * as dgram from 'dgram';
import * as net from 'net';
import { build_query_with_options, random_query_id, QueryOptions } from '../../wire/dns_wire';
import { normalize_host_port, parse_host_port } from '../addr';
import { is_truncated } from '../message';
import { SocketStream, StreamErrors, exchange } from '../stream';
import {
    AuthAbortedError,
    AuthAllServersFailedError,
    AuthIDMismatchError,
    AuthNoServersError,
    AuthResolverError,
    AuthResponseTooShortError,
    AuthTimeoutError,
    AuthTransportError,
    AuthTruncatedError,
    AuthUDPNoReplyError,
    AuthUDPTruncatedError,
    error_message,
} from './errors';

// DNS over UDP / TCP port (RFC 1035 §4.2).
const AUTH_DEFAULT_PORT = 53;

//////////////////////////////////////////////////////////////////// Dialer

// UdpConnection is the abstract UDP channel to one server. The auth
// client opens it, sends the same query up to `udp_attempts` times and
// calls recv() until a reply carrying the query's ID arrives, then
// closes it. recv() resolves with the next datagram not yet returned,
// or rejects with AuthTimeoutError after `timeout_ms` (default: the
// dial timeout). Implementations MUST keep the socket open after a
// recv() timeout, MUST keep datagrams that arrive while no recv() is
// pending, and MUST reject pending operations on close() / signal
// abort. One recv() at a time.
export interface UdpConnection {
    send(data: Uint8Array): Promise<void>;
    recv(timeout_ms?: number): Promise<Uint8Array>;
    close(): void;
}

// TcpConnection is the abstract TCP byte stream. recv_exact reads
// exactly n bytes, rejecting if the stream ends first.
export interface TcpConnection {
    send(data: Uint8Array): Promise<void>;
    recv_exact(n: number): Promise<Uint8Array>;
    close(): void;
}

// DialOptions carries the per-attempt timeout and optional abort
// signal supplied by the caller.
export interface DialOptions {
    timeout_ms: number;
    signal?: AbortSignal;
}

// Dialer abstracts transport construction so tests can swap in fake
// network sockets. Implementations should honour both the timeout
// (single-attempt budget) and the signal (caller-cancellation).
export interface Dialer {
    dial_udp(addr: string, opts: DialOptions): Promise<UdpConnection>;
    dial_tcp(addr: string, opts: DialOptions): Promise<TcpConnection>;
}

//////////////////////////////////////////////////////////////////// NodeDialer

// NodeDialer is the production [Dialer] backed by Node.js's `dgram`
// and `net` modules. Constructed by [AuthClient] when no dialer is
// supplied; not exported because callers should use the public
// AuthClient API.
class NodeDialer implements Dialer {
    // The socket is connected, so the kernel drops datagrams from other
    // sources and an ICMP port unreachable surfaces as an error instead
    // of a timeout (as dnsdata-go's connected UDP socket).
    async dial_udp(addr: string, opts: DialOptions): Promise<UdpConnection> {
        const { host, port } = parse_addr(addr);
        if (opts.signal?.aborted) throw new AuthAbortedError(opts.signal.reason);
        const family = is_ipv6(host) ? 'udp6' : 'udp4';
        const socket = dgram.createSocket(family);
        await new Promise<void>((resolve, reject) => {
            const on_error = (err: Error) => {
                close_quietly(socket);
                reject(new AuthTransportError(`udp dial ${addr}`, err));
            };
            socket.once('error', on_error);
            try {
                socket.connect(port, host, () => {
                    socket.removeListener('error', on_error);
                    resolve();
                });
            } catch (err) {
                // Bad port or host family: connect throws synchronously.
                socket.removeListener('error', on_error);
                on_error(err instanceof Error ? err : new Error(String(err)));
            }
        });
        return new NodeUdpConnection(socket, addr, opts);
    }

    async dial_tcp(addr: string, opts: DialOptions): Promise<TcpConnection> {
        const { host, port } = parse_addr(addr);
        return new Promise((resolve, reject) => {
            const socket = net.createConnection({ host, port });
            const timer = setTimeout(() => {
                socket.destroy();
                reject(new AuthTimeoutError('tcp dial', addr, opts.timeout_ms));
            }, opts.timeout_ms);
            const on_abort = () => {
                clearTimeout(timer);
                socket.destroy();
                reject(new AuthAbortedError());
            };
            if (opts.signal) {
                if (opts.signal.aborted) {
                    clearTimeout(timer);
                    socket.destroy();
                    reject(new AuthAbortedError());
                    return;
                }
                opts.signal.addEventListener('abort', on_abort, { once: true });
            }
            socket.once('connect', () => {
                clearTimeout(timer);
                if (opts.signal) opts.signal.removeEventListener('abort', on_abort);
                resolve(new SocketStream(socket, addr, opts, TCP_ERRORS));
            });
            socket.once('error', (err: Error) => {
                clearTimeout(timer);
                if (opts.signal) opts.signal.removeEventListener('abort', on_abort);
                reject(new AuthTransportError(`tcp dial ${addr}`, err));
            });
        });
    }
}

// Datagrams kept while no recv() is pending. Past this, further ones
// are dropped: a flood of strays cannot grow the queue without bound.
const UDP_MAX_QUEUED_DATAGRAMS = 64;

interface PendingRecv {
    resolve: (data: Uint8Array) => void;
    reject: (err: Error) => void;
    timer: ReturnType<typeof setTimeout>;
}

// NodeUdpConnection listens on its connected socket for its whole life,
// so a datagram that arrives between two recv() calls (a late reply,
// or the real reply right after a stray) is queued rather than lost.
// The first socket error or the signal's abort fails the connection:
// pending and later operations reject with it.
class NodeUdpConnection implements UdpConnection {
    private readonly socket: dgram.Socket;
    private readonly addr: string;
    private readonly timeout_ms: number;
    private readonly signal?: AbortSignal;
    private readonly on_abort: () => void;
    private readonly queue: Uint8Array[] = [];
    private pending: PendingRecv | null = null;
    private failure: Error | null = null;
    private closed = false;

    constructor(socket: dgram.Socket, addr: string, opts: DialOptions) {
        this.socket = socket;
        this.addr = addr;
        this.timeout_ms = opts.timeout_ms;
        this.signal = opts.signal;
        // Copy out of Buffer's pooled allocation.
        socket.on('message', (data: Buffer) => this.deliver(new Uint8Array(data)));
        socket.on('error', (err: Error) => this.fail(new AuthTransportError(`udp read ${addr}`, err)));
        this.on_abort = () => {
            this.fail(new AuthAbortedError(this.signal?.reason));
            this.close();
        };
        if (this.signal?.aborted) {
            this.on_abort();
        } else {
            this.signal?.addEventListener('abort', this.on_abort, { once: true });
        }
    }

    send(data: Uint8Array): Promise<void> {
        if (this.failure) return Promise.reject(this.failure);
        return new Promise((resolve, reject) => {
            this.socket.send(data, (err) => {
                if (err) {
                    reject(new AuthTransportError(`udp write ${this.addr}`, err));
                    return;
                }
                resolve();
            });
        });
    }

    recv(timeout_ms: number = this.timeout_ms): Promise<Uint8Array> {
        const queued = this.queue.shift();
        if (queued !== undefined) return Promise.resolve(queued);
        if (this.failure) return Promise.reject(this.failure);
        return new Promise((resolve, reject) => {
            const timer = setTimeout(() => {
                this.pending = null;
                reject(new AuthTimeoutError('udp read', this.addr, timeout_ms));
            }, timeout_ms);
            this.pending = { resolve, reject, timer };
        });
    }

    close(): void {
        if (this.closed) return;
        this.closed = true;
        this.signal?.removeEventListener('abort', this.on_abort);
        this.fail(new AuthTransportError(`udp ${this.addr}`, 'connection closed'));
        close_quietly(this.socket);
    }

    private take_pending(): PendingRecv | null {
        const p = this.pending;
        if (p) clearTimeout(p.timer);
        this.pending = null;
        return p;
    }

    private deliver(data: Uint8Array): void {
        const p = this.take_pending();
        if (p) {
            p.resolve(data);
            return;
        }
        if (this.queue.length < UDP_MAX_QUEUED_DATAGRAMS) this.queue.push(data);
    }

    private fail(err: Error): void {
        if (this.failure) return;
        this.failure = err;
        this.take_pending()?.reject(err);
    }
}

function close_quietly(socket: dgram.Socket): void {
    try {
        socket.close();
    } catch {
        // dgram already closed — ignore.
    }
}

// TCP_ERRORS makes the shared SocketStream raise this client's errors,
// with the messages it always had ("tcp read <addr>", ...).
const TCP_ERRORS: StreamErrors = {
    transport: (message, cause) => new AuthTransportError(`tcp ${message}`, cause),
    timeout: (operation, addr, timeout_ms) => new AuthTimeoutError(`tcp ${operation}`, addr, timeout_ms),
    aborted: () => new AuthAbortedError(),
};

//////////////////////////////////////////////////////////////////// Client

// Default wait for one transport attempt: one UDP transmission and its
// reply, or one TCP exchange (UP-022; was 5000 for the whole server).
// Matches dnsdata-go `auth.DefaultTimeout`.
export const AUTH_DEFAULT_TIMEOUT_MS = 2000;

// Default number of UDP transmissions per server, so a server is given
// up after AUTH_DEFAULT_UDP_ATTEMPTS × AUTH_DEFAULT_TIMEOUT_MS (6s).
// Matches dnsdata-go `auth.DefaultUDPAttempts`.
export const AUTH_DEFAULT_UDP_ATTEMPTS = 3;

// Default UDP receive buffer, also the EDNS payload size advertised
// by build_query.
export const AUTH_DEFAULT_UDP_BUFFER_SIZE = 4096;

// RFC 1035 minimum DNS UDP message size — any caller-supplied smaller
// value is clamped up to this.
export const AUTH_MIN_UDP_BUFFER_SIZE = 512;

export interface AuthClientOptions {
    // List of `ip:port` (or bare `ip`) strings to try in order.
    // Bare addresses get :53 appended by normalize_addr.
    servers?: readonly string[];

    // Wait for one transport attempt in milliseconds (one UDP
    // transmission and its reply, or one TCP exchange), as `timeout`
    // in resolv.conf. Default 2000. The query's signal bounds the
    // whole query and cuts an attempt short.
    timeout_ms?: number;

    // UDP transmissions per server before moving to the next one, as
    // `attempts` in resolv.conf. Default 3; values below 1 (or not a
    // finite number) mean 1. Mirrors dnsdata-go `auth.WithUDPAttempts`.
    udp_attempts?: number;

    // UDP receive buffer. Values below 512 are clamped up to 512.
    udp_buffer_size?: number;

    // Dialer for tests; defaults to the Node.js dgram/net-backed
    // implementation.
    dialer?: Dialer;

    // Sets the CD bit on every query (RFC 4035 §3.2.2), so a validating
    // server returns data it would reject as bogus instead of SERVFAIL.
    // Default false. Mirrors dnsdata-go `auth.WithCheckingDisabled`.
    checking_disabled?: boolean;
}

export interface AuthQueryOptions {
    // Caller-supplied cancellation. Honoured for both UDP and TCP
    // attempts; surfaces as AuthAbortedError.
    signal?: AbortSignal;
}

// AuthClient speaks plain DNS over UDP / TCP. Construct with options;
// all fields are immutable after construction so concurrent calls
// against a single client are safe.
//
// Ports the dnsdata-go `auth.Client` type (UP-003).
//
// The `resolve` method that lifts a wire response into
// ResourceRecord[] is installed via TypeScript declaration merging
// from ./resolve — importing the auth/index.ts barrel (or
// resolver_auth.ts back-compat shim) guarantees the method exists.
export class AuthClient {
    private readonly _servers: readonly string[];
    private readonly _timeout_ms: number;
    private readonly _udp_attempts: number;
    private readonly _udp_buffer_size: number;
    private readonly _dialer: Dialer;
    private readonly _query_opts: QueryOptions;

    public constructor(opts: AuthClientOptions = {}) {
        this._query_opts = { checking_disabled: opts.checking_disabled ?? false };
        const raw_servers = opts.servers ?? [];
        this._servers = raw_servers.map(normalize_addr);
        this._timeout_ms = opts.timeout_ms ?? AUTH_DEFAULT_TIMEOUT_MS;
        this._udp_attempts = clamp_attempts(opts.udp_attempts ?? AUTH_DEFAULT_UDP_ATTEMPTS);
        const buf = opts.udp_buffer_size ?? AUTH_DEFAULT_UDP_BUFFER_SIZE;
        this._udp_buffer_size = buf < AUTH_MIN_UDP_BUFFER_SIZE ? AUTH_MIN_UDP_BUFFER_SIZE : buf;
        this._dialer = opts.dialer ?? new NodeDialer();
    }

    // Fresh copy of the configured server list. Mutation of the
    // returned array does not affect the client.
    public servers(): string[] {
        return [...this._servers];
    }

    // Issue a DNS query for (qname, qtype) and return the raw response
    // message bytes from the first server that succeeds. The caller
    // is responsible for parsing the response (see parse_message).
    //
    // Throws AuthNoServersError if no servers are configured, and
    // AuthAllServersFailedError if every server failed; its `cause` is
    // the first server's error (AuthUDPNoReplyError when no reply came;
    // AuthAbortedError carrying the signal's reason when the signal
    // fired while that server was tried). Once the signal has fired no
    // further server is tried; the first server's error is kept, as
    // dnsdata-go keeps it.
    public async query(qname: string, qtype: number, opts: AuthQueryOptions = {}): Promise<Uint8Array> {
        const id = random_query_id();
        const msg = build_query_with_options(id, qname, qtype, this._query_opts);
        return this.query_raw(id, msg, opts);
    }

    // Send a prebuilt DNS query message and return the response
    // bytes. The caller supplies the transaction ID separately so
    // the client can verify the response is a reply to this query. The
    // response never has the TC flag set: a truncated UDP reply is
    // retried on TCP, and a server whose TCP reply is truncated too has
    // failed (AuthTruncatedError), so the next one is tried.
    public async query_raw(query_id: number, query: Uint8Array, opts: AuthQueryOptions = {}): Promise<Uint8Array> {
        if (this._servers.length === 0) throw new AuthNoServersError();
        const signal = opts.signal;
        let first_err: unknown = null;
        for (const addr of this._servers) {
            if (signal?.aborted) {
                first_err ??= new AuthAbortedError(signal.reason);
                break;
            }
            try {
                return await this._query_one(addr, query_id, query, signal);
            } catch (err) {
                first_err ??= err;
                // Try next server.
            }
        }
        throw new AuthAllServersFailedError(first_err);
    }

    // One server: UDP, then TCP on truncation. Once the signal has
    // fired, the error is AuthAbortedError carrying its reason, also
    // when the abort surfaced as a dial or TCP error.
    private async _query_one(addr: string, query_id: number, query: Uint8Array, signal?: AbortSignal): Promise<Uint8Array> {
        try {
            return await this._query_udp(addr, query_id, query, signal);
        } catch (err) {
            if (!(err instanceof AuthUDPTruncatedError)) throw with_abort_reason(err, signal);
        }
        try {
            return await this._query_tcp(addr, query_id, query, signal);
        } catch (err) {
            throw with_abort_reason(err, signal);
        }
    }

    // Sends the query up to _udp_attempts times on one socket and
    // returns the first reply carrying query_id (UP-022). Throws
    // AuthUDPTruncatedError when that reply has TC set, and
    // AuthUDPNoReplyError when every attempt timed out. Any other
    // error (write, ICMP unreachable, abort) ends the server at once.
    private async _query_udp(addr: string, query_id: number, query: Uint8Array, signal?: AbortSignal): Promise<Uint8Array> {
        const conn = await this._dialer.dial_udp(addr, { timeout_ms: this._timeout_ms, signal });
        try {
            const stray = new StrayDatagrams();
            for (let attempt = 1; attempt <= this._udp_attempts; attempt++) {
                if (signal?.aborted) throw new AuthAbortedError(signal.reason);
                await conn.send(query);
                const resp = await this._udp_attempt(conn, query_id, stray);
                if (resp === null) continue;
                if (is_truncated(resp)) throw new AuthUDPTruncatedError();
                return resp;
            }
            throw new AuthUDPNoReplyError(addr, this._timeout_ms, this._udp_attempts, stray.errors());
        } finally {
            conn.close();
        }
    }

    // Reads until a reply carrying query_id arrives (returned) or the
    // attempt's timeout passes (null). Rejected datagrams are recorded
    // in stray and skipped; the deadline does not restart for them.
    // Datagrams already queued are still read once the deadline has
    // passed (recv waits at least 1ms), so a reply queued behind a
    // stray is not lost.
    private async _udp_attempt(conn: UdpConnection, query_id: number, stray: StrayDatagrams): Promise<Uint8Array | null> {
        const deadline = Date.now() + this._timeout_ms;
        for (;;) {
            const remaining = Math.max(deadline - Date.now(), 1);
            let resp: Uint8Array;
            try {
                resp = await conn.recv(remaining);
            } catch (err) {
                if (err instanceof AuthTimeoutError) return null;
                throw err;
            }
            const rejection = response_rejection(resp, query_id);
            if (rejection === null) return resp;
            stray.record(rejection);
        }
    }

    private async _query_tcp(addr: string, query_id: number, query: Uint8Array, signal?: AbortSignal): Promise<Uint8Array> {
        const conn = await this._dialer.dial_tcp(addr, { timeout_ms: this._timeout_ms, signal });
        try {
            const resp = await exchange(conn, query);
            const rejection = response_rejection(resp, query_id);
            if (rejection !== null) throw rejection;
            if (is_truncated(resp)) throw new AuthTruncatedError(addr);
            return resp;
        } finally {
            conn.close();
        }
    }
}

// StrayDatagrams keeps the last rejection of each kind seen while
// waiting for a UDP reply, so the final error names every kind that
// arrived (ID mismatch first, then too short), as dnsdata-go.
class StrayDatagrams {
    private id_mismatch: AuthIDMismatchError | null = null;
    private too_short: AuthResponseTooShortError | null = null;

    record(err: AuthIDMismatchError | AuthResponseTooShortError): void {
        if (err instanceof AuthIDMismatchError) {
            this.id_mismatch = err;
        } else {
            this.too_short = err;
        }
    }

    errors(): AuthResolverError[] {
        return [this.id_mismatch, this.too_short].filter((e): e is AuthResolverError => e !== null);
    }
}

// clamp_attempts raises n below 1 (or not a finite number) to 1 and
// drops a fraction.
function clamp_attempts(n: number): number {
    return Number.isFinite(n) && n >= 1 ? Math.floor(n) : 1;
}

// with_abort_reason turns err into AuthAbortedError carrying the
// signal's reason once the signal has fired; otherwise returns err.
function with_abort_reason(err: unknown, signal?: AbortSignal): unknown {
    if (!signal?.aborted) return err;
    if (err instanceof AuthAbortedError && err.cause !== undefined) return err;
    return new AuthAbortedError(signal.reason);
}

// response_rejection returns why resp is not a reply to query_id, or
// null when it is.
function response_rejection(resp: Uint8Array, query_id: number): AuthIDMismatchError | AuthResponseTooShortError | null {
    if (resp.length < 12) return new AuthResponseTooShortError(resp.length);
    const resp_id = (resp[0] << 8) | resp[1];
    if (resp_id !== query_id) return new AuthIDMismatchError(resp_id, query_id);
    return null;
}

//////////////////////////////////////////////////////////// NormalizeAddr

// normalize_addr ensures addr has a port suffix, defaulting to 53.
// IPv6 literals must already include brackets when supplied with a
// port (e.g. `[::1]:53`). Bare IPv6 without brackets is wrapped
// automatically: `::1` → `[::1]:53`.
//
// Ports dnsdata-go `auth.NormalizeAddr`.
export function normalize_addr(addr: string): string {
    return normalize_host_port(addr, AUTH_DEFAULT_PORT);
}

// parse_addr splits a normalized address into host + port (../addr.ts),
// as AuthResolverError when it is malformed.
function parse_addr(addr: string): { host: string; port: number } {
    try {
        return parse_host_port(addr);
    } catch (err) {
        throw new AuthResolverError(error_message(err));
    }
}

function is_ipv6(host: string): boolean {
    return host.includes(':');
}
