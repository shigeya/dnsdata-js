// Shared fixtures for the AuthClient specs: a response builder and a
// loopback UDP server that counts datagrams. Not a spec itself
// (jest only runs *.spec.ts).

import * as dgram from 'dgram';
import { domain_name2wire } from '../../../src/wire/dns_wire';

export const TYPE_A = 1;
const CLASS_IN = 1;

// build_response_to constructs a DNS response that copies the
// transaction ID from `query` so the auth client accepts it. Carries
// one answer RR (or none when the TC flag is set).
export function build_response_to(
    query: Uint8Array,
    name: string,
    rrtype: number,
    ttl: number,
    rdata: Uint8Array,
    tc: boolean,
): Uint8Array {
    if (query.length < 12) throw new Error("query too short");
    const query_id = (query[0] << 8) | query[1];
    const qname = domain_name2wire(name);

    // Header: id, flags=0x8180 (QR|RD|RA, RCODE=0) [+ TC if requested],
    // QDCOUNT=1, ANCOUNT=(tc?0:1), NSCOUNT=0, ARCOUNT=0.
    const flags = tc ? 0x8180 | 0x0200 : 0x8180;
    const an_count = tc ? 0 : 1;

    const question_len = qname.length + 4;
    const answer_len = tc ? 0 : qname.length + 10 + rdata.length;
    const total = 12 + question_len + answer_len;

    const out = new Uint8Array(total);
    const view = new DataView(out.buffer);
    let p = 0;
    view.setUint16(p, query_id);  p += 2;
    view.setUint16(p, flags);     p += 2;
    view.setUint16(p, 1);         p += 2; // QDCOUNT
    view.setUint16(p, an_count);  p += 2;
    view.setUint16(p, 0);         p += 2;
    view.setUint16(p, 0);         p += 2;

    out.set(qname, p);            p += qname.length;
    view.setUint16(p, rrtype);    p += 2;
    view.setUint16(p, CLASS_IN);  p += 2;

    if (!tc) {
        out.set(qname, p);              p += qname.length;
        view.setUint16(p, rrtype);      p += 2;
        view.setUint16(p, CLASS_IN);    p += 2;
        view.setUint32(p, ttl);         p += 4;
        view.setUint16(p, rdata.length); p += 2;
        out.set(rdata, p);              p += rdata.length;
    }

    return out;
}

// answer_a is the A-record reply to `query` the counting servers send.
export function answer_a(query: Uint8Array): Uint8Array {
    return build_response_to(query, "example.com.", TYPE_A, 300, new Uint8Array([192, 0, 2, 1]), false);
}

export interface CountingUdpServer {
    addr: string;
    // Datagrams received so far.
    count(): number;
    // Transaction IDs of the datagrams received so far, in order.
    ids(): number[];
    close(): void;
}

// UdpHandler gets the 1-based index of the datagram, the query, and a
// function that sends a reply to its source.
export type UdpHandler = (n: number, query: Uint8Array, reply: (resp: Uint8Array) => void) => void;

// start_counting_udp_server runs handler for each datagram received on
// a loopback port and records the transaction IDs.
export function start_counting_udp_server(handler: UdpHandler): Promise<CountingUdpServer> {
    return new Promise((resolve, reject) => {
        const socket = dgram.createSocket('udp4');
        const ids: number[] = [];
        socket.once('error', (err) => reject(err));
        socket.on('message', (msg, rinfo) => {
            const query = new Uint8Array(msg);
            if (query.length >= 2) ids.push((query[0] << 8) | query[1]);
            // A delayed reply may come after the spec closed the server.
            const reply = (resp: Uint8Array) => {
                try { socket.send(resp, rinfo.port, rinfo.address); } catch { /* closed */ }
            };
            handler(ids.length, query, reply);
        });
        socket.once('listening', () => {
            const a = socket.address();
            resolve({
                addr: `${a.address}:${a.port}`,
                count: () => ids.length,
                ids: () => [...ids],
                close: () => { try { socket.close(); } catch { /* ignore */ } },
            });
        });
        socket.bind(0, '127.0.0.1');
    });
}

// start_dropping_udp_server drops the first k datagrams and answers
// the rest with an A record.
export function start_dropping_udp_server(k: number): Promise<CountingUdpServer> {
    return start_counting_udp_server((n, query, reply) => {
        if (n > k) reply(answer_a(query));
    });
}
