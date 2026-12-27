// What one validate() call has computed so far, with the limits on how much
// it computes.
// Ports dnsdata-go `verifier/work.go`.

import type { DNSSecZone } from '../dnssec/dnssec_zone';
import { Nsec3Hashes } from './nsec3_hashes';
import type { Evidence, Result } from './result';
import { SigChecker } from './sig_checks';

export class Work {
    readonly hashes = new Nsec3Hashes();
    readonly sigs: SigChecker;
    private readonly evidence = new Set<string>(); // what result.evidence holds

    // new_zone is that of SigChecker: absent outside validate().
    constructor(new_zone?: () => DNSSecZone) {
        this.sigs = new SigChecker(new_zone);
    }

    // next_answer drops what is kept of the answer before. An answer can be
    // as large as a message, and is not looked at again.
    next_answer(): void {
        this.sigs.forget();
        this.hashes.forget();
    }

    // add_evidence appends value to the list under key in the map `kind` of
    // evidence, unless the list already holds it. An evidence list stands
    // for an RRset, which never holds the same record twice (RFC 2181 §5),
    // but the walk sees the same record more than once: each alias hop walks
    // again from the root, and two answers can carry the same NSEC / NSEC3
    // and its RRSIG. UF-011.
    add_evidence(evidence: Evidence, kind: keyof Evidence, key: string, value: string): void {
        const ref = JSON.stringify([kind, key, value]);
        if (this.evidence.has(ref)) return;
        this.evidence.add(ref);
        const into = evidence[kind];
        // A key can be the name of a member of every object, such as
        // constructor or __proto__, which is then not a list held so far.
        if (Object.prototype.hasOwnProperty.call(into, key)) {
            into[key].push(value);
        } else {
            Object.defineProperty(into, key, { value: [value], writable: true, enumerable: true, configurable: true });
        }
    }
}

// The work of each validate() call in progress, keyed by the Result it
// builds, so that it stays out of the Result itself (and its JSON).
const of_result = new WeakMap<Result, Work>();

// start_work starts the work of the validate() call that builds result.
export function start_work(result: Result, new_zone: () => DNSSecZone): void {
    of_result.set(result, new Work(new_zone));
}

// work_of returns the work of the validate() call that builds result, or, for
// a function called outside validate(), one that starts here.
export function work_of(result: Result): Work {
    const started = of_result.get(result);
    if (started) return started;
    const work = new Work();
    of_result.set(result, work);
    return work;
}

// end_work drops the work of result.
export function end_work(result: Result): void {
    of_result.delete(result);
}
