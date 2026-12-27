// Fixtures for the specs on what one validation computes at most
// (nsec3_hash_limit, sig_check_limit).

import * as signer from '../../../src/dnssec/signer';
import { CutDiscovery } from '../../../src/verifier/cut';
import { Verifier } from '../../../src/verifier/verifier';
import { ResourceRecord } from '../../../src/zone/dns_zone';
import { Hierarchy, buildHierarchy, expiration, inception, leafText, newAuthority, now, readZone } from './helpers';
import { Edit, Edited, Edits } from './record_helpers';

export const prepending = (extra: ResourceRecord[]): Edit => (records) => [...extra, ...records];
export const appending = (extra: ResourceRecord[]): Edit => (records) => [...records, ...extra];

// The leaf zone of dnsdata-go, which has two names more: which NSEC or
// NSEC3 covers a name depends on all of them, and so do the counts.
const goLeafText = `${leafText}toroot CNAME .\ndn DNAME .\n`;

// build_go_hierarchy is buildHierarchy with that leaf zone and the records
// of extra in it.
export function build_go_hierarchy(nsec3?: signer.NSEC3Options, extra = ''): Hierarchy {
    const h = buildHierarchy(nsec3);
    const leaf = signer.sign_zone(readZone(goLeafText + extra), 'example.test.', h.leafKeys, { inception, expiration, nsec3 });
    return { ...h, leaf };
}

export function limit_verifier(h: Hierarchy, edits: Edits, cutDiscovery: CutDiscovery): Verifier {
    return new Verifier({
        resolver: new Edited(newAuthority(h, h.leaf), edits),
        trustAnchors: signer.root_anchors(h.rootKSK), now: () => now, zoneHandlers: true, cutDiscovery,
    });
}
