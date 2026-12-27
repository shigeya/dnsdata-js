// Wire format buffer builder utility

const INITIAL_OCTETS = 64;

export class WireBuilder {
    private buf = new Uint8Array(INITIAL_OCTETS); // its first `used` octets
    private used = 0;

    get length(): number {
        return this.used;
    }

    append_uint8(v: number): void {
        const at = this.reserve(1);
        this.buf[at] = v;
    }

    append_uint16(v: number): void {
        const at = this.reserve(2);
        this.buf[at] = v >> 8;
        this.buf[at + 1] = v;
    }

    append_uint32(v: number): void {
        const at = this.reserve(4);
        this.buf[at] = v >> 24;
        this.buf[at + 1] = v >> 16;
        this.buf[at + 2] = v >> 8;
        this.buf[at + 3] = v;
    }

    append_bytes(v: Uint8Array): void {
        const at = this.reserve(v.length);
        this.buf.set(v, at);
    }

    build(): Uint8Array {
        return this.buf.slice(0, this.used);
    }

    // reserve makes room for n more octets and returns where they start.
    private reserve(n: number): number {
        const at = this.used;
        this.used += n;
        if (this.used > this.buf.length) {
            const grown = new Uint8Array(Math.max(this.used, 2 * this.buf.length));
            grown.set(this.buf);
            this.buf = grown;
        }
        return at;
    }
}

export function compare_uint8arrays(a: Uint8Array, b: Uint8Array): number {
    const len = Math.min(a.length, b.length);
    for (let i = 0; i < len; i++) {
        if (a[i] !== b[i]) return a[i] - b[i];
    }
    return a.length - b.length;
}
