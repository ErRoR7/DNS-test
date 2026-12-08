export const QTYPE: Record<"A" | "CNAME" | "TXT" | "AAAA", number> = { A: 1, CNAME: 5, TXT: 16, AAAA: 28 };

export interface DnsAnswer {
  rcode: number;
  /** Authenticated Data (AD) flag from DNS header (RFC 4035). */
  ad?: boolean;
  ips: string[];
  cnames: string[];
  txts?: string[];
  ede: number[];
  /** EDNS NSID (RFC 5001) self-identification, when the resolver answered it. */
  nsid: string | null;
}

/**
 * Encodes a DNS query packet in wire format (RFC 1035 + RFC 6891 EDNS0 OPT
 * with DO=1, CD=0, optional RFC 5001 NSID option, and RFC 8484 ID=0).
 */
export function encodeQuery(name: string, qtype: number, opts?: { nsid?: boolean }): Uint8Array {
  const clean = name.trim().replace(/\.$/, "").toLowerCase();
  const labels = clean.split(".").filter(Boolean);
  for (const l of labels) {
    if (l.length > 63) throw new Error(`DNS label exceeds 63 bytes: ${l}`);
    for (let i = 0; i < l.length; i++) {
      if (l.charCodeAt(i) > 0x7f) throw new Error(`Non-ASCII byte in DNS label: ${l}`);
    }
  }

  const optRdlen = opts?.nsid ? 4 : 0;
  let len = 12 + 1 + 4 + 11 + optRdlen;
  for (const l of labels) len += 1 + l.length;
  const buf = new Uint8Array(len);
  const dv = new DataView(buf.buffer);
  dv.setUint16(0, 0); // RFC 8484 §4.1 recommends ID = 0
  dv.setUint16(2, 0x0120); // RD=1, AD=1 (request AD bit), CD=0
  dv.setUint16(4, 1); // QDCOUNT
  dv.setUint16(10, 1); // ARCOUNT (OPT)

  let off = 12;
  for (const l of labels) {
    buf[off++] = l.length;
    for (let i = 0; i < l.length; i++) buf[off++] = l.charCodeAt(i);
  }
  buf[off++] = 0;
  dv.setUint16(off, qtype);
  dv.setUint16(off + 2, 1); // IN
  off += 4;

  // OPT pseudo-record: root name, type 41, UDP size 1232, DO=1
  buf[off++] = 0;
  dv.setUint16(off, 41);
  dv.setUint16(off + 2, 1232);
  dv.setUint32(off + 4, 0x00008000);
  dv.setUint16(off + 8, optRdlen);
  if (opts?.nsid) {
    dv.setUint16(off + 10, 3); // OPTION-CODE: NSID
    dv.setUint16(off + 12, 0); // OPTION-LENGTH: 0
  }
  return buf;
}

export function decodeNsid(buf: Uint8Array, start: number, len: number): string | null {
  if (len <= 0 || start + len > buf.length) return null;
  let printable = true;
  let s = "";
  for (let i = 0; i < len; i++) {
    const b = buf[start + i] ?? 0;
    if (b < 0x20 || b > 0x7e) {
      printable = false;
      break;
    }
    s += String.fromCharCode(b);
  }
  if (printable && s.trim().length > 0) return s.trim().slice(0, 120);
  let hex = "";
  for (let i = 0; i < len; i++) hex += (buf[start + i] ?? 0).toString(16).padStart(2, "0");
  return hex ? `0x${hex.slice(0, 116)}` : null;
}

export function skipName(buf: Uint8Array, off: number): number {
  for (let guard = 0; guard < 128; guard++) {
    if (off >= buf.length) throw new Error("truncated DNS name");
    const l = buf[off]!;
    if (l === 0) return off + 1;
    if ((l & 0xc0) === 0xc0) {
      if (off + 2 > buf.length) throw new Error("truncated DNS pointer");
      return off + 2;
    }
    if ((l & 0xc0) !== 0) throw new Error("invalid DNS label type");
    off += 1 + l;
    if (off > buf.length) throw new Error("DNS label exceeds buffer");
  }
  throw new Error("DNS name exceeded label limit");
}

export function decodeName(buf: Uint8Array, off: number): string {
  const parts: string[] = [];
  const visited = new Set<number>();
  let cur = off;
  for (let guard = 0; guard < 128; guard++) {
    if (cur >= buf.length) throw new Error("truncated DNS name");
    const l = buf[cur]!;
    if (l === 0) break;
    if ((l & 0xc0) === 0xc0) {
      if (cur + 2 > buf.length) throw new Error("truncated DNS pointer");
      const ptr = ((l & 0x3f) << 8) | buf[cur + 1]!;
      if (ptr >= buf.length || visited.has(ptr)) throw new Error("invalid or cyclic DNS pointer");
      visited.add(ptr);
      cur = ptr;
      continue;
    }
    if ((l & 0xc0) !== 0) throw new Error("invalid DNS label type");
    if (cur + 1 + l > buf.length) throw new Error("truncated DNS label");
    let s = "";
    for (let i = 0; i < l; i++) s += String.fromCharCode(buf[cur + 1 + i]!);
    parts.push(s.toLowerCase());
    cur += 1 + l;
  }
  return parts.join(".");
}

function decodeTxt(buf: Uint8Array, start: number, len: number): string {
  const decoder = new TextDecoder();
  const parts: string[] = [];
  let p = start;
  const end = start + len;
  while (p < end) {
    const slen = buf[p++] ?? 0;
    if (p + slen > end) break;
    parts.push(decoder.decode(buf.subarray(p, p + slen)));
    p += slen;
  }
  return parts.join("");
}

/**
 * Parses a DNS wire-format response, including AD flag, RFC 6891 extended RCODE,
 * TXT records, RFC 8914 Extended DNS Errors (code 15), and RFC 5001 NSID (code 3).
 */
export function parseResponse(buf: Uint8Array): DnsAnswer {
  if (buf.length < 12) throw new Error("short DNS response");
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const flags = dv.getUint16(2);
  const ad = (flags & 0x0020) !== 0;
  let rcode = flags & 0x000f;
  const qd = dv.getUint16(4);
  const an = dv.getUint16(6);
  const ns = dv.getUint16(8);
  const ar = dv.getUint16(10);

  let off = 12;
  for (let i = 0; i < qd; i++) {
    off = skipName(buf, off);
    if (off + 4 > buf.length) throw new Error("truncated DNS question");
    off += 4;
  }

  const ips: string[] = [];
  const cnames: string[] = [];
  const txts: string[] = [];
  const ede: number[] = [];
  let nsid: string | null = null;
  const total = an + ns + ar;

  for (let i = 0; i < total; i++) {
    off = skipName(buf, off);
    if (off + 10 > buf.length) break;
    const type = dv.getUint16(off);
    const ttl = dv.getUint32(off + 4);
    const rdlen = dv.getUint16(off + 8);
    const rdata = off + 10;
    if (rdata + rdlen > buf.length) break;

    if (i < an) {
      if (type === 1 && rdlen === 4) {
        ips.push(`${buf[rdata]}.${buf[rdata + 1]}.${buf[rdata + 2]}.${buf[rdata + 3]}`);
      } else if (type === 28 && rdlen === 16) {
        const groups: string[] = [];
        for (let g = 0; g < 8; g++) groups.push(dv.getUint16(rdata + g * 2).toString(16));
        ips.push(groups.join(":"));
      } else if (type === 5) {
        cnames.push(decodeName(buf, rdata));
      } else if (type === 16) {
        txts.push(decodeTxt(buf, rdata, rdlen));
      }
    }

    if (type === 41) {
      const extRcode = (ttl >>> 24) & 0xff;
      if (extRcode > 0) {
        rcode = (extRcode << 4) | (rcode & 0x0f);
      }
      let p = rdata;
      const end = rdata + rdlen;
      while (p + 4 <= end) {
        const code = dv.getUint16(p);
        const olen = dv.getUint16(p + 2);
        if (p + 4 + olen > end) break;
        if (code === 15 && olen >= 2) ede.push(dv.getUint16(p + 4));
        if (code === 3 && nsid === null) nsid = decodeNsid(buf, p + 4, olen);
        p += 4 + olen;
      }
    }
    off = rdata + rdlen;
  }

  return { rcode, ad, ips, cnames, txts, ede, nsid };
}

export function base64UrlEncode(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]!);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function parseIpv6HexGroups(raw: string): number[] | null {
  const s = raw.split("%")[0]!.toLowerCase();
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const parseSide = (part: string): number[] | null => {
    if (!part) return [];
    const tokens = part.split(":");
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i]!;
      if (tok.includes(".")) {
        if (i !== tokens.length - 1) return null;
        const octs = tok.split(".").map((n) => Number(n));
        if (octs.length !== 4 || octs.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
        out.push((octs[0]! << 8) | octs[1]!, (octs[2]! << 8) | octs[3]!);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
        out.push(parseInt(tok, 16));
      }
    }
    return out;
  };
  const left = parseSide(halves[0]!);
  if (!left) return null;
  if (halves.length === 1) return left.length === 8 ? left : null;
  const right = parseSide(halves[1]!);
  if (!right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...Array<number>(missing).fill(0), ...right];
}

export function isSinkhole(ip: string): boolean {
  const clean = ip.trim().toLowerCase();
  if (clean === "0.0.0.0" || clean === "127.0.0.1") return true;
  if (clean.startsWith("146.112.61.")) return true; // OpenDNS guide range
  if (clean.includes(":")) {
    const g = parseIpv6HexGroups(clean);
    if (!g) return false;
    const zeroPrefix = (n: number) => g.slice(0, n).every((v) => v === 0);
    if (zeroPrefix(7) && (g[7] === 0 || g[7] === 1)) return true;
    if (zeroPrefix(5) && g[5] === 0xffff) {
      const a = (g[6]! >> 8) & 0xff;
      const b = g[6]! & 0xff;
      const c = (g[7]! >> 8) & 0xff;
      const d = g[7]! & 0xff;
      if ((a === 0 && b === 0 && c === 0 && d === 0) || (a === 127 && b === 0 && c === 0 && d === 1)) {
        return true;
      }
    }
  }
  return false;
}

export function hasRealA(ans: DnsAnswer): boolean {
  return ans.rcode === 0 && ans.ips.some((ip) => !isSinkhole(ip));
}
