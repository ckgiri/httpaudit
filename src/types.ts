export type Status = "pass" | "warn" | "fail" | "info";

/** "dns" covers DNS and email security (CAA, DNSSEC, SPF, DMARC…). Those checks are reported but don't change the grade. */
export type Category = "transport" | "headers" | "csp" | "cookies" | "cors" | "content" | "tls" | "disclosure" | "dns";

export interface Check {
  id: string;
  category: Category;
  title: string;
  status: Status;
  /** Points added to (negative: taken from) the base score of 100. */
  score: number;
  message: string;
  /** The header value or detail the check looked at. */
  value?: string;
}

export interface Hop {
  url: string;
  status: number;
  location?: string;
}

export interface TlsInfo {
  /** A TLS connection was made. */
  connected: boolean;
  /** The certificate chain is trusted and matches the hostname. */
  authorized: boolean;
  authorizationError?: string;
  protocol?: string;
  issuer?: string;
  validTo?: string;
  daysLeft?: number;
  /** "RSA", "EC" or another key type, and its size in bits. */
  keyType?: string;
  keyBits?: number;
  /** Obsolete protocol versions the server still accepts when a client asks for them (e.g. ["TLSv1", "TLSv1.1"]). */
  legacyProtocols?: string[];
  error?: string;
}

/** DNS and email security records for the scanned host and its registrable domain. Undefined fields couldn't be checked. */
export interface DnsInfo {
  /** The domain the email and DNSSEC checks ran on (e.g. example.com for www.example.com). */
  domain: string;
  /** CAA records (e.g. ['0 issue "letsencrypt.org"']), from the host or the nearest parent that has them. */
  caa?: string[];
  /** The domain's DNS answers are signed and validated (DNSSEC). */
  dnssec?: boolean;
  /** The host has an IPv6 (AAAA) address. */
  ipv6?: boolean;
  /** The domain receives email (has MX records). */
  mx?: boolean;
  /** The SPF record (TXT starting "v=spf1"), if any. */
  spf?: string;
  /** The DMARC record at _dmarc.domain, if any. */
  dmarc?: string;
  /** An MTA-STS record at _mta-sts.domain, if any. */
  mtaSts?: string;
}

export interface Recommendation {
  name: string;
  value: string;
  note?: string;
}

export interface AuditResult {
  url: string;
  finalUrl: string;
  status: number;
  redirects: Hop[];
  /** Redirects from the http:// version of the site, when the scan started on https://. */
  httpRedirects?: Hop[];
  tls?: TlsInfo;
  dns?: DnsInfo;
  headers: Record<string, string>;
  cookies: string[];
  checks: Check[];
  score: number;
  grade: string;
  /** Headers to add or change, in order. */
  recommendations: Recommendation[];
  /** Other fixes that aren't a header (HTTPS redirect, cookie flags). */
  notes: string[];
  error?: string;
}
