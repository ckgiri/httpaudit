export type Status = "pass" | "warn" | "fail" | "info";

export type Category = "transport" | "headers" | "csp" | "cookies" | "cors" | "content" | "tls" | "disclosure";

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
  error?: string;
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
