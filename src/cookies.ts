import type { Check } from "./types.js";

export interface Cookie {
  name: string;
  attributes: Map<string, string>;
}

export function parseSetCookie(header: string): Cookie {
  const [pair = "", ...attrs] = header.split(";");
  const name = pair.split("=")[0]!.trim();
  const attributes = new Map<string, string>();
  for (const a of attrs) {
    const [k = "", ...v] = a.split("=");
    if (k.trim()) attributes.set(k.trim().toLowerCase(), v.join("=").trim());
  }
  return { name, attributes };
}

const list = (names: string[]) => (names.length <= 3 ? names.join(", ") : `${names.slice(0, 3).join(", ")} and ${names.length - 3} more`);

/** Names that usually hold a login or session. Like the MDN Observatory, only these cost points for missing HttpOnly/SameSite. */
const SESSION_LIKE = /sess|sid|auth|token|jwt|login|remember|csrf|xsrf|^connect\.|^__host-|^__secure-/i;
export const isSessionLike = (name: string) => SESSION_LIKE.test(name);

/**
 * Cookie flag problems, each reported once with the cookies it affects.
 * `hsts`: the site sends HSTS, so browsers won't use plain HTTP and a missing Secure flag matters less.
 */
export function analyzeCookies(setCookies: string[], https: boolean, hsts = false): Check[] {
  if (!setCookies.length) return [{ id: "cookies", category: "cookies", title: "Cookies", status: "info", score: 0, message: "No cookies set on this page." }];
  const cookies = setCookies.map(parseSetCookie);
  const out: Check[] = [];
  const missing = (flag: string) => cookies.filter((c) => !c.attributes.has(flag)).map((c) => c.name);

  const insecure = https ? missing("secure") : [];
  if (insecure.length) {
    out.push(
      hsts
        ? { id: "cookies-secure", category: "cookies", title: "Cookie Secure flag", status: "warn", score: -5, message: `Missing Secure: ${list(insecure)}. HSTS keeps browsers on HTTPS, but add Secure anyway.` }
        : { id: "cookies-secure", category: "cookies", title: "Cookie Secure flag", status: "fail", score: -20, message: `Missing Secure, so these can leak over plain HTTP: ${list(insecure)}.` },
    );
  }
  const noHttpOnly = missing("httponly");
  if (noHttpOnly.length) {
    const sessions = noHttpOnly.filter(isSessionLike);
    out.push({
      id: "cookies-httponly",
      category: "cookies",
      title: "Cookie HttpOnly flag",
      status: "warn",
      score: sessions.length ? -5 : 0,
      message: sessions.length
        ? `Session cookies readable by JavaScript (an XSS bug could steal them): ${list(sessions)}. Add HttpOnly.`
        : `Readable by JavaScript: ${list(noHttpOnly)}. Fine for analytics or preferences; add HttpOnly to anything tied to a login.`,
    });
  }
  const noSameSite = missing("samesite");
  if (noSameSite.length) {
    const sessions = noSameSite.filter(isSessionLike);
    out.push({
      id: "cookies-samesite",
      category: "cookies",
      title: "Cookie SameSite",
      status: "warn",
      score: sessions.length ? -5 : 0,
      message: `No SameSite attribute: ${list(sessions.length ? sessions : noSameSite)}. Set SameSite=Lax (or Strict) to limit cross-site requests${sessions.length ? "" : " (browsers default to Lax, so this is minor for non-session cookies)"}.`,
    });
  }
  const noneWithoutSecure = cookies.filter((c) => c.attributes.get("samesite")?.toLowerCase() === "none" && !c.attributes.has("secure")).map((c) => c.name);
  if (noneWithoutSecure.length) {
    out.push({ id: "cookies-samesite-none", category: "cookies", title: "SameSite=None without Secure", status: "fail", score: -10, message: `Browsers reject SameSite=None cookies without Secure: ${list(noneWithoutSecure)}.` });
  }
  const badPrefix = cookies
    .filter((c) => {
      if (c.name.startsWith("__Host-")) return !c.attributes.has("secure") || c.attributes.get("path") !== "/" || c.attributes.has("domain");
      if (c.name.startsWith("__Secure-")) return !c.attributes.has("secure");
      return false;
    })
    .map((c) => c.name);
  if (badPrefix.length) {
    out.push({ id: "cookies-prefix", category: "cookies", title: "Cookie name prefixes", status: "fail", score: -10, message: `Browsers ignore these because they break their prefix rules (__Host- needs Secure, Path=/ and no Domain): ${list(badPrefix)}.` });
  }
  // The Observatory's bonus: every cookie Secure and SameSite, and session cookies HttpOnly. Analytics cookies
  // without HttpOnly are still listed above, but don't block it.
  const goodSameSite = cookies.every((c) => /^(lax|strict|none)$/i.test(c.attributes.get("samesite") ?? ""));
  const bonus = https && !insecure.length && goodSameSite && !out.some((x) => x.score < 0);
  if (!out.length) out.push({ id: "cookies", category: "cookies", title: "Cookies", status: "pass", score: bonus ? 5 : 0, message: `All ${cookies.length} cookie(s) use Secure, HttpOnly and SameSite.` });
  else if (bonus) out.unshift({ id: "cookies", category: "cookies", title: "Cookies", status: "pass", score: 5, message: `All ${cookies.length} cookie(s) use Secure and SameSite, and session cookies are HttpOnly.` });
  return out;
}
