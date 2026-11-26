import type { Rule } from "../../types.js";
import { CODE_FILE, finding, isComment, snippet } from "../util.js";

// Credential stores, keys, browser profiles and wallets. Only counted when the same line reads a file or
// points at the home dir, so deny lists and docs that merely name `.npmrc` do not match.
const CREDENTIAL_PATH =
  /\.ssh[\\/]|\bid_(rsa|ed25519|ecdsa)\b|\.aws[\\/]credentials|\.npmrc\b|\.pypirc\b|\.git-credentials\b|\.netrc\b|\.docker[\\/]config\.json|\.kube[\\/]config|\.gnupg\b|Login Data|Local Extension Settings|wallet\.dat|\.electrum\b|Exodus[\\/]/i;
const READS =
  /\breadFile(Sync)?\b|\bcreateReadStream\b|\bopen\s*\(|\bread_text\b|\bcat\s|Get-Content|\bhomedir\b|expanduser|~[\\/]|\$HOME\b|\$\{?HOME\}?|USERPROFILE|APPDATA|process\.env\.HOME|os\.environ\[["']HOME/;
// Reading a .env file as raw text, or dumping every env var. Plain dotenv loading is not here: every web server does it.
const DIRECT_SECRET =
  /readFileSync?\s*\([^)]*["'`][^"'`]*\.env\b|\bopen\s*\(\s*["'][^"']*\.env["']|JSON\.stringify\(\s*process\.env\s*\)|json\.dumps\(\s*(dict\()?os\.environ|\bprintenv\b/;
const NETWORK =
  /\bfetch\s*\(|\bhttps?\.(request|get)\s*\(|\baxios\b|XMLHttpRequest|\bnet\.(connect|createConnection)\b|\bdns\.(resolve|lookup)|\brequests\.(get|post|put)\b|\burllib\b|\bsocket\.socket\b|\bWebSocket\b|\b(curl|wget)\s|Invoke-(WebRequest|RestMethod)|\bsendBeacon\b/;

// Big tools (nvm, npm) both read ~/.npmrc and download things, thousands of lines apart.
const NEAR = 40;

function secretRead(text: string): RegExpExecArray | null {
  const path = CREDENTIAL_PATH.exec(text);
  return (path && READS.test(text) ? path : null) ?? DIRECT_SECRET.exec(text);
}

export const exfil: Rule = {
  id: "M1-EXFIL",
  module: "install",
  severity: "critical",
  appliesTo: (path) => CODE_FILE.test(path),
  detect(file) {
    if (!NETWORK.test(file.text)) return [];
    for (const [i, text] of file.lines.entries()) {
      const m = isComment(file.path, text) ? null : secretRead(text);
      // shortcut: proximity, not data flow; a stealer that spreads read and send > NEAR lines apart slips through.
      const near = file.lines.slice(Math.max(0, i - NEAR), i + NEAR + 1).some((l) => NETWORK.test(l));
      if (m && near) return [finding(this, file, i + 1, snippet(text, m.index), "Reads credentials or secrets and makes network calls in the same file.")];
    }
    return [];
  },
};
