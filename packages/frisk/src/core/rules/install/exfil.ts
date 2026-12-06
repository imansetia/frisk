import type { Rule } from "../../types.js";
import { codeLines, finding, isScript, snippet } from "../util.js";

// Credential stores, keys, browser profiles and wallets, also as path segments: join(h, ".ssh", "id_rsa").
const CREDENTIAL_PATH =
  /\.ssh\b|\bid_(rsa|ed25519|ecdsa)\b|\.aws(?:[\\/]credentials|["']|(?=\s|$))|\.npmrc\b|\.pypirc\b|\.git-credentials\b|\.netrc\b|\.docker[\\/]config\.json|\.kube[\\/]config|\.gnupg\b|Login Data|Local Extension Settings|wallet\.dat|\.electrum\b|Exodus[\\/]/i;
// A credential path only counts with a read or a home-dir reference within READ_WINDOW lines, so deny lists
// and docs that merely name `.npmrc` do not match.
const READS =
  /\breadFile(Sync)?\b|\bcreateReadStream\b|\bopen\s*\(|\.read_(text|bytes)\s*\(|\bcat\s|Get-Content|\bhomedir\b|Path\.home\b|expanduser|~[\\/]|\$HOME\b|\$\{?HOME\}?|USERPROFILE|APPDATA|process\.env\.HOME|os\.environ\[["']HOME/;
// Reading a .env file as raw text, or dumping every env var. Plain dotenv loading is not here: every web server does it.
const DIRECT_SECRET =
  /\breadFile(Sync)?\s*\([^)]*["'`][^"'`]*\.env\b|\bopen\s*\(\s*["'][^"']*\.env["']|JSON\.stringify\(\s*process\.env\s*\)|json\.dumps\(\s*(dict\()?os\.environ|\bprintenv\b(?!\s+[A-Za-z_])/; // `printenv VAR` prints one var
// The whole environment inside a network call's arguments: axios.post(u, { env: process.env }).
// `spawn(c, { env: process.env })` is the normal way to start a child process and does not count.
const WHOLE_ENV =
  /\b(?:fetch|axios(?:\.\w+)?|post|put|request|send|sendBeacon)\s*\([^;]*?process\.env(?![\w$.[?])|\b(?:requests|httpx)\.\w+\s*\([^;]*?os\.environ(?![\w.[])/;
const NETWORK =
  /\bfetch\s*\(|\bhttps?\.(request|get)\s*\(|\baxios\b|XMLHttpRequest|\bnet\.(connect|createConnection)\b|\bdns\.(resolve|lookup)|\brequests\.(get|post|put)\b|\burllib\b|\bhttpx\b|\bsocket\.socket\b|\bWebSocket\b|\b(curl|wget)\s|Invoke-(WebRequest|RestMethod)|\bsendBeacon\b|\b(?:nc|ncat|socat)\s|\/dev\/(?:tcp|udp)\//;

// Setting up a credential folder is not reading it: `mkdir -p ~/.aws`, `chmod 700 ~/.ssh`, `ssh-keyscan … >>
// ~/.ssh/known_hosts` in Dockerfiles and CI (audit #7b). Judged per shell command, so `chmod …; curl -F f=@~/.ssh/id_rsa`
// still counts.
const SETUP = /^\s*(?:RUN\s+)?(?:sudo\s+)?(?:mkdir|chmod|chown|touch|ssh-keyscan|ssh-keygen)\b/i;

/** The first credential path in a line, skipping shell commands that only set up the folder. */
function credentialRead(text: string): RegExpExecArray | null {
  let offset = 0;
  for (const part of text.split(/(&&|\|\||;)/)) {
    const m = SETUP.test(part) ? null : CREDENTIAL_PATH.exec(part);
    if (m) {
      m.index += offset;
      return m;
    }
    offset += part.length;
  }
  return null;
}

const READ_WINDOW = 5;
// Big tools (nvm, npm) both read ~/.npmrc and download things, thousands of lines apart.
// shortcut: proximity, not data flow; a stealer that spreads read and send > NEAR lines apart slips through.
const NEAR = 40;

export const exfil: Rule = {
  id: "M1-EXFIL",
  module: "install",
  severity: "critical",
  appliesTo: isScript,
  detect(file) {
    const lines = codeLines(file);
    const network = lines.map((l) => NETWORK.test(l));
    if (!network.includes(true)) return [];
    const near = (i: number, n: number, test: (j: number) => boolean) => {
      for (let j = Math.max(0, i - n); j <= Math.min(lines.length - 1, i + n); j++) if (test(j)) return true;
      return false;
    };
    for (const [i, text] of lines.entries()) {
      const credential = credentialRead(text);
      const m =
        DIRECT_SECRET.exec(text) ??
        WHOLE_ENV.exec(text) ??
        (credential && near(i, READ_WINDOW, (j) => READS.test(lines[j])) ? credential : null);
      if (m && near(i, NEAR, (j) => network[j])) {
        return [finding(this, file, i + 1, snippet(file.lines[i], m.index), "Reads credentials or secrets and makes network calls in the same file.")];
      }
    }
    return [];
  },
};
