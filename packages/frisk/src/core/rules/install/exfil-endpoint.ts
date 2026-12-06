import type { Rule } from "../../types.js";
import { codeLines, finding, isScript } from "../util.js";

// Matches stop before tokens, so webhook secrets never reach the evidence.
const ENDPOINT =
  /discord(?:app)?\.com\/api\/(?:v\d+\/)?webhooks\/|api\.telegram\.org\/bot|[\w-]+\.ngrok(?:-free)?\.(?:io|app|dev)\b|\btransfer\.sh\b|webhook\.site\b|\bpipedream\.net\b|\brequestbin\b|\.oast\.(?:pro|live|site|online|fun|me)\b|\binteract\.sh\b|burpcollaborator\.net\b|https?:\/\/\d{1,3}(?:\.\d{1,3}){3}\b|\b0x0\.st\b|\btermbin\.com\b|\bpaste\.ee\b|\brentry\.(?:co|org)\b|\bhastebin\.com\b|\bpastebin\.pl\b|\bdpaste\.(?:com|org)\b|\bcontrolc\.com\b|\bghostbin\.\w+|\b(?:litterbox\.)?catbox\.moe\b|\/\/file\.io\b|\bbashupload\.com\b|\bgofile\.io\b|\/\/temp\.sh\b|\boshi\.at\b/gi;
// file.io and temp.sh count only as URLs (`//` before them): `self.file.io` and `bash temp.sh` are ordinary code (audit #7b).
// Pastebin counts as its posting API, or a paste endpoint (raw/, dl/, raw.php?i=) followed by an id or by a part built
// at runtime. A bare pastebin.com/ or a raw/ that ends the string is how OSINT tools rewrite search results to read
// public pastes, which sends nothing (pwnxotus/DIGI-NETRA, 6 Dec; widened again in audit #7, R-88).
const PASTE = /pastebin\.com\/(?:api\/|(?:raw\.php\?i=|(?:raw|dl)\/)(?=[A-Za-z0-9]{8}\b|['"`]?\s*\+|\$|%s|\{))/gi;
// A bare pastebin.com/<id>: 8 characters, not all lower-case (so /settings is not one). Case-sensitive on purpose,
// so the host is spelled out in either case.
const PASTE_ID = /[Pp][Aa][Ss][Tt][Ee][Bb][Ii][Nn]\.[Cc][Oo][Mm]\/(?=[a-z]*[A-Z0-9])[A-Za-z0-9]{8}\b/g;
// Private, loopback, link-local and CGNAT (100.64.0.0/10, used by Tailscale) addresses, and `example.` placeholders.
const NOT_A_COLLECTOR =
  /\/\/(127\.|10\.|0\.0\.0\.0|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)|^example\./i;

export const exfilEndpoint: Rule = {
  id: "M1-EXFIL-ENDPOINT",
  module: "install",
  severity: "medium",
  appliesTo: isScript,
  detect(file) {
    return codeLines(file).flatMap((text, i) => {
      const hit = [...text.matchAll(ENDPOINT), ...text.matchAll(PASTE), ...text.matchAll(PASTE_ID)].find((m) => !NOT_A_COLLECTOR.test(m[0]));
      return hit ? [finding(this, file, i + 1, hit[0], "Hard-coded endpoint commonly used to collect stolen data.")] : [];
    });
  },
};
