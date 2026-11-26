import type { Rule } from "../../types.js";
import { codeLines, finding, isScript } from "../util.js";

// Matches stop before tokens, so webhook secrets never reach the evidence.
const ENDPOINT =
  /discord(?:app)?\.com\/api\/(?:v\d+\/)?webhooks\/|api\.telegram\.org\/bot|[\w-]+\.ngrok(?:-free)?\.(?:io|app|dev)\b|pastebin\.com\/|\btransfer\.sh\b|webhook\.site\b|\bpipedream\.net\b|\brequestbin\b|\.oast\.(?:pro|live|site|online|fun|me)\b|\binteract\.sh\b|burpcollaborator\.net\b|https?:\/\/\d{1,3}(?:\.\d{1,3}){3}\b/gi;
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
      const hit = [...text.matchAll(ENDPOINT)].find((m) => !NOT_A_COLLECTOR.test(m[0]));
      return hit ? [finding(this, file, i + 1, hit[0], "Hard-coded endpoint commonly used to collect stolen data.")] : [];
    });
  },
};
