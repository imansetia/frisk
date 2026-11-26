import type { Rule } from "../../types.js";
import { CODE_FILE, finding, isComment } from "../util.js";

// Matches stop before tokens, so webhook secrets never reach the evidence.
const ENDPOINT =
  /discord(?:app)?\.com\/api\/webhooks\/|api\.telegram\.org\/bot|[\w-]+\.ngrok(?:-free)?\.(?:io|app|dev)\b|pastebin\.com\/|\btransfer\.sh\b|webhook\.site\b|\bpipedream\.net\b|\brequestbin\b|\.oast\.(?:pro|live|site|online|fun|me)\b|\binteract\.sh\b|burpcollaborator\.net\b|https?:\/\/\d{1,3}(?:\.\d{1,3}){3}\b/gi;
const PRIVATE_IP = /\/\/(127\.|10\.|0\.0\.0\.0|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)/;

export const exfilEndpoint: Rule = {
  id: "M1-EXFIL-ENDPOINT",
  module: "install",
  severity: "medium",
  appliesTo: (path) => CODE_FILE.test(path),
  detect(file) {
    return file.lines.flatMap((text, i) => {
      if (isComment(file.path, text)) return [];
      const hit = [...text.matchAll(ENDPOINT)].find((m) => !PRIVATE_IP.test(m[0]));
      return hit ? [finding(this, file, i + 1, hit[0], "Hard-coded endpoint commonly used to collect stolen data.")] : [];
    });
  },
};
