import type { AiProvider } from "./triage.js";

/**
 * `gemini-flash-lite-latest` follows Google's current Flash-Lite model (gemini-3.5-flash-lite on 27 Nov). It answered in
 * about 2 s, while `gemini-flash-latest` did not answer a one-line prompt within 90 s. FRISK_AI_MODEL picks another.
 */
export const DEFAULT_GEMINI_MODEL = "gemini-flash-lite-latest";

/** Gemini through its REST API (no SDK). The key goes in a header, never in the URL. */
export function geminiProvider(apiKey: string, model = DEFAULT_GEMINI_MODEL): AiProvider {
  return {
    model,
    async complete(system, user, signal) {
      const res = await fetch(`https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-goog-api-key": apiKey },
        body: JSON.stringify({
          systemInstruction: { parts: [{ text: system }] },
          contents: [{ role: "user", parts: [{ text: user }] }],
          generationConfig: { responseMimeType: "application/json", temperature: 0 },
        }),
        signal,
      });
      // Status only: the error body is not needed and is not echoed.
      if (!res.ok) throw new Error(`Gemini API answered HTTP ${res.status}`);
      const body = (await res.json()) as { candidates?: { content?: { parts?: { text?: string; thought?: boolean }[] } }[] };
      const text = (body.candidates?.[0]?.content?.parts ?? []).filter((p) => !p.thought).map((p) => p.text ?? "").join("");
      if (!text) throw new Error("Gemini returned no text");
      return text;
    },
  };
}
