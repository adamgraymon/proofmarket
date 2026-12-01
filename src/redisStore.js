/**
 * Zero-dependency Upstash Redis REST persistence helper for ProofMarket (`proofmarket:stores:v1`).
 * Falls back transparently to local JSON file when Upstash environment variables are unset.
 */

export function activePersistenceBackend() {
  const url = String(process.env.UPSTASH_REDIS_REST_URL || "").trim();
  const token = String(process.env.UPSTASH_REDIS_REST_TOKEN || "").trim();
  if (url && token) return "upstash-redis";
  return "local-file";
}

export async function runUpstashCommand(commandArray, { fetchImpl = fetch, timeoutMs = 5000 } = {}) {
  const url = String(process.env.UPSTASH_REDIS_REST_URL || "").trim().replace(/\/+$/, "");
  const token = String(process.env.UPSTASH_REDIS_REST_TOKEN || "").trim();
  if (!url || !token) return null;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetchImpl(url, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(commandArray),
      signal: controller.signal,
    });
    if (!resp.ok) return null;
    const json = await resp.json();
    return json?.result ?? null;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}
