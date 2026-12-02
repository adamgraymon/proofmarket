/**
 * Zero-dependency Upstash Redis REST persistence helper for ProofMarket (`proofmarket:*`).
 * Falls back transparently to local JSON file / memory when Upstash environment variables are unset or invalid.
 */

function cleanEnvValue(raw) {
  return String(raw || "")
    .trim()
    .replace(/^["']+|["']+$/g, "")
    .trim();
}

export function getUpstashConfig() {
  const url = cleanEnvValue(process.env.UPSTASH_REDIS_REST_URL).replace(/\/+$/, "");
  const token = cleanEnvValue(process.env.UPSTASH_REDIS_REST_TOKEN);
  if (!/^https:\/\/[a-zA-Z0-9.-]+/.test(url) || !token) return null;
  return { url, token };
}

export function activePersistenceBackend() {
  return getUpstashConfig() ? "upstash-redis" : "local-file";
}

export async function runUpstashCommandWithMeta(commandArray, { fetchImpl = fetch, timeoutMs = 5000 } = {}) {
  const cfg = getUpstashConfig();
  if (!cfg) return { ok: false, result: null, errorCode: "UNCONFIGURED" };

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetchImpl(cfg.url, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${cfg.token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify(commandArray),
      signal: controller.signal,
    });
    if (!resp.ok) {
      return { ok: false, result: null, errorCode: `HTTP_${resp.status}` };
    }
    const json = await resp.json();
    if (json?.error) {
      return { ok: false, result: null, errorCode: "UPSTASH_CMD_ERROR" };
    }
    return { ok: true, result: json?.result ?? null, errorCode: null };
  } catch (err) {
    return { ok: false, result: null, errorCode: err?.name === "AbortError" ? "TIMEOUT" : "NETWORK_ERROR" };
  } finally {
    clearTimeout(timer);
  }
}

export async function runUpstashCommand(commandArray, opts = {}) {
  const res = await runUpstashCommandWithMeta(commandArray, opts);
  return res.ok ? res.result : null;
}
