// Cloudflare Pages Function — /api/* proxy to the PhishGuard backend.
//
// Deploy with:  API_ORIGIN=https://<backend-host>  (Pages env var / secret)
// Local dev alternative: keep `npm run dev` — vite proxies /api to :8000.
// Self-hosted alternative: the OCI nginx image already proxies /api same-origin,
// so this file is only needed for static hosting (Cloudflare Pages/Netlify).
//
// Streaming pass-through; hop-by-hop headers stripped; upstream timeout 120 s
// to cover CPU-bound inference scans.

interface Env { API_ORIGIN?: string }

export const onRequest: PagesFunction<Env> = async (context) => {
  const origin = (context.env.API_ORIGIN || "").replace(/\/+$/, "");
  if (!origin) {
    return new Response(
      JSON.stringify({ detail: "API_ORIGIN is not configured for this deployment." }),
      { status: 503, headers: { "content-type": "application/json" } },
    );
  }
  const url = new URL(context.request.url);
  const target = origin + url.pathname + url.search;

  const headers = new Headers(context.request.headers);
  headers.delete("host");
  headers.delete("connection");
  headers.set("x-forwarded-proto", "https");
  headers.set("x-forwarded-host", url.host);

  const hasBody = context.request.method !== "GET" && context.request.method !== "HEAD";
  const upstream = await fetch(target, {
    method: context.request.method,
    headers,
    body: hasBody ? context.request.body : undefined,
    // @ts-expect-error duplex required for streaming request bodies on Workers
    duplex: hasBody ? "half" : undefined,
    redirect: "manual",
    signal: AbortSignal.timeout(120_000),
  });

  const out = new Headers(upstream.headers);
  out.delete("content-encoding"); // Pages re-encodes; avoid double-gzip issues
  out.set("access-control-allow-origin", url.origin);
  out.set("vary", "Origin");

  return new Response(upstream.body, { status: upstream.status, headers: out });
};
