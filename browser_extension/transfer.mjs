export function transferableRequest(request) {
  if (!request || !["GET", "POST", "PUT", "PATCH"].includes(request.method)) return null;
  try {
    const url = new URL(request.url);
    if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) return null;
    url.hash = "";
    let raw;
    const postData = request.postData;
    if (request.method === "GET" && !postData) {
      if (!url.search) return null;
      raw = `${request.method} ${url.href} HTTP/1.1\n\n`;
    } else {
      const media = (postData?.mimeType ?? "").split(";", 1)[0].trim().toLowerCase();
      if (!/^application\/[a-z0-9.+_-]+$/.test(media)) return null;
      let body = postData?.text;
      if (media === "application/x-www-form-urlencoded") {
        if (typeof body !== "string" && Array.isArray(postData?.params)) {
          body = new URLSearchParams(postData.params.map(item => [item.name, item.value ?? ""])).toString();
        }
      } else if (media === "application/json" || media.endsWith("+json")) {
        if (typeof body !== "string") return null;
        const parsed = JSON.parse(body);
        if (!parsed || typeof parsed !== "object") return null;
      } else {
        return null;
      }
      if (typeof body !== "string") return null;
      raw = `${request.method} ${url.href} HTTP/1.1\nContent-Type: ${media}\n\n${body}`;
    }
    if (new TextEncoder().encode(raw).length > 128 * 1024) return null;
    return { label: `${request.method} ${url.origin}${url.pathname}`, raw };
  } catch {
    return null;
  }
}

export function pairingDetails(code) {
  const match = /^(\d{1,5}):([A-Za-z0-9_-]{32})$/.exec(code.trim());
  if (!match || Number(match[1]) < 1 || Number(match[1]) > 65535) return null;
  return { url: `http://127.0.0.1:${Number(match[1])}/import`, token: match[2] };
}
