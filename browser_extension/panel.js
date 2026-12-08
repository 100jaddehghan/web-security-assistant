import { pairingDetails, transferableRequest } from "./transfer.mjs";

const pairing = document.querySelector("#pairing");
const list = document.querySelector("#requests");
const preview = document.querySelector("#preview");
const refresh = document.querySelector("#refresh");
const send = document.querySelector("#send");
const status = document.querySelector("#status");
let entries = [];
let sending = false;

function updateSelection() {
  const entry = entries[list.selectedIndex];
  preview.value = entry?.raw ?? "";
  send.disabled = !entry || !pairingDetails(pairing.value) || sending;
}

refresh.addEventListener("click", () => {
  chrome.devtools.network.getHAR(log => {
    entries = [];
    list.replaceChildren();
    for (const item of (log?.entries ?? []).slice(-500).reverse()) {
      const request = transferableRequest(item.request);
      if (!request) continue;
      entries.push(request);
      const option = document.createElement("option");
      const time = (item.startedDateTime ?? "").slice(11, 23);
      option.textContent = time ? `${time}  ${request.label}` : request.label;
      list.append(option);
      if (entries.length >= 100) break;
    }
    list.selectedIndex = -1;
    updateSelection();
    status.textContent = entries.length
      ? `${entries.length} supported requests. Select one to preview it.`
      : "No supported query, form or JSON requests found. Use the target page while DevTools is open.";
  });
});

list.addEventListener("change", updateSelection);
pairing.addEventListener("input", updateSelection);

send.addEventListener("click", async () => {
  const entry = entries[list.selectedIndex];
  const connection = pairingDetails(pairing.value);
  if (!entry || !connection || sending) return;
  sending = true;
  updateSelection();
  status.textContent = "Sending to desktop…";
  try {
    const response = await fetch(connection.url, {
      method: "POST",
      headers: { "Content-Type": "text/plain; charset=utf-8", "X-Pairing-Token": connection.token },
      body: entry.raw,
      credentials: "omit",
      redirect: "error",
      cache: "no-store",
      signal: AbortSignal.timeout(4000),
    });
    const messages = {
      202: "Accepted by desktop. Open Request Review to choose a field.",
      400: "Desktop rejected the HTTP or JSON format.",
      403: "Pairing rejected. Copy a fresh code from the desktop.",
      409: "Desktop has an import waiting. Try again after it is displayed.",
      422: "The request is outside the target configured in the desktop.",
    };
    status.textContent = messages[response.status] ?? `Desktop rejected the request (HTTP ${response.status}).`;
  } catch {
    status.textContent = "Desktop receiver unavailable. Check pairing and retry.";
  } finally {
    sending = false;
    updateSelection();
  }
});
