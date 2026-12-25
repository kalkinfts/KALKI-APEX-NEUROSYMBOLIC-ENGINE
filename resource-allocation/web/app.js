const button = document.querySelector("#solve");
const state = document.querySelector("#state");
const output = document.querySelector("#output");

button.addEventListener("click", async () => {
  button.disabled = true;
  state.textContent = "Solving…";
  output.textContent = "";
  try {
    const payload = JSON.parse(document.querySelector("#payload").value);
    const apiKey = document.querySelector("#apiKey").value;
    const headers = {"Content-Type": "application/json"};
    if (apiKey) headers["X-API-Key"] = apiKey;
    const response = await fetch("/v1/allocations/optimize", {
      method: "POST",
      headers,
      body: JSON.stringify(payload)
    });
    const body = await response.json();
    if (!response.ok) throw new Error(body.detail || `HTTP ${response.status}`);
    output.textContent = JSON.stringify(body, null, 2);
    state.textContent = body.execution_state || body.status;
  } catch (error) {
    output.textContent = error.message;
    state.textContent = "Request failed";
  } finally {
    button.disabled = false;
  }
});

if ("serviceWorker" in navigator) {
  window.addEventListener("load", () => navigator.serviceWorker.register("/sw.js").catch(() => {}));
}
