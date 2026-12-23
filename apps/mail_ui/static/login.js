"use strict";

const form = document.getElementById("loginForm");
const button = document.getElementById("loginButton");
const result = document.getElementById("loginResult");

// Only same-origin targets; URL parsing normalizes "/\host" and "//host" to foreign origins.
function safeNext() {
  const raw = new URLSearchParams(window.location.search).get("next") || "/";
  let url;
  try { url = new URL(raw, window.location.origin); } catch (_error) { return "/"; }
  if (url.origin !== window.location.origin || url.pathname.startsWith("//") || url.pathname === "/login") return "/";
  return url.pathname + url.search + url.hash;
}

// Strict cookies may be withheld on the first navigation from a chat app.
// Once the login document is loaded, a same-origin request can resume the session.
if (new URLSearchParams(window.location.search).has("next")) {
  jsonRequest("/api/session", { loginRedirect: false })
    .then((session) => { if (session.subject) window.location.replace(safeNext()); })
    .catch(() => { /* Keep the sign-in form available. */ });
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  button.disabled = true;
  result.textContent = t("login.checking");
  result.className = "login-result";
  try {
    await jsonRequest("/api/login", {
      method: "POST",
      body: {
        username: document.getElementById("username").value,
        password: document.getElementById("password").value,
      },
      loginRedirect: false,
    });
    window.location.replace(safeNext());
  } catch (error) {
    result.textContent = error.status === 429
      ? t("login.tooMany")
      : (error.status === 401 ? t("login.invalid") : error.message);
    result.className = "login-result error";
    button.disabled = false;
    document.getElementById("password").value = "";
    document.getElementById("password").focus();
  }
});
