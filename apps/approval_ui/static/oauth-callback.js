"use strict";

document.addEventListener("DOMContentLoaded", async () => {
  const result = document.getElementById("result");
  try {
    // This document is now same-origin, so Strict cookies accompany the
    // session request even though the provider navigation omitted them.
    const session = await jsonRequest("/session?surface=oauth");
    const params = new URLSearchParams(window.location.search);
    const body = {
      state: params.get("state") || "",
      code: params.get("code"),
      error: params.get("error"),
    };
    // Keep the query until authentication succeeds so a login can return here.
    // Clear it before the one-time exchange; never retry a lost write response.
    const path = window.location.pathname;
    window.history.replaceState(null, "", path);
    const authorized = await jsonRequest(path, {
      method: "POST", body, csrf: session.csrf, timeoutMs: 60000,
    });
    window.location.replace(`/oauth?status=authorized&account=${encodeURIComponent(authorized.account)}`);
  } catch (error) {
    EG.setText(result, error.message);
  }
});
