"use strict";

(() => {
  const CSRF_STORAGE_KEY = "doppo_csrf_token";
  const form = document.getElementById("authGateForm");
  const input = document.getElementById("bootstrapCodeInput");
  const submitBtn = document.getElementById("authGateSubmit");
  const statusEl = document.getElementById("authGateStatus");

  const setStatus = (msg) => {
    if (statusEl) statusEl.textContent = msg || "";
  };

  const setBusy = (busy) => {
    if (submitBtn) submitBtn.disabled = busy;
    if (input) input.disabled = busy;
  };

  async function exchangeCode(code) {
    const trimmed = typeof code === "string" ? code.trim() : "";
    if (!trimmed) {
      setStatus("起動コードを入力してください。");
      return;
    }
    setBusy(true);
    setStatus("認証中…");
    try {
      const res = await fetch("/api/auth/exchange", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify({ code: trimmed }),
      });
      if (res.ok) {
        let csrfToken = "";
        try {
          const data = await res.json();
          if (data && typeof data.csrfToken === "string") {
            csrfToken = data.csrfToken;
          }
        } catch {
          csrfToken = "";
        }
        if (!csrfToken) {
          setStatus("認証応答が不正です。ページを再読み込みしてください。");
          return;
        }
        try {
          // Exact-origin localStorage (scheme + host + port) isolates CSRF tokens
          // from other loopback ports that may share cookies per RFC 6265.
          window.localStorage.setItem(CSRF_STORAGE_KEY, csrfToken);
        } catch {
          setStatus("ブラウザストレージへセッション情報を保存できませんでした。");
          return;
        }
        window.location.replace("/");
        return;
      }
      let message = "認証に失敗しました。";
      try {
        const data = await res.json();
        if (data && typeof data.error === "string" && data.error) {
          message = data.error;
        }
      } catch {
        // fallback message
      }
      setStatus(message);
    } catch {
      setStatus("サーバーへ接続できませんでした。");
    } finally {
      setBusy(false);
    }
  }

  // Defensive hygiene: if opened with a `#code=...` hash, scrub it immediately
  // from browser history/URL bar before exchanging via POST JSON.
  try {
    const rawHash = window.location.hash || "";
    if (rawHash.startsWith("#")) {
      const params = new URLSearchParams(rawHash.slice(1));
      const hashCode = params.get("code");
      if (hashCode) {
        if (typeof history !== "undefined" && typeof history.replaceState === "function") {
          history.replaceState(null, "", window.location.pathname || "/");
        } else {
          window.location.hash = "";
        }
        void exchangeCode(hashCode);
      }
    }
  } catch {
    // ignore hash parsing errors
  }

  if (form) {
    form.addEventListener("submit", (event) => {
      event.preventDefault();
      void exchangeCode(input ? input.value : "");
    });
  }
})();
