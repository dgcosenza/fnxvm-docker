/* FnxVM Mission Control Login, TOTP MFA, and WebAuthn Passkeys */
(function () {
  "use strict";

  function b64UrlToBytes(b64u) {
    var pad = "=".repeat((4 - (b64u.length % 4)) % 4);
    var b64 = (b64u + pad).replace(/-/g, "+").replace(/_/g, "/");
    var bin = window.atob(b64);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }

  function bytesToB64Url(buf) {
    var bytes = new Uint8Array(buf);
    var str = "";
    for (var i = 0; i < bytes.length; i++) {
      str += String.fromCharCode(bytes[i]);
    }
    return window
      .btoa(str)
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");
  }

  function isValidBase64Url(value) {
    return (
      typeof value === "string" &&
      value.length > 0 &&
      value.length % 4 !== 1 &&
      /^[A-Za-z0-9_-]+$/.test(value)
    );
  }

  /* Lightweight standard-API fallback shim only when older WebAuthn browsers lack Level 3 helpers */
  function ensureWebAuthnHelpers() {
    if (!window.PublicKeyCredential) {
      return false;
    }
    var PKC = window.PublicKeyCredential;
    if (typeof PKC.getClientCapabilities !== "function") {
      PKC.getClientCapabilities = async function () {
        var cma =
          typeof PKC.isConditionalMediationAvailable === "function"
            ? await PKC.isConditionalMediationAvailable().catch(function () {
                return false;
              })
            : false;
        var uvpa =
          typeof PKC.isUserVerifyingPlatformAuthenticatorAvailable === "function"
            ? await PKC.isUserVerifyingPlatformAuthenticatorAvailable().catch(function () {
                return false;
              })
            : false;
        return {
          conditionalGet: Boolean(cma),
          passkeyPlatformAuthenticator: Boolean(uvpa),
          userVerifyingPlatformAuthenticator: Boolean(uvpa)
        };
      };
    }
    if (typeof PKC.parseRequestOptionsFromJSON !== "function") {
      PKC.parseRequestOptionsFromJSON = function (json) {
        var copy = Object.assign({}, json);
        if (typeof copy.challenge === "string") {
          copy.challenge = b64UrlToBytes(copy.challenge);
        }
        if (Array.isArray(copy.allowCredentials)) {
          copy.allowCredentials = copy.allowCredentials.map(function (c) {
            return Object.assign({}, c, {
              id: typeof c.id === "string" ? b64UrlToBytes(c.id) : c.id
            });
          });
        }
        return copy;
      };
    }
    if (typeof PKC.prototype.toJSON !== "function") {
      PKC.prototype.toJSON = function () {
        var resp = this.response || {};
        var jsonResp = {
          clientDataJSON: bytesToB64Url(resp.clientDataJSON)
        };
        if (resp.authenticatorData) {
          jsonResp.authenticatorData = bytesToB64Url(resp.authenticatorData);
        }
        if (resp.signature) {
          jsonResp.signature = bytesToB64Url(resp.signature);
        }
        if (resp.userHandle) {
          jsonResp.userHandle = bytesToB64Url(resp.userHandle);
        }
        return {
          id: this.id,
          rawId: bytesToB64Url(this.rawId),
          type: this.type,
          response: jsonResp,
          clientExtensionResults:
            typeof this.getClientExtensionResults === "function"
              ? this.getClientExtensionResults()
              : {}
        };
      };
    }
    return true;
  }

  var form = document.getElementById("login-form");
  var usernameInput = document.getElementById("username");
  var passwordInput = document.getElementById("password");
  var durationSelect = document.getElementById("duration");
  var nextInput = document.getElementById("next-input");
  var toggleBtn = document.getElementById("toggle-password");
  var submitBtn = document.getElementById("submit-btn");
  var alertBox = document.getElementById("login-alert");
  var primaryPanel = document.getElementById("primary-panel");
  var mfaPanel = document.getElementById("mfa-panel");
  var mfaForm = document.getElementById("mfa-form");
  var mfaCodeInput = document.getElementById("mfa-code");
  var mfaSubmitBtn = document.getElementById("mfa-submit-btn");
  var mfaPasskeyBtn = document.getElementById("mfa-passkey-btn");
  var mfaCancelBtn = document.getElementById("mfa-cancel-btn");
  var cardHeading = document.getElementById("card-heading");
  var cardSubheading = document.getElementById("card-subheading");
  var passkeySection = document.getElementById("passkey-section");
  var passkeyBtn = document.getElementById("passkey-btn");
  var passkeyBtnLabel = document.getElementById("passkey-btn-label");

  if (!form || !usernameInput || !passwordInput || !submitBtn) {
    return;
  }

  var submitLabel = submitBtn.querySelector(".submit-label");
  var submitIcon = submitBtn.querySelector(".mc-btn-icon");
  var submitSpinner = submitBtn.querySelector(".mc-spinner");
  var idleLabel = submitLabel ? submitLabel.textContent.trim() : "Sign in to FnxVM";
  var passkeySupported = false;
  var webauthnAvailable = document.body.getAttribute("data-webauthn-available") === "1";
  var passkeyCount = parseInt(document.body.getAttribute("data-passkey-count") || "0", 10) || 0;
  var isMfaActive = document.body.getAttribute("data-mfa-active") === "1";
  var autofillAbortController = new AbortController();

  function showAlert(type, message) {
    if (!alertBox) {
      return;
    }
    var textEl = alertBox.querySelector(".alert-text");
    alertBox.className = "alert " + (type === "success" ? "alert-success" : "alert-error");
    alertBox.setAttribute("role", type === "success" ? "status" : "alert");
    if (textEl) {
      textEl.textContent = message;
    } else {
      alertBox.textContent = message;
    }
    alertBox.hidden = false;
  }

  function hideAlert() {
    if (alertBox) {
      alertBox.hidden = true;
    }
  }

  function setElHidden(el, isHidden) {
    if (!el) {
      return;
    }
    if (isHidden) {
      el.setAttribute("hidden", "");
    } else {
      el.removeAttribute("hidden");
    }
  }

  function setLoading(isLoading) {
    submitBtn.disabled = isLoading;
    if (submitLabel) {
      submitLabel.textContent = isLoading ? "Verifying credentials" : idleLabel;
    }
    setElHidden(submitIcon, isLoading);
    setElHidden(submitSpinner, !isLoading);
  }

  function setMfaLoading(isLoading) {
    if (!mfaSubmitBtn) {
      return;
    }
    mfaSubmitBtn.disabled = isLoading;
    var lbl = mfaSubmitBtn.querySelector(".submit-label");
    var sp = mfaSubmitBtn.querySelector(".mc-spinner");
    if (lbl) {
      lbl.textContent = isLoading ? "Verifying code" : "Verify Code";
    }
    setElHidden(sp, !isLoading);
  }

  function clearInvalidState(input) {
    if (input) {
      input.removeAttribute("aria-invalid");
    }
  }

  usernameInput.addEventListener("input", function () {
    clearInvalidState(usernameInput);
  });
  passwordInput.addEventListener("input", function () {
    clearInvalidState(passwordInput);
  });
  if (mfaCodeInput) {
    mfaCodeInput.addEventListener("input", function () {
      clearInvalidState(mfaCodeInput);
    });
  }

  function enterMfaMode(count) {
    isMfaActive = true;
    autofillAbortController.abort();
    if (typeof count === "number") {
      passkeyCount = count;
    }
    setElHidden(primaryPanel, true);
    setElHidden(mfaPanel, false);
    if (cardHeading) {
      cardHeading.textContent = "Two-Factor Verification";
    }
    if (cardSubheading) {
      cardSubheading.textContent =
        "Enter the 6-digit code from your authenticator app or a recovery code";
    }
    setElHidden(mfaPasskeyBtn, !(webauthnAvailable && passkeySupported && passkeyCount > 0));
    if (mfaCodeInput) {
      mfaCodeInput.value = "";
      mfaCodeInput.focus();
    }
  }

  function exitMfaMode() {
    isMfaActive = false;
    setElHidden(mfaPanel, true);
    setElHidden(primaryPanel, false);
    if (cardHeading) {
      cardHeading.textContent = "Sign In";
    }
    if (cardSubheading) {
      cardSubheading.textContent =
        "Protected with signed HttpOnly session cookie and rate limiting";
    }
    passwordInput.value = "";
    usernameInput.focus();
    initializeConditionalAutofill();
  }

  if (toggleBtn) {
    var eyeIcon = toggleBtn.querySelector(".icon-eye");
    var eyeOffIcon = toggleBtn.querySelector(".icon-eye-off");

    toggleBtn.addEventListener("click", function () {
      var reveal = passwordInput.type === "password";
      passwordInput.type = reveal ? "text" : "password";
      toggleBtn.setAttribute("aria-pressed", reveal ? "true" : "false");
      var label = reveal ? "Hide password" : "Show password";
      toggleBtn.setAttribute("aria-label", label);
      toggleBtn.setAttribute("title", label);
      setElHidden(eyeIcon, reveal);
      setElHidden(eyeOffIcon, !reveal);
      passwordInput.focus();
    });
  }

  form.addEventListener("submit", function (event) {
    event.preventDefault();
    hideAlert();

    var username = usernameInput.value.trim();
    var password = passwordInput.value;

    if (!username || !password) {
      showAlert("error", "Please enter your username or email and password.");
      if (!username) {
        usernameInput.setAttribute("aria-invalid", "true");
        usernameInput.focus();
      } else {
        passwordInput.setAttribute("aria-invalid", "true");
        passwordInput.focus();
      }
      return;
    }

    setLoading(true);

    var body = new URLSearchParams();
    body.set("username", username);
    body.set("password", password);
    if (durationSelect && durationSelect.value) {
      body.set("duration", durationSelect.value);
    }
    if (nextInput && nextInput.value) {
      body.set("next", nextInput.value);
    }

    fetch("/auth/login", {
      method: "POST",
      credentials: "same-origin",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8",
        "X-Requested-With": "fetch"
      },
      body: body.toString()
    })
      .then(function (response) {
        return response
          .json()
          .catch(function () {
            return {};
          })
          .then(function (data) {
            return { ok: response.ok, status: response.status, data: data };
          });
      })
      .then(function (result) {
        if (result.ok && result.data && result.data.mfa_required) {
          setLoading(false);
          enterMfaMode(result.data.passkey_count);
          return;
        }
        if (result.ok && result.data && result.data.ok) {
          window.location.replace(result.data.redirect || "/");
          return;
        }
        setLoading(false);
        var fallback =
          result.status === 429
            ? "Too many failed attempts. Please wait a few minutes before trying again."
            : result.status === 503
              ? "Authentication service is busy. Please try again in a few seconds."
              : "Invalid username or password. Check your credentials and try again.";
        showAlert("error", (result.data && result.data.error) || fallback);
        passwordInput.value = "";
        passwordInput.focus();
      })
      .catch(function () {
        setLoading(false);
        showAlert("error", "Could not connect to the server. Please try again.");
      });
  });

  if (mfaForm && mfaCodeInput) {
    mfaForm.addEventListener("submit", function (event) {
      event.preventDefault();
      hideAlert();
      var code = mfaCodeInput.value.trim();
      if (!code) {
        mfaCodeInput.setAttribute("aria-invalid", "true");
        showAlert("error", "Enter your 6-digit verification code or recovery code.");
        mfaCodeInput.focus();
        return;
      }
      setMfaLoading(true);
      fetch("/auth/mfa", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
          "X-Requested-With": "fetch"
        },
        body: JSON.stringify({ code: code })
      })
        .then(function (res) {
          return res
            .json()
            .catch(function () {
              return {};
            })
            .then(function (data) {
              return { ok: res.ok, status: res.status, data: data };
            });
        })
        .then(function (result) {
          setMfaLoading(false);
          if (result.ok && result.data && result.data.ok) {
            window.location.replace(result.data.redirect || "/");
            return;
          }
          var errMsg =
            (result.data && result.data.error) ||
            "Invalid verification code. Please try again.";
          if (result.data && (result.data.locked || result.data.expired)) {
            exitMfaMode();
            showAlert("error", errMsg);
            return;
          }
          showAlert("error", errMsg);
          mfaCodeInput.value = "";
          mfaCodeInput.focus();
        })
        .catch(function () {
          setMfaLoading(false);
          showAlert("error", "Could not connect to the server. Please try again.");
        });
    });
  }

  if (mfaCancelBtn) {
    mfaCancelBtn.addEventListener("click", function () {
      hideAlert();
      fetch("/auth/mfa", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
          "X-Requested-With": "fetch"
        },
        body: JSON.stringify({ cancel: true })
      }).finally(function () {
        exitMfaMode();
      });
    });
  }

  async function fetchPasskeyOptions() {
    var payload = {
      duration: durationSelect ? durationSelect.value : "7d",
      next: nextInput ? nextInput.value : ""
    };
    var res = await fetch("/auth/passkey/login/options", {
      method: "POST",
      credentials: "same-origin",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
        "X-Requested-With": "fetch"
      },
      body: JSON.stringify(payload)
    });
    if (!res.ok) {
      throw new Error("Could not fetch passkey options");
    }
    return res.json();
  }

  async function verifyPasskeyCredential(challengeId, publicKey, credential) {
    var encoded = credential.toJSON();
    var payload = {
      challenge_id: challengeId,
      credential: encoded,
      duration: durationSelect ? durationSelect.value : "7d",
      next: nextInput ? nextInput.value : ""
    };
    try {
      var response = await fetch("/auth/passkey/login/verify", {
        method: "POST",
        credentials: "same-origin",
        headers: {
          Accept: "application/json",
          "Content-Type": "application/json",
          "X-Requested-With": "fetch"
        },
        body: JSON.stringify(payload)
      });
      var data = await response.json().catch(function () {
        return {};
      });
      if (response.ok && data && data.ok) {
        window.location.replace(data.redirect || "/");
        return;
      }
      if (
        response.status === 404 &&
        window.PublicKeyCredential &&
        PublicKeyCredential.signalUnknownCredential &&
        publicKey.rpId &&
        isValidBase64Url(encoded.id)
      ) {
        try {
          await PublicKeyCredential.signalUnknownCredential({
            rpId: publicKey.rpId,
            credentialId: encoded.id
          });
        } catch (sigErr) {
          console.warn("SignalUnknownCredential warning:", sigErr);
        }
      }
      showAlert("error", (data && data.error) || "Passkey verification failed. Please try again.");
    } catch (_serverErr) {
      showAlert("error", "Could not connect to the server. Please try again.");
    }
  }

  async function initializeConditionalAutofill() {
    if (!webauthnAvailable || !ensureWebAuthnHelpers() || isMfaActive) {
      return;
    }
    try {
      var capabilities = await PublicKeyCredential.getClientCapabilities();
      if (capabilities.conditionalGet === true) {
        var optData = await fetchPasskeyOptions();
        var publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(optData.options);
        var credential = await navigator.credentials.get({
          publicKey: publicKey,
          signal: autofillAbortController.signal,
          mediation: "conditional"
        });
        if (credential) {
          await verifyPasskeyCredential(optData.challenge_id, publicKey, credential);
        }
      }
    } catch (err) {
      if (err && (err.name === "NotAllowedError" || err.name === "AbortError")) {
        return;
      }
      console.warn("Passkey conditional autofill notice:", err);
    }
  }

  async function triggerButtonAuthentication() {
    if (!webauthnAvailable || !ensureWebAuthnHelpers()) {
      return;
    }
    hideAlert();
    autofillAbortController.abort();
    autofillAbortController = new AbortController();

    if (passkeyBtn) {
      passkeyBtn.disabled = true;
    }
    if (passkeyBtnLabel) {
      passkeyBtnLabel.textContent = "Waiting for Passkey";
    }

    var optData;
    var publicKey;
    try {
      optData = await fetchPasskeyOptions();
      publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(optData.options);
    } catch (_err) {
      if (passkeyBtn) {
        passkeyBtn.disabled = false;
      }
      if (passkeyBtnLabel) {
        passkeyBtnLabel.textContent = "Sign in with Passkey";
      }
      showAlert("error", "Could not start Passkey sign-in. Please try again.");
      return;
    }

    var credential;
    try {
      credential = await navigator.credentials.get({
        publicKey: publicKey,
        signal: autofillAbortController.signal
      });
    } catch (err) {
      if (passkeyBtn) {
        passkeyBtn.disabled = false;
      }
      if (passkeyBtnLabel) {
        passkeyBtnLabel.textContent = "Sign in with Passkey";
      }
      if (!err || (err.name !== "NotAllowedError" && err.name !== "AbortError")) {
        showAlert("error", "Passkey prompt failed. You can continue with password.");
      }
      initializeConditionalAutofill();
      return;
    }

    if (credential) {
      await verifyPasskeyCredential(optData.challenge_id, publicKey, credential);
    }
    if (passkeyBtn) {
      passkeyBtn.disabled = false;
    }
    if (passkeyBtnLabel) {
      passkeyBtnLabel.textContent = "Sign in with Passkey";
    }
  }

  if (passkeyBtn) {
    passkeyBtn.addEventListener("click", triggerButtonAuthentication);
  }
  if (mfaPasskeyBtn) {
    mfaPasskeyBtn.addEventListener("click", triggerButtonAuthentication);
  }

  async function bootstrapAuthUi() {
    if (webauthnAvailable && ensureWebAuthnHelpers()) {
      try {
        var capabilities = await PublicKeyCredential.getClientCapabilities();
        passkeySupported = Boolean(
          capabilities.conditionalGet ||
            capabilities.passkeyPlatformAuthenticator ||
            capabilities.userVerifyingPlatformAuthenticator ||
            window.PublicKeyCredential
        );
      } catch (_err) {
        passkeySupported = Boolean(window.PublicKeyCredential);
      }
    }
    if (webauthnAvailable && passkeySupported) {
      setElHidden(passkeySection, false);
    }
    if (isMfaActive) {
      enterMfaMode(passkeyCount);
    } else if (webauthnAvailable && passkeySupported) {
      initializeConditionalAutofill();
    }
  }

  if (document.readyState === "loading") {
    window.addEventListener("DOMContentLoaded", bootstrapAuthUi);
  } else {
    bootstrapAuthUi();
  }
})();
