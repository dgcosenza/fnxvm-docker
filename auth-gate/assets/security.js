/* FnxVM Self-Service Passkey, TOTP, Recovery Codes, and Email Security Center */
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
    if (typeof PKC.parseCreationOptionsFromJSON !== "function") {
      PKC.parseCreationOptionsFromJSON = function (json) {
        var copy = Object.assign({}, json);
        if (typeof copy.challenge === "string") {
          copy.challenge = b64UrlToBytes(copy.challenge);
        }
        if (copy.user && typeof copy.user.id === "string") {
          copy.user = Object.assign({}, copy.user, { id: b64UrlToBytes(copy.user.id) });
        }
        if (Array.isArray(copy.excludeCredentials)) {
          copy.excludeCredentials = copy.excludeCredentials.map(function (c) {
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
        if (resp.attestationObject) {
          jsonResp.attestationObject = bytesToB64Url(resp.attestationObject);
        }
        if (typeof resp.getTransports === "function") {
          jsonResp.transports = resp.getTransports();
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

  var alertBox = document.getElementById("sec-alert");
  var emailForm = document.getElementById("email-form");
  var emailInput = document.getElementById("sec-email");
  var totpStatusPill = document.getElementById("totp-status-pill");
  var totpDisabledView = document.getElementById("totp-disabled-view");
  var totpSetupView = document.getElementById("totp-setup-view");
  var totpEnabledView = document.getElementById("totp-enabled-view");
  var totpStartBtn = document.getElementById("totp-start-btn");
  var totpQrImg = document.getElementById("totp-qr-img");
  var totpManualSecret = document.getElementById("totp-manual-secret");
  var totpConfirmForm = document.getElementById("totp-confirm-form");
  var totpConfirmCode = document.getElementById("totp-confirm-code");
  var totpCancelBtn = document.getElementById("totp-cancel-btn");
  var totpRecoveryBox = document.getElementById("totp-recovery-box");
  var totpRecoveryList = document.getElementById("totp-recovery-list");
  var totpCopyCodesBtn = document.getElementById("totp-copy-codes-btn");
  var totpRecoveryCount = document.getElementById("totp-recovery-count");
  var totpRegenForm = document.getElementById("totp-regen-form");
  var totpRegenPw = document.getElementById("totp-regen-password");
  var totpDisableForm = document.getElementById("totp-disable-form");
  var totpDisablePw = document.getElementById("totp-disable-password");
  var passkeyRegForm = document.getElementById("passkey-register-form");
  var passkeyNewName = document.getElementById("passkey-new-name");
  var passkeyUnsupportedNote = document.getElementById("passkey-unsupported-note");
  var passkeyListEl = document.getElementById("passkey-list");

  var state = {
    csrfToken: "",
    rpId: "",
    passkeyUserId: "",
    username: "",
    email: null,
    totpEnabled: false,
    recoveryRemaining: 0,
    webauthnAvailable: document.body.getAttribute("data-webauthn-available") === "1",
    passkeys: [],
    lastRecoveryCodes: []
  };

  function showAlert(kind, msg) {
    if (!alertBox) {
      return;
    }
    var textEl = alertBox.querySelector(".alert-text");
    alertBox.className =
      "mc-alert " + (kind === "success" ? "mc-alert-success" : "mc-alert-error");
    alertBox.setAttribute("role", kind === "success" ? "status" : "alert");
    if (textEl) {
      textEl.textContent = msg;
    } else {
      alertBox.textContent = msg;
    }
    alertBox.hidden = false;
  }

  function formatEpoch(sec) {
    if (!sec) {
      return "Never used";
    }
    try {
      return new Intl.DateTimeFormat("en-US", {
        dateStyle: "medium",
        timeStyle: "short"
      }).format(new Date(sec * 1000));
    } catch (_err) {
      return new Date(sec * 1000).toISOString().slice(0, 10);
    }
  }

  async function apiPost(url, bodyObj) {
    var res = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: {
        Accept: "application/json",
        "Content-Type": "application/json",
        "X-CSRF-Token": state.csrfToken,
        "X-Requested-With": "fetch"
      },
      body: JSON.stringify(bodyObj || {})
    });
    var data = await res.json().catch(function () {
      return {};
    });
    return { ok: res.ok, status: res.status, data: data };
  }

  async function syncAcceptedCredentials(rpId, userId, credentials) {
    if (!window.PublicKeyCredential || !PublicKeyCredential.signalAllAcceptedCredentials) {
      return;
    }
    var ids = credentials.map(function (c) {
      return c.id;
    });
    if (!rpId || !isValidBase64Url(userId) || !ids.every(isValidBase64Url)) {
      return;
    }
    try {
      await PublicKeyCredential.signalAllAcceptedCredentials({
        rpId: rpId,
        userId: userId,
        allAcceptedCredentialIds: ids
      });
    } catch (err) {
      console.warn("SignalAllAcceptedCredentials sync warning:", err);
    }
  }

  async function syncCurrentUserDetails(rpId, userId, name, displayName) {
    if (!window.PublicKeyCredential || !PublicKeyCredential.signalCurrentUserDetails) {
      return;
    }
    if (!rpId || !isValidBase64Url(userId)) {
      return;
    }
    try {
      await PublicKeyCredential.signalCurrentUserDetails({
        rpId: rpId,
        userId: userId,
        name: name,
        displayName: displayName
      });
    } catch (err) {
      console.warn("SignalCurrentUserDetails sync warning:", err);
    }
  }

  function showRecoveryCodes(codes) {
    state.lastRecoveryCodes = Array.isArray(codes) ? codes : [];
    if (!totpRecoveryList || !totpRecoveryBox) {
      return;
    }
    while (totpRecoveryList.firstChild) {
      totpRecoveryList.removeChild(totpRecoveryList.firstChild);
    }
    state.lastRecoveryCodes.forEach(function (code) {
      var item = document.createElement("code");
      item.className = "mc-recovery-code";
      item.textContent = code;
      totpRecoveryList.appendChild(item);
    });
    totpRecoveryBox.hidden = state.lastRecoveryCodes.length === 0;
  }

  function renderTotpState() {
    if (totpStatusPill) {
      totpStatusPill.textContent = state.totpEnabled ? "Enabled" : "Disabled (optional)";
      totpStatusPill.classList.toggle("is-on", state.totpEnabled);
    }
    if (totpDisabledView) {
      totpDisabledView.hidden = state.totpEnabled;
    }
    if (totpEnabledView) {
      totpEnabledView.hidden = !state.totpEnabled;
    }
    if (state.totpEnabled && totpSetupView) {
      totpSetupView.hidden = true;
    }
    if (totpRecoveryCount) {
      totpRecoveryCount.textContent =
        "Recovery codes remaining: " + String(state.recoveryRemaining);
    }
  }

  function makeKeySvg() {
    var ns = "http://www.w3.org/2000/svg";
    var svg = document.createElementNS(ns, "svg");
    svg.setAttribute("width", "18");
    svg.setAttribute("height", "18");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "2");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    var path = document.createElementNS(ns, "path");
    path.setAttribute(
      "d",
      "M2 18v3c0 .6.4 1 1 1h4v-3h3v-3h2l1.4-1.4a6.5 6.5 0 1 0-4-4Z"
    );
    var circle = document.createElementNS(ns, "circle");
    circle.setAttribute("cx", "16.5");
    circle.setAttribute("cy", "7.5");
    circle.setAttribute("r", ".5");
    circle.setAttribute("fill", "currentColor");
    svg.appendChild(path);
    svg.appendChild(circle);
    return svg;
  }

  function renderPasskeys() {
    if (!passkeyListEl) {
      return;
    }
    while (passkeyListEl.firstChild) {
      passkeyListEl.removeChild(passkeyListEl.firstChild);
    }
    if (!state.passkeys || state.passkeys.length === 0) {
      var empty = document.createElement("p");
      empty.className = "mc-helper-text";
      empty.textContent = "No passkeys registered yet. Password login continues to work normally.";
      passkeyListEl.appendChild(empty);
      return;
    }
    state.passkeys.forEach(function (pk) {
      var row = document.createElement("div");
      row.className = "mc-passkey-row";

      var info = document.createElement("div");
      info.className = "mc-passkey-info";

      var iconBox = document.createElement("div");
      iconBox.className = "mc-passkey-icon";
      iconBox.appendChild(makeKeySvg());

      var copy = document.createElement("div");
      var nameEl = document.createElement("div");
      nameEl.className = "mc-passkey-name";
      nameEl.textContent = pk.name || "Passkey";

      var metaEl = document.createElement("div");
      metaEl.className = "mc-passkey-meta";
      metaEl.textContent =
        "Registered: " +
        formatEpoch(pk.created_at) +
        " | Last used: " +
        formatEpoch(pk.last_used_at);

      copy.appendChild(nameEl);
      copy.appendChild(metaEl);
      info.appendChild(iconBox);
      info.appendChild(copy);

      var actions = document.createElement("div");
      actions.className = "mc-passkey-actions";

      function showDefaultActions() {
        while (actions.firstChild) {
          actions.removeChild(actions.firstChild);
        }
        var renameBtn = document.createElement("button");
        renameBtn.type = "button";
        renameBtn.className = "mc-mini-btn";
        renameBtn.textContent = "Rename";
        renameBtn.addEventListener("click", showRenameControls);

        var deleteBtn = document.createElement("button");
        deleteBtn.type = "button";
        deleteBtn.className = "mc-mini-btn mc-mini-btn-danger";
        deleteBtn.textContent = "Delete";
        deleteBtn.addEventListener("click", showDeleteConfirm);

        actions.appendChild(renameBtn);
        actions.appendChild(deleteBtn);
      }

      function showRenameControls() {
        while (actions.firstChild) {
          actions.removeChild(actions.firstChild);
        }
        var inlineForm = document.createElement("form");
        inlineForm.className = "mc-rename-inline";

        var input = document.createElement("input");
        input.type = "text";
        input.className = "mc-mini-input";
        input.maxLength = 64;
        input.value = pk.name || "Passkey";
        input.setAttribute("aria-label", "New passkey label");

        var saveBtn = document.createElement("button");
        saveBtn.type = "submit";
        saveBtn.className = "mc-mini-btn";
        saveBtn.textContent = "Save";

        var cancelBtn = document.createElement("button");
        cancelBtn.type = "button";
        cancelBtn.className = "mc-mini-btn";
        cancelBtn.textContent = "Cancel";
        cancelBtn.addEventListener("click", showDefaultActions);

        inlineForm.addEventListener("submit", async function (ev) {
          ev.preventDefault();
          var nextName = input.value.trim();
          if (!nextName) {
            input.focus();
            return;
          }
          var res = await apiPost("/auth/security/passkeys/rename", {
            id: pk.id,
            name: nextName
          });
          if (!res.ok) {
            showAlert("error", (res.data && res.data.error) || "Operation failed. Please try again.");
            return;
          }
          showAlert("success", "Passkey label updated.");
          await loadState(false);
        });

        inlineForm.appendChild(input);
        inlineForm.appendChild(saveBtn);
        inlineForm.appendChild(cancelBtn);
        actions.appendChild(inlineForm);
        input.focus();
        input.select();
      }

      function showDeleteConfirm() {
        while (actions.firstChild) {
          actions.removeChild(actions.firstChild);
        }
        var confirmBtn = document.createElement("button");
        confirmBtn.type = "button";
        confirmBtn.className = "mc-mini-btn mc-mini-btn-danger";
        confirmBtn.textContent = "Confirm Delete";
        confirmBtn.addEventListener("click", async function () {
          confirmBtn.disabled = true;
          var res = await apiPost("/auth/security/passkeys/delete", { id: pk.id });
          if (!res.ok) {
            showAlert("error", (res.data && res.data.error) || "Operation failed. Please try again.");
            showDefaultActions();
            return;
          }
          showAlert("success", "Passkey deleted.");
          await loadState(true);
        });

        var cancelBtn = document.createElement("button");
        cancelBtn.type = "button";
        cancelBtn.className = "mc-mini-btn";
        cancelBtn.textContent = "Cancel";
        cancelBtn.addEventListener("click", showDefaultActions);

        actions.appendChild(confirmBtn);
        actions.appendChild(cancelBtn);
        confirmBtn.focus();
      }

      showDefaultActions();
      row.appendChild(info);
      row.appendChild(actions);
      passkeyListEl.appendChild(row);
    });
  }

  async function loadState(shouldSyncSignals) {
    var res = await fetch("/auth/security/state", {
      method: "GET",
      credentials: "same-origin",
      cache: "no-store",
      headers: { Accept: "application/json" }
    });
    if (res.status === 401) {
      window.location.replace("/auth/login?next=%2Fauth%2Fsecurity");
      return;
    }
    if (!res.ok) {
      showAlert("error", "Operation failed. Please try again.");
      return;
    }
    var data = await res.json();
    state.csrfToken = data.csrf_token || "";
    state.rpId = data.rpId || "";
    state.passkeyUserId = data.passkeyUserId || "";
    state.username = data.username || "";
    state.email = data.email || null;
    state.totpEnabled = Boolean(data.totp_enabled);
    state.recoveryRemaining = data.recovery_codes_remaining || 0;
    state.webauthnAvailable = Boolean(data.webauthn_available);
    state.passkeys = Array.isArray(data.passkeys) ? data.passkeys : [];

    if (emailInput) {
      emailInput.value = state.email || "";
    }
    renderTotpState();
    renderPasskeys();

    if (shouldSyncSignals && state.rpId) {
      await syncAcceptedCredentials(state.rpId, state.passkeyUserId, state.passkeys);
    }
  }

  if (emailForm && emailInput) {
    emailForm.addEventListener("submit", async function (ev) {
      ev.preventDefault();
      var res = await apiPost("/auth/security/email", {
        email: emailInput.value.trim()
      });
      if (!res.ok) {
        showAlert("error", (res.data && res.data.error) || "Operation failed. Please try again.");
        return;
      }
      state.email = res.data.email || null;
      showAlert("success", "Login email alias updated successfully.");
      await syncCurrentUserDetails(
        res.data.rpId || state.rpId,
        res.data.passkeyUserId || state.passkeyUserId,
        state.email || state.username,
        state.username
      );
    });
  }

  if (totpStartBtn) {
    totpStartBtn.addEventListener("click", async function () {
      var res = await apiPost("/auth/security/totp/start", {});
      if (!res.ok) {
        showAlert("error", (res.data && res.data.error) || "Operation failed. Please try again.");
        return;
      }
      if (totpQrImg) {
        totpQrImg.src = res.data.qr_svg_data_uri || "";
      }
      if (totpManualSecret) {
        totpManualSecret.textContent = res.data.secret || "";
      }
      if (totpDisabledView) {
        totpDisabledView.hidden = true;
      }
      if (totpSetupView) {
        totpSetupView.hidden = false;
      }
      if (totpConfirmCode) {
        totpConfirmCode.value = "";
        totpConfirmCode.focus();
      }
    });
  }

  if (totpCancelBtn) {
    totpCancelBtn.addEventListener("click", function () {
      if (totpSetupView) {
        totpSetupView.hidden = true;
      }
      if (totpDisabledView) {
        totpDisabledView.hidden = false;
      }
    });
  }

  if (totpConfirmForm && totpConfirmCode) {
    totpConfirmForm.addEventListener("submit", async function (ev) {
      ev.preventDefault();
      var res = await apiPost("/auth/security/totp/confirm", {
        code: totpConfirmCode.value.trim()
      });
      if (!res.ok) {
        showAlert("error", (res.data && res.data.error) || "Operation failed. Please try again.");
        return;
      }
      showRecoveryCodes(res.data.recovery_codes);
      showAlert("success", "2FA TOTP enabled. Save your recovery codes now.");
      await loadState(false);
    });
  }

  if (totpCopyCodesBtn) {
    totpCopyCodesBtn.addEventListener("click", function () {
      if (!state.lastRecoveryCodes.length || !navigator.clipboard) {
        return;
      }
      navigator.clipboard
        .writeText(state.lastRecoveryCodes.join("\n"))
        .then(function () {
          showAlert("success", "Recovery codes copied to clipboard.");
        })
        .catch(function () {});
    });
  }

  if (totpRegenForm && totpRegenPw) {
    totpRegenForm.addEventListener("submit", async function (ev) {
      ev.preventDefault();
      var res = await apiPost("/auth/security/totp/recovery/regenerate", {
        password: totpRegenPw.value
      });
      totpRegenPw.value = "";
      if (!res.ok) {
        showAlert("error", (res.data && res.data.error) || "Operation failed. Please try again.");
        return;
      }
      showRecoveryCodes(res.data.recovery_codes);
      showAlert("success", "Generated 8 new recovery codes. Previous unused codes are now invalid.");
      await loadState(false);
    });
  }

  if (totpDisableForm && totpDisablePw) {
    totpDisableForm.addEventListener("submit", async function (ev) {
      ev.preventDefault();
      var res = await apiPost("/auth/security/totp/disable", {
        password: totpDisablePw.value
      });
      totpDisablePw.value = "";
      if (!res.ok) {
        showAlert("error", (res.data && res.data.error) || "Operation failed. Please try again.");
        return;
      }
      if (totpRecoveryBox) {
        totpRecoveryBox.hidden = true;
      }
      showAlert("success", "2FA TOTP disabled.");
      await loadState(false);
    });
  }

  if (passkeyRegForm) {
    passkeyRegForm.addEventListener("submit", async function (ev) {
      ev.preventDefault();
      if (!state.webauthnAvailable || !ensureWebAuthnHelpers()) {
        return;
      }
      var optRes = await apiPost("/auth/security/passkeys/register/options", {});
      if (!optRes.ok) {
        showAlert("error", (optRes.data && optRes.data.error) || "Operation failed. Please try again.");
        return;
      }
      var publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(optRes.data.options);
      var credential;
      try {
        credential = await navigator.credentials.create({ publicKey: publicKey });
      } catch (err) {
        if (err && err.name === "InvalidStateError") {
          showAlert("error", "A passkey already exists on this authenticator for this account.");
        } else if (err && (err.name === "NotAllowedError" || err.name === "AbortError")) {
          showAlert("error", "Passkey registration cancelled.");
        } else if (err && err.name === "SecurityError") {
          showAlert("error", "Passkeys require HTTPS or localhost with a matching domain name.");
        } else {
          showAlert("error", "Operation failed. Please try again.");
        }
        return;
      }
      if (!credential) {
        return;
      }
      var encoded = credential.toJSON();
      try {
        var verRes = await apiPost("/auth/security/passkeys/register/verify", {
          challenge_id: optRes.data.challenge_id,
          name: passkeyNewName ? passkeyNewName.value.trim() : "",
          credential: encoded
        });
        if (!verRes.ok) {
          if (
            window.PublicKeyCredential &&
            PublicKeyCredential.signalUnknownCredential &&
            publicKey.rp &&
            publicKey.rp.id &&
            isValidBase64Url(encoded.id)
          ) {
            try {
              await PublicKeyCredential.signalUnknownCredential({
                rpId: publicKey.rp.id,
                credentialId: encoded.id
              });
            } catch (sigErr) {
              console.warn("SignalUnknownCredential warning:", sigErr);
            }
          }
          showAlert("error", (verRes.data && verRes.data.error) || "Operation failed. Please try again.");
          return;
        }
        if (passkeyNewName) {
          passkeyNewName.value = "";
        }
        showAlert("success", "Passkey registered successfully.");
        await loadState(true);
      } catch (_netErr) {
        if (
          window.PublicKeyCredential &&
          PublicKeyCredential.signalUnknownCredential &&
          publicKey.rp &&
          publicKey.rp.id &&
          isValidBase64Url(encoded.id)
        ) {
          try {
            await PublicKeyCredential.signalUnknownCredential({
              rpId: publicKey.rp.id,
              credentialId: encoded.id
            });
          } catch (sigErr) {
            console.warn("SignalUnknownCredential warning:", sigErr);
          }
        }
        showAlert("error", "Operation failed. Please try again.");
      }
    });
  }

  async function initSecurityCenter() {
    await loadState(true);
    var canRegisterPasskey = false;
    if (state.webauthnAvailable && ensureWebAuthnHelpers()) {
      try {
        var capabilities = await PublicKeyCredential.getClientCapabilities();
        canRegisterPasskey = Boolean(
          capabilities.passkeyPlatformAuthenticator || capabilities.conditionalGet
        );
      } catch (_err) {
        canRegisterPasskey = Boolean(window.PublicKeyCredential);
      }
    }
    if (passkeyRegForm) {
      passkeyRegForm.hidden = !canRegisterPasskey;
    }
    if (passkeyUnsupportedNote) {
      passkeyUnsupportedNote.hidden = canRegisterPasskey;
    }
  }

  if (document.readyState === "loading") {
    window.addEventListener("DOMContentLoaded", initSecurityCenter);
  } else {
    initSecurityCenter();
  }
})();
