(function () {
  "use strict";

  var form = document.getElementById("login-form");
  var usernameInput = document.getElementById("username");
  var passwordInput = document.getElementById("password");
  var durationSelect = document.getElementById("duration");
  var nextInput = document.getElementById("next-input");
  var toggleBtn = document.getElementById("toggle-password");
  var submitBtn = document.getElementById("submit-btn");
  var alertBox = document.getElementById("login-alert");

  if (!form || !usernameInput || !passwordInput || !submitBtn) {
    return;
  }

  var submitLabel = submitBtn.querySelector(".submit-label");
  var submitArrow = submitBtn.querySelector(".submit-arrow");
  var submitSpinner = submitBtn.querySelector(".submit-spinner");
  var idleLabel = submitLabel ? submitLabel.textContent.trim() : "Sign in to FNXVM";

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
    setElHidden(submitArrow, isLoading);
    setElHidden(submitSpinner, !isLoading);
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
      showAlert("error", "Please enter your username and password.");
      if (!username) {
        usernameInput.focus();
      } else {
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
        "Accept": "application/json",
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
})();
