(function () {
  "use strict";

  var novncBtn = document.getElementById("noVNC_signout_button");
  var novncSecBtn = document.getElementById("noVNC_security_button");
  var splashBtn = document.getElementById("fnxvm_signout_button");
  var splashActions = document.getElementById("fnxvm_auth_actions");
  var target = novncBtn || splashBtn;
  if (!target) {
    return;
  }

  function performSignOut() {
    target.disabled = true;
    fetch("/auth/logout", {
      method: "POST",
      credentials: "same-origin",
      headers: {
        Accept: "application/json",
        "X-Requested-With": "fetch"
      }
    })
      .then(function (response) {
        return response
          .json()
          .catch(function () {
            return {};
          })
          .then(function (data) {
            window.location.replace((data && data.redirect) || "/auth/login?logged_out=1");
          });
      })
      .catch(function () {
        window.location.replace("/auth/logout");
      });
  }

  fetch("/auth/session", {
    method: "GET",
    credentials: "same-origin",
    cache: "no-store",
    headers: {
      Accept: "application/json"
    }
  })
    .then(function (response) {
      if (!response.ok) {
        return null;
      }
      return response.json().catch(function () {
        return null;
      });
    })
    .then(function (data) {
      if (!data || data.authenticated !== true) {
        return;
      }
      if (splashActions) {
        splashActions.removeAttribute("hidden");
      }
      target.classList.remove("noVNC_hidden");
      target.removeAttribute("hidden");
      target.addEventListener("click", function (ev) {
        ev.preventDefault();
        performSignOut();
      });
      if (novncSecBtn) {
        novncSecBtn.classList.remove("noVNC_hidden");
        novncSecBtn.removeAttribute("hidden");
        novncSecBtn.addEventListener("click", function (ev) {
          ev.preventDefault();
          window.location.assign("/auth/security");
        });
      }
    })
    .catch(function () {
      // Leave auth buttons hidden when gate is disabled or unreachable.
    });
})();
