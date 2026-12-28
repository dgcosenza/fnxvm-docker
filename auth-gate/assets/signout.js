(function () {
  "use strict";

  var novncBtn = document.getElementById("noVNC_signout_button");
  var splashBtn = document.getElementById("fnxvm_signout_button");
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
        "Accept": "application/json",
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
      "Accept": "application/json"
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
      target.classList.remove("noVNC_hidden");
      target.removeAttribute("hidden");
      target.addEventListener("click", function (ev) {
        ev.preventDefault();
        performSignOut();
      });
    })
    .catch(function () {
      // Leave Sign out button hidden when gate is disabled or unreachable
    });
})();
