/* ==========================================================================
   app.js - small, dependency-free UI helpers shared by every page.
   Nothing here is a security control: all real validation happens on the
   server. This only improves the user experience.
   ========================================================================== */
(function () {
  "use strict";

  /* ------------------------------------------------------------------
     1. Fade out flash messages after 6 seconds
     ------------------------------------------------------------------ */
  function initFlashAutoDismiss() {
    var flashes = document.querySelectorAll(".flash");
    if (!flashes.length) return;

    window.setTimeout(function () {
      Array.prototype.forEach.call(flashes, function (el) {
        el.style.transition = "opacity .4s ease, transform .4s ease";
        el.style.opacity = "0";
        el.style.transform = "translateY(-6px)";
        window.setTimeout(function () {
          if (el.parentNode) el.parentNode.removeChild(el);
        }, 420);
      });
    }, 6000);
  }

  /* ------------------------------------------------------------------
     2. Password strength meter (mirrors the server-side rules)
     ------------------------------------------------------------------ */
  function scorePassword(value) {
    if (!value) return 0;
    var score = 0;
    if (value.length >= 8) score += 1;
    if (/[a-z]/.test(value) && /[A-Z]/.test(value)) score += 1;
    if (/\d/.test(value)) score += 1;
    if (/[^A-Za-z0-9]/.test(value)) score += 1;
    return Math.min(score, 4);
  }

  var LABELS = {
    0: "Too weak",
    1: "Weak",
    2: "Fair",
    3: "Good",
    4: "Strong"
  };

  function initStrengthMeter() {
    var field = document.getElementById("password");
    var meter = document.getElementById("password-strength");
    if (!field || !meter) return;

    var label = meter.querySelector(".strength-text strong");
    meter.hidden = false;

    function update() {
      var value = field.value || "";
      var score = scorePassword(value);
      if (!value) {
        meter.removeAttribute("data-score");
        if (label) label.textContent = "\u2014";
        return;
      }
      meter.setAttribute("data-score", String(score));
      if (label) label.textContent = LABELS[score] || "";
    }

    field.addEventListener("input", update);
    update();
  }

  /* ------------------------------------------------------------------
     3. "Passwords do not match" live hint
     ------------------------------------------------------------------ */
  function initConfirmMatch() {
    var password = document.getElementById("password");
    var confirm = document.getElementById("confirm-password");
    if (!password || !confirm) return;

    function check() {
      var mismatch = confirm.value !== "" && confirm.value !== password.value;
      confirm.setCustomValidity(mismatch ? "Passwords do not match" : "");
      confirm.classList.toggle("input-invalid", mismatch);
    }

    password.addEventListener("input", check);
    confirm.addEventListener("input", check);
  }

  /* ------------------------------------------------------------------
     4. Confirm destructive actions (CSP-safe: no inline onclick)
     ------------------------------------------------------------------ */
  function initConfirmForms() {
    var forms = document.querySelectorAll("form[data-confirm]");
    Array.prototype.forEach.call(forms, function (form) {
      form.addEventListener("submit", function (event) {
        if (!window.confirm(form.getAttribute("data-confirm"))) {
          event.preventDefault();
        }
      });
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    initFlashAutoDismiss();
    initStrengthMeter();
    initConfirmMatch();
    initConfirmForms();
  });
})();
