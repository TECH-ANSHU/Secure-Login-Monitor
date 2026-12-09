/* ==========================================================================
   dashboard.js - live admin dashboard.
   Polls the Flask JSON APIs every 5 seconds and updates the stat cards, the
   three Chart.js charts and the "recent alerts" table without reloading.
   ========================================================================== */
(function () {
  "use strict";

  var REFRESH_MS = 5000;
  var charts = {};
  var timer = null;

  var COLORS = {
    success: "#34d399",
    failed: "#f87171",
    cyan: "#22d3ee",
    blue: "#3b82f6",
    amber: "#fbbf24",
    purple: "#a78bfa",
    grid: "rgba(148, 163, 184, .14)",
    text: "#a9b8cf"
  };

  /* ------------------------------------------------------------------
     Helpers
     ------------------------------------------------------------------ */
  function getJSON(url) {
    return fetch(url, {
      headers: { "Accept": "application/json" },
      credentials: "same-origin"
    }).then(function (response) {
      if (!response.ok) throw new Error("HTTP " + response.status);
      return response.json();
    });
  }

  function setText(selector, value) {
    var el = document.querySelector(selector);
    if (el) el.textContent = value;
  }

  function setLive(online) {
    var dot = document.querySelector("[data-live-status]");
    var label = document.querySelector("[data-live-label]");
    if (dot) dot.classList.toggle("is-offline", !online);
    if (label) label.textContent = online ? "live" : "reconnecting…";
  }

  /* Chart.js does not wrap long axis labels, so shorten them for the bars. */
  function shortLabel(text, max) {
    max = max || 16;
    return text.length > max ? text.slice(0, max - 1) + "\u2026" : text;
  }

  /* ------------------------------------------------------------------
     Stat cards
     ------------------------------------------------------------------ */
  function updateStats(stats) {
    Object.keys(stats).forEach(function (key) {
      setText('[data-stat="' + key + '"]', stats[key]);
    });
  }

  /* ------------------------------------------------------------------
     Charts
     ------------------------------------------------------------------ */
  function chartOptions(extra) {
    var base = {
      responsive: true,
      maintainAspectRatio: false,
      animation: { duration: 350 },
      plugins: {
        legend: {
          labels: { color: COLORS.text, boxWidth: 10, boxHeight: 10, usePointStyle: true }
        }
      }
    };
    return Object.assign(base, extra || {});
  }

  function buildOutcomeChart(stats) {
    var canvas = document.getElementById("chart-outcome");
    if (!canvas || charts.outcome) return;
    charts.outcome = new Chart(canvas, {
      type: "doughnut",
      data: {
        labels: ["Success", "Failed"],
        datasets: [{
          data: [stats.successes, stats.failures],
          backgroundColor: [COLORS.success, COLORS.failed],
          borderWidth: 0,
          hoverOffset: 6
        }]
      },
      options: chartOptions({ cutout: "62%" })
    });
  }

  function buildActivityChart(activity) {
    var canvas = document.getElementById("chart-activity");
    if (!canvas || charts.activity) return;
    charts.activity = new Chart(canvas, {
      type: "line",
      data: {
        labels: activity.labels,
        datasets: [
          {
            label: "Success",
            data: activity.success,
            borderColor: COLORS.success,
            backgroundColor: "rgba(52, 211, 153, .12)",
            fill: true,
            tension: 0.35,
            pointRadius: 0,
            borderWidth: 2
          },
          {
            label: "Failed",
            data: activity.failed,
            borderColor: COLORS.failed,
            backgroundColor: "rgba(248, 113, 113, .12)",
            fill: true,
            tension: 0.35,
            pointRadius: 0,
            borderWidth: 2
          }
        ]
      },
      options: chartOptions({
        interaction: { intersect: false, mode: "index" },
        scales: {
          x: {
            grid: { color: COLORS.grid },
            ticks: { color: COLORS.text, maxTicksLimit: 8, font: { size: 10 } }
          },
          y: {
            beginAtZero: true,
            grid: { color: COLORS.grid },
            ticks: { color: COLORS.text, precision: 0, font: { size: 10 } }
          }
        }
      })
    });
  }

  function buildAlertsChart(distribution) {
    var canvas = document.getElementById("chart-alerts");
    if (!canvas || charts.alertsChart) return;
    var labels = distribution.by_type.map(function (item) { return shortLabel(item.label); });
    var values = distribution.by_type.map(function (item) { return item.count; });

    charts.alertsChart = new Chart(canvas, {
      type: "bar",
      data: {
        labels: labels.length ? labels : ["No alerts yet"],
        datasets: [{
          label: "Alerts",
          data: values.length ? values : [0],
          backgroundColor: [COLORS.failed, COLORS.amber, COLORS.cyan, COLORS.blue,
                            COLORS.purple, "#60a5fa", "#f472b6", "#a3e635"],
          borderRadius: 6,
          maxBarThickness: 26
        }]
      },
      options: chartOptions({
        indexAxis: "y",
        plugins: { legend: { display: false } },
        scales: {
          x: {
            beginAtZero: true,
            grid: { color: COLORS.grid },
            ticks: { color: COLORS.text, precision: 0, font: { size: 10 } }
          },
          y: {
            grid: { display: false },
            ticks: { color: COLORS.text, font: { size: 10 } }
          }
        }
      })
    });
  }

  /* ------------------------------------------------------------------
     Recent alerts table (built with DOM APIs, never innerHTML)
     ------------------------------------------------------------------ */
  function severityClass(severity) {
    if (severity === "High") return "danger";
    if (severity === "Medium") return "warning";
    return "info";
  }

  function renderRecentAlerts(rows) {
    var tbody = document.querySelector("[data-recent-alerts]");
    if (!tbody) return;

    while (tbody.firstChild) tbody.removeChild(tbody.firstChild);

    if (!rows.length) {
      var emptyRow = document.createElement("tr");
      var cell = document.createElement("td");
      cell.colSpan = 5;
      cell.className = "empty-state";
      cell.textContent = "No alerts yet — the rule engine is watching.";
      emptyRow.appendChild(cell);
      tbody.appendChild(emptyRow);
      return;
    }

    rows.forEach(function (alert) {
      var tr = document.createElement("tr");

      var time = document.createElement("td");
      time.className = "nowrap";
      time.textContent = alert.time_local;

      var rule = document.createElement("td");
      rule.textContent = alert.label;

      var severity = document.createElement("td");
      var badge = document.createElement("span");
      badge.className = "badge badge-" + severityClass(alert.severity);
      badge.textContent = alert.severity;
      severity.appendChild(badge);

      var ip = document.createElement("td");
      ip.className = "mono";
      ip.textContent = alert.ip_address;

      var status = document.createElement("td");
      var statusBadge = document.createElement("span");
      statusBadge.className = "badge badge-" + (alert.status === "Resolved" ? "success" : "muted");
      statusBadge.textContent = alert.status;
      status.appendChild(statusBadge);

      tr.appendChild(time);
      tr.appendChild(rule);
      tr.appendChild(severity);
      tr.appendChild(ip);
      tr.appendChild(status);
      tbody.appendChild(tr);
    });
  }

  /* ------------------------------------------------------------------
     Polling loop
     ------------------------------------------------------------------ */
  function refresh() {
    return Promise.all([
      getJSON("/api/dashboard/stats"),
      getJSON("/api/dashboard/activity"),
      getJSON("/api/dashboard/alerts")
    ]).then(function (results) {
      var stats = results[0];
      var activity = results[1];
      var alertData = results[2];

      updateStats(stats);

      if (!charts.outcome) buildOutcomeChart(stats);
      if (!charts.activity) buildActivityChart(activity);
      if (!charts.alertsChart) buildAlertsChart(alertData);

      if (charts.outcome) {
        charts.outcome.data.datasets[0].data = [stats.successes, stats.failures];
        charts.outcome.update();
      }
      if (charts.activity) {
        charts.activity.data.labels = activity.labels;
        charts.activity.data.datasets[0].data = activity.success;
        charts.activity.data.datasets[1].data = activity.failed;
        charts.activity.update();
      }
      if (charts.alertsChart) {
        charts.alertsChart.data.labels = alertData.by_type.length
          ? alertData.by_type.map(function (i) { return shortLabel(i.label); })
          : ["No alerts yet"];
        charts.alertsChart.data.datasets[0].data = alertData.by_type.length
          ? alertData.by_type.map(function (i) { return i.count; })
          : [0];
        charts.alertsChart.update();
      }

      renderRecentAlerts(alertData.recent || []);
      setLive(true);
    }).catch(function () {
      setLive(false);
    });
  }

  function start() {
    refresh();
    if (timer) window.clearInterval(timer);
    timer = window.setInterval(refresh, REFRESH_MS);
  }

  document.addEventListener("DOMContentLoaded", function () {
    if (!document.getElementById("chart-outcome")) return;   // not the dashboard
    start();

    // Do not poll a hidden tab: saves resources and keeps the demo clean.
    document.addEventListener("visibilitychange", function () {
      if (document.hidden) {
        window.clearInterval(timer);
        timer = null;
      } else if (!timer) {
        start();
      }
    });
  });
})();
