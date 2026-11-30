// Crosshair + tooltip for the server-rendered trend charts on the Images page.
// The SVG is complete without this script; this only adds the hover layer.
// Data comes from the figure's data-series attribute; all text is set with
// textContent, never innerHTML.
(function () {
  "use strict";
  var SEVS = ["Critical", "High", "Medium", "Low"];
  var NS = "http://www.w3.org/2000/svg";

  function fmtDate(iso) {
    var d = new Date(iso);
    return d.toLocaleString(undefined, {
      year: "numeric", month: "short", day: "numeric",
      hour: "2-digit", minute: "2-digit", timeZone: "UTC", timeZoneName: "short"
    });
  }

  function init(fig) {
    if (fig.dataset.trendReady) return;
    var svgs = Array.prototype.slice.call(fig.querySelectorAll(".trend-svg"));
    var tip = fig.querySelector(".trend-tip");
    if (!svgs.length || !tip) return;
    var series;
    try { series = JSON.parse(fig.dataset.series || "[]"); } catch (e) { return; }
    if (!series.length) return;
    fig.dataset.trendReady = "1";

    // All panels share the same x geometry.
    var ml = +svgs[0].dataset.ml, pw = +svgs[0].dataset.pw;
    var ts = series.map(function (p) { return Date.parse(p.t); });
    var t0 = ts[0], t1 = ts[ts.length - 1], span = (t1 - t0) || 1;
    var xs = ts.map(function (t) { return t1 === t0 ? ml + pw / 2 : ml + (t - t0) / span * pw; });

    // One crosshair per panel, moved together.
    var crosses = svgs.map(function (svg) {
      var mt = +svg.dataset.mt, ph = +svg.dataset.ph;
      var c = document.createElementNS(NS, "line");
      c.setAttribute("class", "trend-cross");
      c.setAttribute("y1", mt);
      c.setAttribute("y2", mt + ph);
      c.style.display = "none";
      svg.insertBefore(c, svg.querySelector(".trend-hit"));
      return c;
    });
    var svg = svgs[0]; // anchor for positioning

    // Build the tooltip skeleton once.
    tip.textContent = "";
    var dateEl = document.createElement("div");
    dateEl.className = "trend-tip-date";
    tip.appendChild(dateEl);
    var valEls = {};
    SEVS.forEach(function (s) {
      var row = document.createElement("div");
      row.className = "trend-tip-row";
      var key = document.createElement("span");
      key.className = "trend-tip-key trend-swatch-" + s.toLowerCase();
      var val = document.createElement("b");
      var name = document.createElement("span");
      name.textContent = s;
      row.appendChild(key); row.appendChild(val); row.appendChild(name);
      tip.appendChild(row);
      valEls[s] = val;
    });

    var current = -1;

    function show(i) {
      current = i;
      var p = series[i];
      crosses.forEach(function (c) {
        c.setAttribute("x1", xs[i]);
        c.setAttribute("x2", xs[i]);
        c.style.display = "";
      });
      dateEl.textContent = fmtDate(p.t);
      SEVS.forEach(function (s) { valEls[s].textContent = Number(p[s] || 0).toLocaleString(); });
      tip.hidden = false;
      // Position: convert the viewBox x to pixels inside the figure.
      var box = svg.getBoundingClientRect(), fbox = fig.getBoundingClientRect();
      var scale = box.width / svg.viewBox.baseVal.width;
      var px = box.left - fbox.left + xs[i] * scale;
      var py = box.top - fbox.top + (+svg.dataset.mt) * scale;
      var tw = tip.offsetWidth;
      var left = px + 12;
      if (left + tw > fbox.width - 4) left = px - 12 - tw;
      tip.style.left = Math.max(4, left) + "px";
      tip.style.top = py + "px";
    }

    function hide() {
      current = -1;
      crosses.forEach(function (c) { c.style.display = "none"; });
      tip.hidden = true;
    }

    function nearest(target, clientX) {
      var pt = target.createSVGPoint();
      pt.x = clientX; pt.y = 0;
      var x = pt.matrixTransform(target.getScreenCTM().inverse()).x;
      var best = 0;
      for (var i = 1; i < xs.length; i++) {
        if (Math.abs(xs[i] - x) < Math.abs(xs[best] - x)) best = i;
      }
      return best;
    }

    svgs.forEach(function (s) {
      s.addEventListener("pointermove", function (e) { show(nearest(s, e.clientX)); });
      s.addEventListener("pointerleave", hide);
      s.addEventListener("focus", function () { show(current < 0 ? series.length - 1 : current); });
      s.addEventListener("blur", hide);
      s.addEventListener("keydown", function (e) {
        if (e.key === "ArrowLeft" && current > 0) { show(current - 1); e.preventDefault(); }
        else if (e.key === "ArrowRight" && current < series.length - 1) { show(current + 1); e.preventDefault(); }
        else if (e.key === "Home") { show(0); e.preventDefault(); }
        else if (e.key === "End") { show(series.length - 1); e.preventDefault(); }
        else if (e.key === "Escape") { hide(); }
      });
    });
  }

  function initAll() {
    document.querySelectorAll(".trend-chart").forEach(init);
  }

  // Zensical/Material instant navigation swaps pages without a full load.
  if (typeof window.document$ !== "undefined" && window.document$.subscribe) {
    window.document$.subscribe(initAll);
  } else if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initAll);
  } else {
    initAll();
  }
})();
