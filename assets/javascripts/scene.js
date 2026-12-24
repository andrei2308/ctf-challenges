/* =============================================================================
   Home page night scene. Progressive enhancement over the static ASCII art in
   index.md (drawn by scripts/ascii_scene.py):
   - the moon shows tonight's phase
   - more windows light up as the visitor's night goes on
   - the cat wakes up when the pointer reaches it
   ========================================================================== */
(function () {
  "use strict";

  // moon geometry, same numbers as scripts/ascii_scene.py
  var MOON = { x: 124, y: 7.5, r: 7.2, stretch: 2.1 };
  var DAY = 86400000;
  var SYNODIC = 29.530588853;
  var NEW_MOON = Date.UTC(2000, 0, 6, 18, 14);

  // share of windows lit at each local hour, 0h to 23h
  var LIT = [0.34, 0.38, 0.36, 0.28, 0.18, 0.1, 0.06, 0.05, 0.04, 0.04, 0.04, 0.04,
             0.04, 0.04, 0.04, 0.05, 0.06, 0.08, 0.12, 0.16, 0.2, 0.24, 0.28, 0.31];

  function drawMoon(pre, now) {
    var phase = ((now - NEW_MOON) / DAY / SYNODIC) % 1; // 0 new, 0.5 full
    var edge = Math.cos(2 * Math.PI * phase);
    function lit(x, y) {
      var u = (x - MOON.x) / MOON.stretch / MOON.r;
      var v = (y - MOON.y) / MOON.r;
      var w = Math.sqrt(Math.max(0, 1 - v * v));
      return phase < 0.5 ? u > edge * w : u < -edge * w;
    }

    var x = 0, y = 0;
    Array.prototype.slice.call(pre.childNodes).forEach(function (node) {
      var text = node.textContent;
      if (node.className === "m") {
        var parts = document.createDocumentFragment();
        var run = null;
        for (var i = 0; i < text.length; i++) {
          var name = lit(x + i, y) ? "m" : "m m--dark";
          if (!run || run.className !== name) {
            run = document.createElement("i");
            run.className = name;
            parts.appendChild(run);
          }
          run.textContent += text[i];
        }
        pre.replaceChild(parts, node);
      }
      var lines = text.split("\n");
      y += lines.length - 1;
      x = lines.length > 1 ? lines[lines.length - 1].length : x + text.length;
    });
  }

  // stable 0..1 value per window and night
  function rank(i, night) {
    var h = Math.imul(i + 1, 2654435761) ^ Math.imul(night, 1597334677);
    h = Math.imul(h ^ (h >>> 15), 2246822519);
    h = Math.imul(h ^ (h >>> 13), 3266489917);
    return ((h ^ (h >>> 16)) >>> 0) / 4294967296;
  }

  function lightWindows(windows) {
    var now = new Date();
    var h = now.getHours();
    var share = LIT[h] + (LIT[(h + 1) % 24] - LIT[h]) * now.getMinutes() / 60;
    // a night runs noon to noon, so the pattern does not reshuffle at midnight
    var night = Math.floor((now.getTime() - now.getTimezoneOffset() * 60000 - DAY / 2) / DAY);
    windows.forEach(function (el, i) {
      var on = rank(i, night) < share;
      el.className = on ? "l" : "b";
      el.textContent = on ? "#" : ".";
    });
  }

  function wakeableCat(pre) {
    var cat = Array.prototype.slice.call(pre.querySelectorAll(".c"));
    var eyes = cat.filter(function (el) { return el.textContent === "-.-"; })[0];
    if (!eyes) return;
    var timer = 0;

    function near(e) {
      var pad = 8;
      var boxes = cat.map(function (el) { return el.getBoundingClientRect(); });
      function edge(fn, side) { return fn.apply(null, boxes.map(function (b) { return b[side]; })); }
      return e.clientX > edge(Math.min, "left") - pad && e.clientX < edge(Math.max, "right") + pad &&
             e.clientY > edge(Math.min, "top") - pad && e.clientY < edge(Math.max, "bottom") + pad;
    }
    function wake() { clearTimeout(timer); timer = 0; eyes.textContent = "o.o"; }
    function doze(ms) {
      if (timer || eyes.textContent === "-.-") return;
      timer = setTimeout(function () { timer = 0; eyes.textContent = "-.-"; }, ms);
    }

    pre.addEventListener("pointermove", function (e) {
      if (e.pointerType === "touch") return;
      if (near(e)) wake(); else doze(900);
    });
    pre.addEventListener("pointerleave", function (e) { if (e.pointerType !== "touch") doze(900); });
    pre.addEventListener("pointerdown", function (e) {
      if (near(e)) { wake(); if (e.pointerType === "touch") doze(2500); }
    });
  }

  function init() {
    var pre = document.querySelector(".nightscape pre");
    if (!pre) return;
    drawMoon(pre, Date.now());
    var windows = Array.prototype.filter.call(pre.querySelectorAll(".b, .l"), function (el) {
      return el.textContent === "." || el.textContent === "#";
    });
    lightWindows(windows);
    setInterval(function () { lightWindows(windows); }, 60000);
    wakeableCat(pre);
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
