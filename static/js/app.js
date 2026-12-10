/* VelosifyCredit small progressive enhancements.
   Everything here is optional: every form and link works with JS disabled. */
(function () {
  "use strict";

  /* ---- Copy buttons --------------------------------------------------
     <button data-copy="#target"> copies the target's text. Without JS the
     text is still there and selectable (the box is user-select: all). */
  document.querySelectorAll("[data-copy]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var target = document.querySelector(btn.getAttribute("data-copy"));
      if (!target) return;
      var text = target.textContent.trim();
      var label = btn.textContent;
      function done() {
        btn.textContent = btn.getAttribute("data-copied") || "Copied";
        setTimeout(function () { btn.textContent = label; }, 1800);
      }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(done, function () {
          window.getSelection().selectAllChildren(target);
        });
      } else {
        window.getSelection().selectAllChildren(target);
      }
    });
  });

  /* ---- Keep the bottom tab bar on the bottom (iOS Safari) ------------
     iPhone Safari can leave a position:fixed bar stranded partway up the
     screen, with the page showing underneath it. It happens after the
     camera, the photo picker or the keyboard closes, or as the floating
     address bar shrinks and grows, because Safari keeps laying the page out
     for the old, shorter screen. visualViewport always knows the real
     visible area, so the bar is nudged down by the difference. While the
     keyboard is up the bar steps out of the way entirely. */
  (function () {
    var vv = window.visualViewport;
    var bars = document.querySelectorAll(".app-tabs");
    if (!vv || !bars.length) return;
    var queued = false;
    function place() {
      queued = false;
      var gap = Math.round(vv.height + vv.offsetTop - window.innerHeight);
      var keyboard = vv.height < window.innerHeight * 0.72 && document.activeElement &&
        /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName);
      bars.forEach(function (bar) {
        bar.style.transform = gap > 1 && gap < 400 && Math.abs((vv.scale || 1) - 1) < 0.01 ? "translateY(" + gap + "px)" : "";
        bar.classList.toggle("tabs-away", !!keyboard);
      });
    }
    function queue() { if (!queued) { queued = true; requestAnimationFrame(place); } }
    function settle() {
      // Coming back from the camera or a picker: let Safari finish, then
      // re-measure a few times, since its toolbar animates back in.
      [0, 120, 350, 700].forEach(function (t) { setTimeout(queue, t); });
    }
    vv.addEventListener("resize", queue);
    vv.addEventListener("scroll", queue);
    window.addEventListener("scroll", queue, { passive: true });
    window.addEventListener("resize", settle);
    window.addEventListener("orientationchange", settle);
    window.addEventListener("pageshow", settle);
    window.addEventListener("focus", settle);
    document.addEventListener("focusout", settle);
    document.addEventListener("visibilitychange", function () { if (!document.hidden) settle(); });
    document.addEventListener("change", function (e) {
      if (e.target && e.target.type === "file") settle();
    }, true);
    // Lets other scripts (the uploader's sheet and camera) ask for a re-check.
    window.vcSettleTabs = settle;
    settle();
  })();

  /* ---- Payment calendar (admin dashboard) ------------------------------
     Tapping a day opens Create with that date filled in; choosing a client
     fills in what they still owe, which can be changed. */
  (function () {
    var box = document.querySelector("[data-cal-create]");
    if (!box) return;
    var date = box.querySelector("[data-cal-date]");
    var who = box.querySelector("[data-cal-client]");
    var amt = box.querySelector("[data-cal-amount]");
    var touched = false;
    amt.addEventListener("input", function () { touched = true; });
    who.addEventListener("change", function () {
      var opt = who.options[who.selectedIndex];
      if (!touched || !amt.value) amt.value = (opt && opt.getAttribute("data-balance")) || "";
    });
    document.querySelectorAll("[data-cal-day]").forEach(function (cell) {
      cell.addEventListener("click", function (e) {
        if (e.target.closest("a")) return;          // an event links to the client
        date.value = cell.getAttribute("data-cal-day");
        box.open = true;
        box.scrollIntoView({ block: "nearest", behavior: "smooth" });
        setTimeout(function () { who.focus(); }, 200);
      });
    });
    var cancel = box.querySelector("[data-cal-cancel]");
    if (cancel) cancel.addEventListener("click", function () { box.open = false; });
  })();

  /* ---- Live letter packet (admin) --------------------------------------
     On a packet still waiting on the client, check every few seconds. When
     they open or scroll, the tracker redraws in place; when they sign (or
     the packet is voided) the whole page reloads so the signed files and
     download buttons appear. Pauses while the tab is in the background and
     stops after two hours. */
  (function () {
    var live = document.querySelector("[data-live-packet]");
    if (!live || live.getAttribute("data-live-status") !== "pending") return;
    var url = live.getAttribute("data-live-packet");
    var last = null, started = Date.now(), timer = null, busy = false;
    function redraw() {
      return fetch(window.location.href, { credentials: "same-origin", cache: "no-store" })
        .then(function (r) { return r.text(); })
        .then(function (html) {
          var doc = new DOMParser().parseFromString(html, "text/html");
          document.querySelectorAll("[data-live-part]").forEach(function (el) {
            var fresh = doc.querySelector('[data-live-part="' + el.getAttribute("data-live-part") + '"]');
            if (fresh) el.replaceWith(fresh);
          });
        });
    }
    function check() {
      if (document.hidden || busy) return;
      if (Date.now() - started > 2 * 60 * 60 * 1000) return clearInterval(timer);
      busy = true;
      fetch(url, { credentials: "same-origin", cache: "no-store", headers: { Accept: "application/json" } })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (d) {
          if (!d) return;
          if (d.status !== "pending") { clearInterval(timer); window.location.reload(); return; }
          if (last !== null && d.v !== last) return redraw().then(function () { last = d.v; });
          last = d.v;
        })
        .catch(function () { /* offline for a moment; try again next tick */ })
        .then(function () { busy = false; });
    }
    timer = setInterval(check, 6000);
    document.addEventListener("visibilitychange", function () { if (!document.hidden) check(); });
    check();
  })();

  /* ---- Mobile nav ---------------------------------------------------- */
  var toggle = document.getElementById("nav-toggle");
  var links = document.getElementById("nav-links");
  if (toggle && links) {
    toggle.addEventListener("click", function () {
      var open = links.classList.toggle("open");
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
    });
  }

  /* ---- Message composer ----------------------------------------------
     Grows with what is typed, and scrolls the thread to the newest message
     on arrival. Both are conveniences: with JS off the box is still three
     rows and the thread still ends at the bottom of the page. */
  document.querySelectorAll("textarea[data-autogrow]").forEach(function (box) {
    function grow() {
      box.style.height = "auto";
      // Capped, or a long message pushes the Send button off the screen.
      box.style.height = Math.min(box.scrollHeight, 260) + "px";
    }
    box.addEventListener("input", grow);
    grow();
  });

  (function () {
    var thread = document.getElementById("thread");
    if (!thread) return;
    // The newest message is at the bottom, which is where a conversation is
    // read from. Jump rather than smooth-scroll: this is the starting
    // position, not an animation.
    thread.scrollTop = thread.scrollHeight;
  })();

  /* ---- Saved replies -------------------------------------------------
     Picking one puts it in the message box (after anything already typed)
     and leaves it there to edit. The picker resets so it can be used again. */
  document.querySelectorAll("select[data-reply-pick]").forEach(function (pick) {
    var box = pick.closest("form").querySelector("textarea");
    pick.addEventListener("change", function () {
      if (!pick.value || !box) return;
      box.value = box.value.trim() ? box.value.replace(/\s+$/, "") + "\n\n" + pick.value : pick.value;
      pick.value = "";
      box.dispatchEvent(new Event("input"));
      box.focus();
    });
  });

  /* ---- Bulk actions on the client list --------------------------------
     The action bar counts what is ticked, shows the fields for the chosen
     action, and the header box ticks everything. */
  (function () {
    var form = document.getElementById("bulk-form");
    if (!form) return;
    var boxes = Array.prototype.slice.call(form.querySelectorAll("input[name=ids]"));
    var all = form.querySelector("[data-bulk-all]");
    var bar = form.querySelector(".bulk-bar");
    var count = form.querySelector("[data-bulk-count]");
    var action = form.querySelector("select[name=action]");
    function sync() {
      var n = boxes.filter(function (b) { return b.checked; }).length;
      bar.classList.toggle("is-on", n > 0);
      count.textContent = n + (n === 1 ? " client selected" : " clients selected");
      if (all) all.checked = n === boxes.length && n > 0;
    }
    function fields() {
      form.querySelectorAll("[data-bulk-for]").forEach(function (el) {
        el.hidden = el.getAttribute("data-bulk-for") !== action.value;
      });
    }
    boxes.forEach(function (b) { b.addEventListener("change", sync); });
    if (all) all.addEventListener("change", function () {
      boxes.forEach(function (b) { b.checked = all.checked; });
      sync();
    });
    action.addEventListener("change", fields);
    form.querySelector("[data-bulk-clear]").addEventListener("click", function () {
      boxes.forEach(function (b) { b.checked = false; });
      sync();
    });
    sync();
    fields();
  })();

  /* ---- Upload dropzones ----------------------------------------------
     Each .dropzone wraps a hidden <input type="file">. Clicking the zone
     opens the picker; dragging files onto it assigns them directly. The
     label updates so the client can see what they picked before sending. */
  document.querySelectorAll(".dropzone").forEach(function (zone) {
    var input = zone.querySelector('input[type="file"]');
    var label = zone.querySelector("[data-zone-label]");
    if (!input) return;

    var defaultText = label ? label.innerHTML : "";

    function describe(files) {
      if (!label) return;
      if (!files || !files.length) { label.innerHTML = defaultText; return; }
      if (files.length === 1) {
        label.innerHTML = '<span class="picked">' + escapeHtml(files[0].name) + "</span>";
      } else {
        label.innerHTML = '<span class="picked">' + files.length + " files selected</span>";
      }
    }

    zone.addEventListener("click", function (e) {
      if (e.target !== input) input.click();
    });
    zone.addEventListener("keydown", function (e) {
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); input.click(); }
    });
    input.addEventListener("change", function () { describe(input.files); });

    ["dragenter", "dragover"].forEach(function (evt) {
      zone.addEventListener(evt, function (e) {
        e.preventDefault();
        zone.classList.add("dragover");
      });
    });
    ["dragleave", "drop"].forEach(function (evt) {
      zone.addEventListener(evt, function (e) {
        e.preventDefault();
        zone.classList.remove("dragover");
      });
    });
    zone.addEventListener("drop", function (e) {
      if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length) {
        input.files = e.dataTransfer.files;
        describe(input.files);
      }
    });
  });

  /* ---- Submit guards --------------------------------------------------
     Stops a double-click from creating two orders or two uploads. */
  document.querySelectorAll("form[data-guard]").forEach(function (form) {
    form.addEventListener("submit", function () {
      var btn = form.querySelector('button[type="submit"], .btn-primary');
      if (!btn || btn.disabled) return;
      var busy = btn.getAttribute("data-busy") || "Working…";
      btn.dataset.original = btn.innerHTML;
      btn.innerHTML = busy;
      btn.disabled = true;
      // Re-enable if the browser restores the page from bfcache, otherwise
      // a back-navigation would leave a permanently dead button.
      window.addEventListener("pageshow", function () {
        btn.disabled = false;
        if (btn.dataset.original) btn.innerHTML = btn.dataset.original;
      });
    });
  });

  /* ---- Confirm destructive actions ------------------------------------ */
  document.querySelectorAll("form[data-confirm]").forEach(function (form) {
    form.addEventListener("submit", function (e) {
      if (!window.confirm(form.getAttribute("data-confirm"))) e.preventDefault();
    });
  });

  /* ---- Signature mirror on the order form -----------------------------
     Shows the client the exact name they need to type to sign. */
  var first = document.getElementById("first_name");
  var last = document.getElementById("last_name");
  var mirror = document.getElementById("signature-hint");
  if (first && last && mirror) {
    function updateMirror() {
      var full = (first.value.trim() + " " + last.value.trim()).trim();
      mirror.textContent = full ? "Type “" + full + "” to sign." : "";
    }
    first.addEventListener("input", updateMirror);
    last.addEventListener("input", updateMirror);
    updateMirror();
  }

  /* ---- Scroll reveal ----------------------------------------------------
     Staggers [data-reveal] elements in as their group scrolls into view.
     The hiding class is applied by script, so nothing is ever stuck
     invisible if JS fails or is switched off.

     data-reveal carries the direction ("", "left", "right", "scale"); the
     CSS reads it. data-reveal-step overrides the stagger for a group that
     should land faster or slower than the default cascade. */
  (function reveal() {
    var nodes = Array.prototype.slice.call(document.querySelectorAll("[data-reveal]"));
    if (!nodes.length) return;
    if (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    if (!("IntersectionObserver" in window)) return;

    nodes.forEach(function (n) { n.classList.add("reveal-init"); });

    var pending = nodes.length;

    function show(el) {
      if (el.classList.contains("is-visible")) return;
      el.classList.add("is-visible");
      io.unobserve(el);
      if (!--pending) {
        window.removeEventListener("scroll", sweep);
        window.removeEventListener("resize", sweep);
      }
    }

    var io = new IntersectionObserver(function (entries) {
      // Stagger by position within the batch that just became visible, so a
      // row of cards cascades rather than all landing at once.
      var shown = 0;
      entries.forEach(function (e) {
        if (!e.isIntersecting) return;
        var el = e.target;
        var step = parseInt(el.getAttribute("data-reveal-step"), 10);
        if (!isFinite(step)) step = 90;
        var at = shown * step;
        shown++;
        io.unobserve(el);
        if (!at) { show(el); return; }
        setTimeout(function () { show(el); }, at);
      });
    }, { threshold: 0.12, rootMargin: "0px 0px -50px 0px" });

    nodes.forEach(function (n) { io.observe(n); });

    /* A jump straight down the page, by dragging the scrollbar or following
       an anchor, never intersects the elements it skips over. Without this
       they would sit at opacity 0 for good, which is far worse than not
       animating at all. Only elements now entirely above the viewport are
       rescued here: anything still on screen is the observer's to stagger,
       so the cascade is left alone. */
    var queued = false;
    function sweep() {
      if (queued) return;
      queued = true;
      window.requestAnimationFrame(function () {
        queued = false;
        for (var i = 0; i < nodes.length; i++) {
          var el = nodes[i];
          if (el.classList.contains("is-visible")) continue;
          if (el.getBoundingClientRect().bottom <= 0) show(el);
        }
      });
    }
    window.addEventListener("scroll", sweep, { passive: true });
    window.addEventListener("resize", sweep, { passive: true });
  })();

  /* ---- How-it-works flow -------------------------------------------------
     Fills the track and lights each marker as the fill reaches it, so the
     four steps read as one connected process. Runs once, on first view.
     The markup ships finished; this only rewinds it when it is safe to. */
  (function howFlow() {
    var flow = document.getElementById("how-flow");
    if (!flow) return;
    if (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    if (!("IntersectionObserver" in window)) return;

    var steps = Array.prototype.slice.call(flow.querySelectorAll(".flow-step"));
    if (!steps.length) return;

    var FILL_MS = 2000;           // must match the CSS transition on .flow-fill
    var LEAD_MS = 220;

    // Rewind only now that we know the script is running.
    flow.classList.add("is-armed");
    steps.forEach(function (s) { s.classList.remove("is-on"); });

    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) {
        if (!e.isIntersecting) return;
        io.unobserve(flow);
        setTimeout(function () { flow.classList.add("is-running"); }, LEAD_MS);
        // Light each marker as the fill passes it. The first sits at the
        // track's origin, so it lights immediately.
        steps.forEach(function (step, i) {
          var at = LEAD_MS + (i / (steps.length - 1)) * FILL_MS;
          setTimeout(function () { step.classList.add("is-on"); }, at);
        });
      });
    }, { threshold: 0.25 });
    io.observe(flow);
  })();

  /* ---- Three-bureau gauges ------------------------------------------------
     Each dial spans 300 to 850 across a semicircle. One rAF loop drives all
     three, staggered, through: climb, hold, fade out, fade back in at the
     start, repeat. It only runs while the section is on screen.

     The markup ships finished, so this rewinds nothing until it has proved
     it can animate: reduce-motion or no rAF leaves three complete dials. */
  (function bureauGauges() {
    var gauges = Array.prototype.slice.call(document.querySelectorAll("[data-gauge]"));
    if (!gauges.length) return;
    if (!window.requestAnimationFrame) return;
    if (window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;

    var MIN = 300, MAX = 850;          // the range the arc represents
    var CX = 100, CY = 102, R = 80;    // dial geometry, matches the SVG path
    var LEN = Math.PI * R;             // arc length, for stroke-dashoffset

    var RUN_MS = 2600;                 // the climb
    var HOLD_MS = 1900;                // the pause at the top
    var OUT_MS = 340;                  // fade the finished dial away
    var GAP_MS = 120;                  // beat at zero opacity, mid-reset
    var IN_MS = 340;                   // fade back in at the starting score
    var CYCLE = RUN_MS + HOLD_MS + OUT_MS + GAP_MS + IN_MS;

    var dials = gauges.map(function (el) {
      return {
        el: el,
        from: parseInt(el.getAttribute("data-from"), 10),
        to: parseInt(el.getAttribute("data-to"), 10),
        delay: parseInt(el.getAttribute("data-delay"), 10) || 0,
        arc: el.querySelector(".gauge-arc"),
        halo: el.querySelector(".gauge-halo"),
        bubble: el.querySelector(".gauge-bubble"),
        score: el.querySelector("[data-gauge-score]"),
        band: ""
      };
    }).filter(function (d) {
      return d.arc && d.bubble && d.score && isFinite(d.from) && isFinite(d.to);
    });
    if (!dials.length) return;

    function bandFor(score) {
      if (score < 620) return "is-poor";
      if (score < 740) return "is-fair";
      return "is-good";
    }

    // Ease-out so the climb starts briskly and settles, the way a needle does.
    function ease(p) { return 1 - Math.pow(1 - p, 3); }

    function paint(d, raw, fade) {
      // Band off the number the visitor can actually read, not the raw value.
      // Rounding first stops a frame at 619.6 from showing "620" in red.
      var score = Math.round(raw);
      var t = (score - MIN) / (MAX - MIN);
      if (t < 0) t = 0; else if (t > 1) t = 1;

      var a = (180 - 180 * t) * Math.PI / 180;
      d.arc.setAttribute("stroke-dashoffset", (LEN * (1 - t)).toFixed(2));
      var x = (CX + R * Math.cos(a)).toFixed(2);
      var y = (CY - R * Math.sin(a)).toFixed(2);
      d.bubble.setAttribute("cx", x);
      d.bubble.setAttribute("cy", y);
      if (d.halo) { d.halo.setAttribute("cx", x); d.halo.setAttribute("cy", y); }

      d.score.textContent = score;

      var band = bandFor(score);
      if (band !== d.band) {
        d.el.classList.remove("is-poor", "is-fair", "is-good");
        d.el.classList.add(band);
        d.band = band;
      }
      d.el.style.setProperty("--gauge-fade", fade);
    }

    // Where a dial sits at a given point in its own cycle.
    function frame(d, ms) {
      var p = ((ms % CYCLE) + CYCLE) % CYCLE;
      if (p < RUN_MS) return paint(d, d.from + (d.to - d.from) * ease(p / RUN_MS), 1);
      p -= RUN_MS;
      if (p < HOLD_MS) return paint(d, d.to, 1);
      p -= HOLD_MS;
      if (p < OUT_MS) return paint(d, d.to, 1 - p / OUT_MS);
      p -= OUT_MS;
      if (p < GAP_MS) return paint(d, d.from, 0);
      p -= GAP_MS;
      return paint(d, d.from, p / IN_MS);
    }

    var start = 0, running = false, raf = 0;

    function tick(now) {
      if (!running) return;
      if (!start) start = now;
      var ms = now - start;
      for (var i = 0; i < dials.length; i++) frame(dials[i], ms - dials[i].delay);
      raf = window.requestAnimationFrame(tick);
    }

    function play() {
      if (running) return;
      running = true;
      start = 0;
      raf = window.requestAnimationFrame(tick);
    }
    function pause() {
      running = false;
      if (raf) window.cancelAnimationFrame(raf);
      raf = 0;
    }

    // Rewind now that we know we can drive it.
    dials.forEach(function (d) { paint(d, d.from, 1); });

    // Play only when the section is both on screen and in a foreground tab.
    var onScreen = true;

    function sync() {
      if (onScreen && !document.hidden) play();
      else pause();
    }

    var section = dials[0].el.parentNode;
    if ("IntersectionObserver" in window) {
      onScreen = false;
      new IntersectionObserver(function (entries) {
        entries.forEach(function (e) { onScreen = e.isIntersecting; });
        sync();
      }, { threshold: 0.15 }).observe(section);
    }

    // A backgrounded tab throttles rAF, which would strand the dials mid-climb
    // and then jump when it resumes. Stop, and restart the cycle on return.
    document.addEventListener("visibilitychange", sync);
    sync();
  })();

  function escapeHtml(str) {
    return String(str).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
})();
