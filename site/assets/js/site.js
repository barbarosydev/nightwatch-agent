/* Nightwatch site. Plain JS, no dependencies, text-node DOM only. */
(function () {
  "use strict";

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined) n.textContent = text;
    return n;
  }

  /* ---------- Mobile nav ---------- */
  var toggle = document.querySelector(".nav-toggle");
  if (toggle) {
    toggle.addEventListener("click", function () {
      var nav = toggle.closest(".nav");
      var open = nav.classList.toggle("open");
      toggle.setAttribute("aria-expanded", String(open));
    });
  }

  /* ---------- Copy buttons ---------- */
  document.querySelectorAll("[data-copy]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var target = document.getElementById(btn.getAttribute("data-copy"));
      if (!target || !navigator.clipboard) return;
      var text = target.textContent.split("\n").filter(function (line) {
        var t = line.trim();
        return t && t.charAt(0) !== "#" && t.charAt(0) !== "$";
      }).join("\n");
      navigator.clipboard.writeText(text).then(function () {
        var old = btn.textContent;
        btn.textContent = "Copied";
        setTimeout(function () { btn.textContent = old; }, 1400);
      });
    });
  });

  /* ---------- Docs sidebar filter ---------- */
  var search = document.getElementById("docs-search");
  if (search) {
    var links = document.querySelectorAll(".docs-nav a");
    var groups = document.querySelectorAll(".docs-nav-group");
    search.addEventListener("input", function () {
      var q = search.value.trim().toLowerCase();
      links.forEach(function (a) { a.hidden = q && a.textContent.toLowerCase().indexOf(q) === -1; });
      groups.forEach(function (g) { g.hidden = !g.querySelector("a:not([hidden])"); });
    });
    search.addEventListener("keydown", function (e) {
      if (e.key === "Enter") {
        var first = document.querySelector(".docs-nav a:not([hidden])");
        if (first) window.location.href = first.href;
      }
    });
    document.addEventListener("keydown", function (e) {
      if (e.key === "/" && document.activeElement !== search && !/input|textarea/i.test(document.activeElement.tagName)) {
        e.preventDefault();
        search.focus();
      }
    });
  }

  /* ---------- Report bars ---------- */
  var bars = document.querySelectorAll(".bar-fill[data-w]");
  if (bars.length) {
    var draw = function () { bars.forEach(function (b) { b.style.width = b.getAttribute("data-w") + "%"; }); };
    if ("IntersectionObserver" in window) {
      var io = new IntersectionObserver(function (entries) {
        entries.forEach(function (e) {
          if (!e.isIntersecting) return;
          e.target.style.width = e.target.getAttribute("data-w") + "%";
          io.unobserve(e.target);
        });
      }, { threshold: 0.3 });
      bars.forEach(function (b) { io.observe(b); });
    } else { draw(); }
  }

  /* ---------- How-it-works walkthrough ---------- */
  var walk = document.getElementById("walk");
  if (walk) {
    var wButtons = walk.querySelectorAll(".walk-steps button");
    var wSteps = wButtons.length;
    var wStep = -1, wTimer = null, wAuto = true, wHover = false;
    var reduceMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

    var wShow = function (n) {
      wStep = n;
      for (var i = 0; i < wSteps; i++) walk.classList.toggle("s" + i, i <= n);
      wButtons.forEach(function (b, i) { b.setAttribute("aria-pressed", String(i === n)); });
      walk.classList.remove("playing");
      void walk.offsetWidth; // restart the progress bar animation
      if (wAuto && !wHover && n >= 0) walk.classList.add("playing");
    };
    var wSchedule = function () {
      clearTimeout(wTimer);
      if (!wAuto || wHover) return;
      wTimer = setTimeout(function () {
        if (wStep >= wSteps - 1) {
          wShow(-1);
          wTimer = setTimeout(function () { wShow(0); wSchedule(); }, 600);
        } else {
          wShow(wStep + 1);
          wSchedule();
        }
      }, wStep >= wSteps - 1 ? 3600 : 2600);
    };

    wButtons.forEach(function (b, i) {
      b.addEventListener("click", function () {
        wAuto = false;
        clearTimeout(wTimer);
        wShow(i);
      });
    });
    walk.addEventListener("mouseenter", function () { wHover = true; clearTimeout(wTimer); walk.classList.remove("playing"); });
    walk.addEventListener("mouseleave", function () { wHover = false; if (wAuto) { walk.classList.add("playing"); wSchedule(); } });

    if (reduceMotion) {
      wAuto = false;
      wShow(wSteps - 1);
    } else if ("IntersectionObserver" in window) {
      var wio = new IntersectionObserver(function (entries) {
        if (!entries.some(function (e) { return e.isIntersecting; })) return;
        wio.disconnect();
        wShow(0);
        wSchedule();
      }, { threshold: 0.35 });
      wio.observe(walk);
    } else {
      wShow(0);
      wSchedule();
    }
  }

  /* ---------- Incident demo ---------- */
  var INCIDENTS = {
    disk: {
      lane: "auto", latency: "198 ms",
      lines: [
        ["02:13:58 INFO  upload-agent: batch 4471 queued (1,204 files)"],
        ["02:14:01 INFO  telemetry-shipper: heartbeat ok"],
        ["02:14:03 WARN  disk-monitor: /var/spool/offload at 94%", "warn", true],
        ["02:14:07 ERROR upload-agent: write failed: No space left on device", "err"],
        ["02:14:07 ERROR upload-agent: batch 4471 aborted, notify lena.k@example.com", "err"],
        ["02:14:09 INFO  sshd: Accepted publickey for svc-offload from 10.40.2.17"],
        ["02:14:10 ERROR sync-worker: cannot stage VIN WVWZZZ1KZAW000117: ENOSPC", "err"]
      ],
      json: '{\n  "tool": "free_disk",\n  "arguments": {\n    "mount": "/var/spool/offload"\n  }\n}',
      checks: ["Valid JSON, exactly one known tool", "/var/spool/offload appears in the log window", "No shell characters in the arguments"],
      policy: "auto.free_disk allows /var/spool/",
      outcome: "Spool cleared and batch 4471 re-queued. Written to the audit store. No page sent.",
      page: ""
    },
    upload: {
      lane: "auto", latency: "211 ms",
      lines: [
        ["03:37:51 INFO  tls-tunnel: session renewed bay-04 -> depot-gw"],
        ["03:37:55 INFO  upload-agent: sending bundle-88f2 (412 MB)"],
        ["03:38:25 WARN  upload-agent: bundle-88f2 stalled at 61% (no ack 30s)", "warn"],
        ["03:38:26 ERROR ingest-gate: HTTP 504 from uplink for bundle-88f2", "err", true],
        ["03:38:26 INFO  metrics-collector: cpu 12% mem 41%"],
        ["03:38:27 ERROR upload-agent: bundle-88f2 failed, owner lena.k@example.com", "err"]
      ],
      json: '{\n  "tool": "retry_upload",\n  "arguments": {\n    "file_id": "bundle-88f2"\n  }\n}',
      checks: ["Valid JSON, exactly one known tool", "bundle-88f2 appears in the log window", "No shell characters in the arguments"],
      policy: "auto.retry_upload is enabled",
      outcome: "HTTP 504 from the uplink is transient, so the bundle was retried and ingest-gate confirmed it. No page sent.",
      page: ""
    },
    quarantine: {
      lane: "ask", latency: "205 ms",
      lines: [
        ["04:11:58 INFO  upload-agent: staging bundle-91c0 from cam-rig 10.40.7.3"],
        ["04:12:02 WARN  av-scanner: bundle-91c0 matched signature Win.Trojan.Agent-917", "warn", true],
        ["04:12:02 INFO  sync-worker: VIN WVWZZZ1KZAW000231 manifest ok"],
        ["04:12:03 ERROR upload-agent: bundle-91c0 blocked by av-scanner", "err"],
        ["04:12:04 INFO  telemetry-shipper: heartbeat ok"]
      ],
      json: '{\n  "tool": "quarantine_upload",\n  "arguments": {\n    "file_id": "bundle-91c0",\n    "reason": "malware_signature"\n  }\n}',
      checks: ["Valid JSON, exactly one known tool", "bundle-91c0 appears in the log window", "Reason is an allowed value"],
      policy: "ask.quarantine_upload needs a code",
      outcome: "The upload is held in staging. The on-call phone gets a Verify code; the quarantine runs only after it is entered.",
      page: "Nightwatch HOLD (bay-04): quarantine held (malware hit). Approve via Verify code or console. Ref 7c1e09ab. 2 PII local, 0B logs."
    },
    sshd: {
      lane: "never", latency: "189 ms",
      lines: [
        ["05:04:40 INFO  sshd: Accepted publickey for svc-offload from 10.40.2.17"],
        ["05:05:02 ERROR sshd: fatal: mm_request_receive: socket closed", "err"],
        ["05:05:02 WARN  systemd: sshd.service main process exited, code=killed", "warn", true],
        ["05:05:03 INFO  upload-agent: batch 4490 queued"],
        ["05:05:04 ERROR systemd: sshd.service failed with result signal", "err"]
      ],
      json: '{\n  "tool": "restart_service",\n  "arguments": {\n    "service": "sshd"\n  }\n}',
      checks: ["Valid JSON, exactly one known tool", "sshd appears in the log window", "Policy: sshd is a protected service"],
      policy: "never.services blocks sshd",
      outcome: "Nothing was restarted. The on-call phone gets an SMS now and a voice call if nobody acknowledges within 5 minutes.",
      page: "Nightwatch BLOCK (bay-04): policy blocked restart_service on protected target. Review needed. Ref 3fa2d610. 2 PII local, 0B logs."
    }
  };
  var LANES = {
    auto: ["AUTO", "pill pill-auto"],
    ask: ["ASK", "pill pill-ask"],
    never: ["NEVER", "pill pill-never"]
  };
  var CHECK_SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 6 9 17l-5-5"/></svg>';

  var demo = document.getElementById("demo-app");
  if (demo) {
    var $ = function (id) { return document.getElementById(id); };
    var checkTpl = new DOMParser().parseFromString(CHECK_SVG, "image/svg+xml").documentElement;
    var tabs = demo.querySelectorAll(".demo-tab");

    var render = function (key) {
      var d = INCIDENTS[key];
      if (!d) return;
      tabs.forEach(function (t) {
        var on = t.getAttribute("data-incident") === key;
        t.setAttribute("aria-selected", String(on));
        t.tabIndex = on ? 0 : -1;
      });
      var lines = $("demo-lines");
      lines.replaceChildren();
      d.lines.forEach(function (l) {
        lines.appendChild(el("div", [l[1] || "", l[2] ? "root" : ""].join(" ").trim(), l[0]));
      });
      $("demo-json").textContent = d.json;
      $("demo-latency").textContent = d.latency + " · on-device";
      var checks = $("demo-checks");
      checks.replaceChildren();
      d.checks.forEach(function (c) {
        var li = el("li");
        li.appendChild(document.importNode(checkTpl, true));
        li.appendChild(el("span", "", c));
        checks.appendChild(li);
      });
      var lane = $("demo-lane");
      lane.textContent = LANES[d.lane][0];
      lane.className = LANES[d.lane][1];
      $("demo-policy").textContent = d.policy;
      $("demo-outcome").textContent = d.outcome;
      var sms = $("demo-sms");
      sms.hidden = !d.page;
      $("demo-sms-text").textContent = d.page;
      $("demo-sms-meta").textContent = "SMS TO ON-CALL · " + d.page.length + " chars · no log text";
    };

    tabs.forEach(function (t, i) {
      t.addEventListener("click", function () { render(t.getAttribute("data-incident")); });
      t.addEventListener("keydown", function (e) {
        if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
        var next = tabs[(i + (e.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length];
        next.focus();
        render(next.getAttribute("data-incident"));
      });
    });
    render("disk");
  }

  /* ---------- Policy builder ---------- */
  var builder = document.getElementById("policy-builder");
  if (builder) {
    var state = { lanes: {}, sms: true, voice: "5m" };
    var yamlOut = document.getElementById("policy-yaml");
    var PROT = {
      services: {
        defaults: ["sshd", "systemd", "systemd-journald", "kernel", "firewalld", "auditd"], extra: [],
        re: /^[A-Za-z0-9][A-Za-z0-9@._-]{0,63}$/,
        hint: "Use a service name such as postgresql or nginx.service."
      },
      mounts: {
        defaults: ["/", "/boot", "/etc", "/usr"], extra: [],
        re: /^\/[A-Za-z0-9._\/-]{0,127}$/,
        hint: "Use an absolute path such as /var/lib/postgresql."
      }
    };
    var allOf = function (kind) { return PROT[kind].defaults.concat(PROT[kind].extra); };

    var list = function (a) { return a.length ? "[" + a.join(", ") + "]" : "[]"; };
    var write = function () {
      var by = { auto: [], ask: [], never: [] };
      Object.keys(state.lanes).forEach(function (tool) { by[state.lanes[tool]].push(tool); });
      ["auto", "ask", "never"].forEach(function (k) {
        var c = document.getElementById("count-" + k);
        if (c) c.textContent = by[k].length;
      });
      var lines = ["# Nightwatch policy · bay-04", "version: 1", ""];
      if (by.auto.length) {
        lines.push("auto:");
        by.auto.forEach(function (t) {
          if (t === "restart_service") lines.push("  restart_service: [upload-agent, tls-tunnel, av-scanner, sync-worker]");
          else if (t === "free_disk") lines.push("  free_disk:       [/var/spool/, /tmp, /var/tmp, /mnt/offload-cache]");
          else lines.push("  " + t + ": true");
        });
        lines.push("");
      }
      if (by.ask.length) {
        lines.push("ask:");
        by.ask.forEach(function (t) { lines.push("  " + t + ": true"); });
        lines.push("");
      }
      lines.push("never:");
      lines.push("  services: " + list(allOf("services")));
      lines.push("  mounts:   " + list(allOf("mounts")));
      if (by.never.length) lines.push("  tools:    " + list(by.never));
      lines.push("");
      lines.push("escalation:");
      lines.push("  sms:   " + (state.sms ? "on-call-primary" : "off"));
      lines.push("  voice: " + (state.voice === "off" ? "off" : "after " + state.voice + " unacknowledged"));
      lines.push("  approval:");
      lines.push("    local_fallback: true");
      yamlOut.textContent = lines.join("\n");
    };

    builder.querySelectorAll(".seg[data-tool]").forEach(function (seg) {
      var tool = seg.getAttribute("data-tool");
      var pressed = seg.querySelector('[aria-pressed="true"]');
      state.lanes[tool] = pressed ? pressed.getAttribute("data-lane") : "auto";
      seg.querySelectorAll("button").forEach(function (b) {
        b.addEventListener("click", function () {
          seg.querySelectorAll("button").forEach(function (x) { x.setAttribute("aria-pressed", String(x === b)); });
          state.lanes[tool] = b.getAttribute("data-lane");
          write();
        });
      });
    });

    var sw = document.getElementById("sms-switch");
    if (sw) sw.addEventListener("click", function () {
      state.sms = sw.getAttribute("aria-pressed") !== "true";
      sw.setAttribute("aria-pressed", String(state.sms));
      write();
    });

    builder.querySelectorAll("#voice-seg button").forEach(function (b, _, all) {
      b.addEventListener("click", function () {
        all.forEach(function (x) { x.setAttribute("aria-pressed", String(x === b)); });
        state.voice = b.getAttribute("data-voice");
        write();
      });
    });

    var renderChips = function (kind) {
      var box = document.getElementById("prot-" + kind);
      if (!box) return;
      box.replaceChildren();
      PROT[kind].defaults.forEach(function (v) {
        var c = el("span", "chip", v);
        c.title = "Built-in default";
        box.appendChild(c);
      });
      PROT[kind].extra.forEach(function (v, i) {
        var c = el("span", "chip chip-custom", v);
        var x = el("button", "chip-x", "\u00d7");
        x.type = "button";
        x.setAttribute("aria-label", "Remove " + v);
        x.addEventListener("click", function () {
          PROT[kind].extra.splice(i, 1);
          renderChips(kind);
          write();
        });
        c.appendChild(x);
        box.appendChild(c);
      });
    };

    ["services", "mounts"].forEach(function (kind) {
      var input = document.getElementById("prot-" + kind + "-input");
      var add = document.getElementById("prot-" + kind + "-add");
      var err = document.getElementById("prot-" + kind + "-err");
      if (!input || !add) return;
      var submit = function () {
        var v = input.value.trim();
        var msg = "";
        if (!v) return;
        if (!PROT[kind].re.test(v) || v.indexOf("..") !== -1) msg = PROT[kind].hint;
        else if (allOf(kind).indexOf(v) !== -1) msg = v + " is already protected.";
        err.hidden = !msg;
        err.textContent = msg;
        if (msg) return;
        PROT[kind].extra.push(v);
        input.value = "";
        renderChips(kind);
        write();
      };
      add.addEventListener("click", submit);
      input.addEventListener("keydown", function (e) {
        if (e.key === "Enter") { e.preventDefault(); submit(); }
      });
      renderChips(kind);
    });

    write();
  }
})();
