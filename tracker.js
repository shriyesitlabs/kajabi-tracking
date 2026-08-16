/*!
 * Kajabi Member Activity Intelligence - browser tracking layer
 * Pretty Simple Music (prettysimplemusic.app)
 * ---------------------------------------------------------------------------
 * Loaded once, from Kajabi's Theme Editor / custom code area:
 *
 *     <script src="https://your-host/tracker.js?key=YOUR_INGEST_KEY" defer></script>
 *
 * WHAT IT DOES
 *   - resolves who the logged-in Kajabi member is,
 *   - builds a stable device fingerprint,
 *   - posts one event per page view,
 *   - keeps a heartbeat running while the tab is open, so the dashboard knows
 *     which devices are live right now,
 *   - tells the server when the tab closes.
 *
 * WHAT IT DOES NOT DO
 *   - it never touches Kajabi's authentication, forms, cookies or markup,
 *   - it never blocks rendering (every request is async and failure-tolerant),
 *   - it never throws into the host page: the entire body is wrapped so that a
 *     tracking bug can never break a member's lesson page.
 *
 * The ingest endpoint is derived from this file's own <script src>, so moving
 * from an ngrok tunnel to the production host means changing the snippet URL
 * and nothing else.
 */
(function () {
  "use strict";

  var VERSION = "1.0.0";

  // ==========================================================================
  // 0. Bootstrap - work out where we are and where to send data
  // ==========================================================================

  // The <script> element that loaded this file. document.currentScript is
  // correct during initial execution; the querySelector is the fallback for
  // browsers that lost it (async injection).
  var scriptEl =
    document.currentScript ||
    (function () {
      var all = document.getElementsByTagName("script");
      for (var i = all.length - 1; i >= 0; i--) {
        if (all[i].src && all[i].src.indexOf("tracker.js") !== -1) return all[i];
      }
      return null;
    })();

  var scriptSrc = scriptEl ? scriptEl.src : "";
  var userConfig = window.PSM_TRACKER_CONFIG || {};

  function endpointFromSrc(src) {
    try {
      var url = new URL(src, window.location.href);
      // .../tracker.js -> ...
      var base = url.origin + url.pathname.replace(/\/tracker\.js.*$/, "");
      return base.replace(/\/+$/, "");
    } catch (e) {
      return "";
    }
  }

  function paramFromSrc(src, name) {
    try {
      return new URL(src, window.location.href).searchParams.get(name) || "";
    } catch (e) {
      return "";
    }
  }

  var CONFIG = {
    endpoint: userConfig.endpoint || endpointFromSrc(scriptSrc),
    key: userConfig.key || paramFromSrc(scriptSrc, "key") || (scriptEl && scriptEl.getAttribute("data-key")) || "",
    siteId:
      userConfig.siteId ||
      (scriptEl && scriptEl.getAttribute("data-site-id")) ||
      window.location.hostname,
    heartbeatSeconds: Number(userConfig.heartbeatSeconds) || 30,
    // Tracking anonymous visitors is off by default: the platform's job is to
    // watch MEMBER accounts, and logged-out traffic would bury that signal.
    trackAnonymous: userConfig.trackAnonymous === true,
    // A credential-sharing control is a security measure rather than analytics,
    // so DNT is not honoured by default. Flip this if your policy requires it.
    respectDoNotTrack: userConfig.respectDoNotTrack === true,
    debug: userConfig.debug === true || paramFromSrc(scriptSrc, "debug") === "1",
    // FingerprintJS (open source build) gives a markedly more stable device
    // hash than the built-in one. If the CDN is blocked, the built-in takes
    // over - tracking never depends on a third party being reachable.
    useFingerprintJs: userConfig.useFingerprintJs !== false,
    fingerprintJsUrl: userConfig.fingerprintJsUrl || "https://openfpcdn.io/fingerprintjs/v4/iife.min.js",
    fingerprintJsTimeoutMs: Number(userConfig.fingerprintJsTimeoutMs) || 2500,
  };

  function log() {
    if (!CONFIG.debug || !window.console) return;
    var args = Array.prototype.slice.call(arguments);
    args.unshift("[psm-tracker]");
    console.log.apply(console, args);
  }

  if (!CONFIG.endpoint) {
    log("No endpoint could be derived from the script URL - tracking is off.");
    return;
  }
  if (window.__PSM_TRACKER_LOADED__) {
    log("Already loaded on this page - ignoring the duplicate include.");
    return;
  }
  window.__PSM_TRACKER_LOADED__ = true;

  if (CONFIG.respectDoNotTrack && (navigator.doNotTrack === "1" || window.doNotTrack === "1")) {
    log("Do Not Track is enabled and respectDoNotTrack is on - tracking is off.");
    return;
  }

  // ==========================================================================
  // 1. Storage helpers - every one of these is optional
  // ==========================================================================
  //
  // Safari's Lockdown mode, third-party cookie blocking and private windows all
  // make storage throw rather than return null. Each accessor therefore fails
  // closed and the tracker keeps working with in-memory values.

  var memory = {};

  function readStore(store, key) {
    try {
      var value = window[store].getItem(key);
      return value === null ? memory[store + key] || null : value;
    } catch (e) {
      return memory[store + key] || null;
    }
  }

  function writeStore(store, key, value) {
    memory[store + key] = value;
    try {
      window[store].setItem(key, value);
    } catch (e) {
      /* quota, private mode, or storage disabled - the memory copy stands in */
    }
  }

  function randomId(prefix) {
    var random;
    try {
      if (window.crypto && window.crypto.randomUUID) {
        random = window.crypto.randomUUID().replace(/-/g, "");
      } else if (window.crypto && window.crypto.getRandomValues) {
        var buf = new Uint8Array(16);
        window.crypto.getRandomValues(buf);
        random = Array.prototype.map
          .call(buf, function (b) {
            return ("0" + b.toString(16)).slice(-2);
          })
          .join("");
      } else {
        random = Math.random().toString(16).slice(2) + Date.now().toString(16);
      }
    } catch (e) {
      random = Math.random().toString(16).slice(2) + Date.now().toString(16);
    }
    return prefix + "_" + random.slice(0, 24);
  }

  // A per-tab session id, and a per-browser visitor id that survives restarts.
  function getSessionId() {
    var existing = readStore("sessionStorage", "psm_session");
    if (existing) return existing;
    var created = randomId("s");
    writeStore("sessionStorage", "psm_session", created);
    return created;
  }

  function getVisitorId() {
    var existing = readStore("localStorage", "psm_visitor");
    if (existing) return existing;
    var created = randomId("v");
    writeStore("localStorage", "psm_visitor", created);
    return created;
  }

  // ==========================================================================
  // 2. Device fingerprint
  // ==========================================================================
  //
  // The fingerprint is what turns "some traffic" into "this physical device".
  // Two independent sources, in order of preference:
  //
  //   FingerprintJS (open source)  - canvas, WebGL, audio, fonts, and dozens of
  //                                  other attributes combined into one hash.
  //   Built-in                     - the same idea at a smaller scale, with no
  //                                  external dependency, used when the CDN is
  //                                  unreachable or blocked.
  //
  // Neither relies on cookies, so the identity survives a cleared cache and an
  // incognito window - which is precisely the case a shared-credential check
  // has to cover.

  /** 32-bit FNV-1a. Two passes with different seeds give a 64-bit hex value. */
  function fnv1a(text, seed) {
    var hash = seed >>> 0;
    for (var i = 0; i < text.length; i++) {
      hash ^= text.charCodeAt(i);
      hash = (hash + ((hash << 1) + (hash << 4) + (hash << 7) + (hash << 8) + (hash << 24))) >>> 0;
    }
    return ("00000000" + hash.toString(16)).slice(-8);
  }

  function hash(text) {
    return fnv1a(text, 0x811c9dc5) + fnv1a(text, 0x01000193);
  }

  function canvasSignature() {
    try {
      var canvas = document.createElement("canvas");
      canvas.width = 240;
      canvas.height = 60;
      var ctx = canvas.getContext("2d");
      if (!ctx) return "no-canvas";
      ctx.textBaseline = "top";
      ctx.font = "14px 'Arial'";
      ctx.fillStyle = "#f60";
      ctx.fillRect(0, 0, 120, 30);
      ctx.fillStyle = "#069";
      ctx.fillText("psm-device-id ✓ 0123456789", 2, 12);
      ctx.fillStyle = "rgba(102, 204, 0, 0.7)";
      ctx.fillText("psm-device-id ✓ 0123456789", 4, 24);
      return canvas.toDataURL().slice(-160);
    } catch (e) {
      return "canvas-error";
    }
  }

  function webglSignature() {
    try {
      var canvas = document.createElement("canvas");
      var gl = canvas.getContext("webgl") || canvas.getContext("experimental-webgl");
      if (!gl) return "no-webgl";
      var parts = [gl.getParameter(gl.VENDOR), gl.getParameter(gl.RENDERER), gl.getParameter(gl.VERSION)];
      var debugInfo = gl.getExtension("WEBGL_debug_renderer_info");
      if (debugInfo) {
        parts.push(gl.getParameter(debugInfo.UNMASKED_VENDOR_WEBGL));
        parts.push(gl.getParameter(debugInfo.UNMASKED_RENDERER_WEBGL));
      }
      return parts.join("|");
    } catch (e) {
      return "webgl-error";
    }
  }

  function fontSignature() {
    // Measures a probe string in candidate fonts against three base families.
    // A different width means the font is installed - a decent proxy for the
    // installed-font list without the permission prompts of the Font Access API.
    try {
      var bases = ["monospace", "sans-serif", "serif"];
      var candidates = [
        "Arial", "Verdana", "Times New Roman", "Courier New", "Georgia",
        "Palatino", "Garamond", "Comic Sans MS", "Trebuchet MS", "Impact",
        "Tahoma", "Segoe UI", "Roboto", "Helvetica Neue", "Menlo", "Consolas",
      ];
      var span = document.createElement("span");
      span.style.cssText =
        "position:absolute;left:-9999px;top:-9999px;font-size:72px;line-height:normal;visibility:hidden;";
      span.textContent = "mmmmmmmmmmlli";
      document.body.appendChild(span);

      var baseWidths = {};
      bases.forEach(function (base) {
        span.style.fontFamily = base;
        baseWidths[base] = span.offsetWidth;
      });

      var detected = [];
      candidates.forEach(function (font) {
        for (var i = 0; i < bases.length; i++) {
          span.style.fontFamily = "'" + font + "'," + bases[i];
          if (span.offsetWidth !== baseWidths[bases[i]]) {
            detected.push(font);
            break;
          }
        }
      });

      document.body.removeChild(span);
      return detected.join(",");
    } catch (e) {
      return "font-error";
    }
  }

  /**
   * navigator.plugins is deprecated and returns a frozen, empty-ish list in
   * modern browsers. It is read defensively and contributes nothing where it is
   * absent - the canvas, WebGL and font components carry the entropy.
   */
  function pluginSignature() {
    try {
      if (!navigator.plugins || !navigator.plugins.length) return "";
      return Array.prototype.map
        .call(navigator.plugins, function (p) { return p.name; })
        .join(",");
    } catch (e) {
      return "";
    }
  }

  function builtInFingerprint() {
    var n = navigator;
    var s = window.screen || {};
    var components = [
      n.userAgent,
      n.language,
      (n.languages || []).join(","),
      platformName(),
      n.hardwareConcurrency,
      n.deviceMemory,
      n.maxTouchPoints,
      s.width + "x" + s.height + "x" + (s.colorDepth || ""),
      window.devicePixelRatio,
      new Date().getTimezoneOffset(),
      timezoneName(),
      pluginSignature(),
      canvasSignature(),
      webglSignature(),
      fontSignature(),
    ];
    return hash(components.join("~~"));
  }

  /**
   * Resolves the device fingerprint, preferring FingerprintJS.
   *
   * The result is cached in localStorage: the expensive part (canvas, WebGL,
   * font probing) then runs once per browser instead of once per page view.
   * The cache is keyed by tracker version so a change to the algorithm
   * invalidates it automatically.
   */
  function resolveFingerprint(callback) {
    var cacheKey = "psm_fp_" + VERSION;
    var cached = readStore("localStorage", cacheKey);
    if (cached) {
      var parts = cached.split(":");
      log("fingerprint from cache", parts[1]);
      return callback(parts[1], parts[0]);
    }

    var settled = false;
    function finish(value, source) {
      if (settled) return;
      settled = true;
      writeStore("localStorage", cacheKey, source + ":" + value);
      log("fingerprint", value, "via", source);
      callback(value, source);
    }

    if (!CONFIG.useFingerprintJs) {
      return finish(builtInFingerprint(), "builtin");
    }

    // Whatever happens to the CDN, we answer within the timeout.
    var timer = setTimeout(function () {
      finish(builtInFingerprint(), "builtin");
    }, CONFIG.fingerprintJsTimeoutMs);

    function useFpjs(FP) {
      try {
        FP.load({ monitoring: false })
          .then(function (agent) {
            return agent.get();
          })
          .then(function (result) {
            clearTimeout(timer);
            finish(result.visitorId, "fingerprintjs");
          })
          .catch(function () {
            clearTimeout(timer);
            finish(builtInFingerprint(), "builtin");
          });
      } catch (e) {
        clearTimeout(timer);
        finish(builtInFingerprint(), "builtin");
      }
    }

    if (window.FingerprintJS) return useFpjs(window.FingerprintJS);

    var tag = document.createElement("script");
    tag.async = true;
    tag.src = CONFIG.fingerprintJsUrl;
    tag.onload = function () {
      if (window.FingerprintJS) useFpjs(window.FingerprintJS);
      else {
        clearTimeout(timer);
        finish(builtInFingerprint(), "builtin");
      }
    };
    tag.onerror = function () {
      clearTimeout(timer);
      finish(builtInFingerprint(), "builtin");
    };
    (document.head || document.documentElement).appendChild(tag);
  }

  // ==========================================================================
  // 3. Member identity
  // ==========================================================================
  //
  // Kajabi does not expose a single documented "who is logged in" JavaScript
  // API, and what IS available differs between themes, product pages and the
  // member area. The resolver therefore tries the reliable sources in order and
  // stops at the first hit.
  //
  // Source 1 is the one to configure: a two-line Liquid snippet in the theme
  // publishes the member into window.PSM_MEMBER. See docs/KAJABI-INTEGRATION.md.

  function firstNonEmpty() {
    for (var i = 0; i < arguments.length; i++) {
      var value = arguments[i];
      if (value !== undefined && value !== null && String(value).trim() !== "") {
        return String(value).trim();
      }
    }
    return "";
  }

  function fromGlobalObject(obj) {
    if (!obj || typeof obj !== "object") return null;
    var id = firstNonEmpty(obj.id, obj.member_id, obj.memberId, obj.contact_id, obj.person_id, obj.uuid);
    var email = firstNonEmpty(obj.email, obj.email_address, obj.member_email);
    if (!id && !email) return null;
    return {
      id: id || "email:" + email.toLowerCase(),
      email: email,
      name: firstNonEmpty(obj.name, obj.full_name, obj.display_name,
        (obj.first_name || "") + " " + (obj.last_name || "")),
    };
  }

  function fromMeta(name) {
    var tag = document.querySelector('meta[name="' + name + '"]');
    return tag ? firstNonEmpty(tag.getAttribute("content")) : "";
  }

  function resolveMember() {
    // 1. Published by the Liquid snippet - the recommended, reliable path.
    var explicit = fromGlobalObject(window.PSM_MEMBER);
    if (explicit) return { member: explicit, source: "liquid" };

    // 2. Attributes on the <script> tag itself.
    if (scriptEl) {
      var attrId = scriptEl.getAttribute("data-member-id");
      var attrEmail = scriptEl.getAttribute("data-member-email");
      if (attrId || attrEmail) {
        return {
          member: {
            id: firstNonEmpty(attrId, attrEmail && "email:" + attrEmail.toLowerCase()),
            email: firstNonEmpty(attrEmail),
            name: firstNonEmpty(scriptEl.getAttribute("data-member-name")),
          },
          source: "script-attributes",
        };
      }
    }

    // 3. Globals some Kajabi themes expose.
    var globals = [
      window.Kajabi && (window.Kajabi.currentPerson || window.Kajabi.currentUser || window.Kajabi.member),
      window.currentMember,
      window.currentUser,
      window.__KAJABI_MEMBER__,
    ];
    for (var i = 0; i < globals.length; i++) {
      var hit = fromGlobalObject(globals[i]);
      if (hit) return { member: hit, source: "kajabi-global" };
    }

    // 4. Meta tags, if the theme renders them.
    var metaId = firstNonEmpty(fromMeta("kajabi:member-id"), fromMeta("member-id"));
    var metaEmail = firstNonEmpty(fromMeta("kajabi:member-email"), fromMeta("member-email"));
    if (metaId || metaEmail) {
      return {
        member: {
          id: firstNonEmpty(metaId, metaEmail && "email:" + metaEmail.toLowerCase()),
          email: metaEmail,
          name: fromMeta("kajabi:member-name"),
        },
        source: "meta",
      };
    }

    // 5. A data attribute anywhere in the document.
    var node = document.querySelector("[data-member-id]");
    if (node) {
      return {
        member: {
          id: firstNonEmpty(node.getAttribute("data-member-id")),
          email: firstNonEmpty(node.getAttribute("data-member-email")),
          name: firstNonEmpty(node.getAttribute("data-member-name")),
        },
        source: "dom",
      };
    }

    return { member: null, source: "none" };
  }

  // ==========================================================================
  // 4. Signal collection
  // ==========================================================================

  function timezoneName() {
    try {
      return Intl.DateTimeFormat().resolvedOptions().timeZone || "";
    } catch (e) {
      return "";
    }
  }

  /**
   * navigator.platform is deprecated, so the modern userAgentData hint is
   * preferred and the legacy property is only a fallback for browsers that do
   * not implement User-Agent Client Hints (Safari and Firefox today).
   */
  function platformName() {
    try {
      if (navigator.userAgentData && navigator.userAgentData.platform) {
        return navigator.userAgentData.platform;
      }
      return navigator.platform || "";
    } catch (e) {
      return "";
    }
  }

  function collectDevice() {
    var n = navigator;
    var s = window.screen || {};
    return {
      user_agent: n.userAgent || "",
      platform: platformName(),
      screen_width: s.width || 0,
      screen_height: s.height || 0,
      viewport_width: window.innerWidth || 0,
      viewport_height: window.innerHeight || 0,
      pixel_ratio: window.devicePixelRatio || 1,
      hardware_cores: n.hardwareConcurrency || 0,
      device_memory: n.deviceMemory || 0,
      touch_points: n.maxTouchPoints || 0,
    };
  }

  function collectTemporal() {
    return {
      timezone: timezoneName(),
      timezone_offset: new Date().getTimezoneOffset(),
      language: navigator.language || "",
      client_time: new Date().toISOString(),
    };
  }

  function collectPage() {
    return {
      url: window.location.href.slice(0, 1000),
      path: window.location.pathname + window.location.search,
      title: (document.title || "").slice(0, 300),
      referrer: (document.referrer || "").slice(0, 1000),
    };
  }

  // ==========================================================================
  // 5. Transport
  // ==========================================================================
  //
  // fetch with keepalive where available, sendBeacon for the closing page, and
  // XHR as the last resort. A failed send is never retried aggressively: a
  // missed heartbeat costs at most one window, and hammering a struggling
  // server from every member's browser would be far worse than a gap.

  var state = {
    memberId: null,
    memberEmail: null,
    memberName: null,
    memberSource: "none",
    anonymous: false,
    fingerprint: null,
    fingerprintSource: null,
    sessionId: getSessionId(),
    visitorId: getVisitorId(),
    started: false,
    heartbeatTimer: null,
    lastPath: null,
    consecutiveFailures: 0,
  };

  function buildPayload(eventType) {
    return {
      site_id: CONFIG.siteId,
      member: {
        id: state.memberId,
        email: state.memberEmail,
        name: state.memberName,
        anonymous: state.anonymous,
      },
      session: {
        session_id: state.sessionId,
        visitor_id: state.visitorId,
        fingerprint: state.fingerprint,
        fingerprint_source: state.fingerprintSource,
      },
      event: Object.assign({ type: eventType }, collectPage()),
      device: collectDevice(),
      temporal: collectTemporal(),
      tracker_version: VERSION,
    };
  }

  function url(path) {
    return CONFIG.endpoint + "/api/v1/" + path + (CONFIG.key ? "?key=" + encodeURIComponent(CONFIG.key) : "");
  }

  function send(path, payload, options) {
    var opts = options || {};
    var body = JSON.stringify(payload);
    var target = url(path);

    // A closing page cannot await a fetch; sendBeacon is queued by the browser
    // and survives the navigation.
    if (opts.beacon && navigator.sendBeacon) {
      try {
        // text/plain avoids a CORS preflight on the unload path, where there is
        // no time for one. The server accepts it and parses it as JSON.
        var blob = new Blob([body], { type: "text/plain;charset=UTF-8" });
        if (navigator.sendBeacon(target, blob)) {
          log("beacon", path);
          return;
        }
      } catch (e) {
        /* fall through to fetch */
      }
    }

    if (window.fetch) {
      var init = {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: body,
        credentials: "omit",
        mode: "cors",
        keepalive: !!opts.beacon,
      };
      if (CONFIG.key) init.headers["x-psm-key"] = CONFIG.key;

      window
        .fetch(target, init)
        .then(function (response) {
          state.consecutiveFailures = 0;
          if (CONFIG.debug) {
            response
              .json()
              .then(function (json) {
                log(path, response.status, json);
              })
              .catch(function () {
                log(path, response.status);
              });
          }
        })
        .catch(function (err) {
          state.consecutiveFailures++;
          log(path, "failed", err && err.message);
        });
      return;
    }

    try {
      var xhr = new XMLHttpRequest();
      xhr.open("POST", target, true);
      xhr.setRequestHeader("Content-Type", "application/json");
      if (CONFIG.key) xhr.setRequestHeader("x-psm-key", CONFIG.key);
      xhr.send(body);
    } catch (e) {
      log("send failed", e && e.message);
    }
  }

  // ==========================================================================
  // 6. Lifecycle
  // ==========================================================================

  function trackPageView() {
    state.lastPath = window.location.pathname;
    send("track", buildPayload("page_view"));
  }

  function sendHeartbeat() {
    // A hidden tab is not "in use". Pausing here is what makes the dashboard's
    // concurrency count mean something: three tabs behind a locked phone are
    // not three people watching.
    if (document.visibilityState === "hidden") return;

    // Back off rather than pile on if the server is unreachable.
    if (state.consecutiveFailures >= 5) {
      log("too many consecutive failures - heartbeat paused until the next page view");
      return;
    }
    send("heartbeat", buildPayload("heartbeat"));
  }

  function startHeartbeat() {
    if (state.heartbeatTimer) clearInterval(state.heartbeatTimer);
    state.heartbeatTimer = setInterval(sendHeartbeat, CONFIG.heartbeatSeconds * 1000);
  }

  function endSession() {
    send("session-end", buildPayload("session_end"), { beacon: true });
  }

  /**
   * Kajabi themes navigate without a full reload in places (and members use the
   * back button constantly). Patching the History API plus the popstate event
   * covers both, so a lesson-to-lesson move is recorded as a real page view.
   */
  function watchSpaNavigation() {
    function onNavigate() {
      // The URL updates before the new page renders; a tick later the title is
      // correct too.
      setTimeout(function () {
        if (window.location.pathname !== state.lastPath) trackPageView();
      }, 60);
    }

    ["pushState", "replaceState"].forEach(function (method) {
      var original = history[method];
      if (typeof original !== "function") return;
      history[method] = function () {
        var result = original.apply(this, arguments);
        onNavigate();
        return result;
      };
    });

    window.addEventListener("popstate", onNavigate);
    window.addEventListener("hashchange", onNavigate);
  }

  function watchVisibility() {
    document.addEventListener("visibilitychange", function () {
      // Returning to a tab should refresh presence immediately rather than at
      // the next tick of the interval.
      if (document.visibilityState === "visible") sendHeartbeat();
    });

    /**
     * pagehide only - deliberately NOT beforeunload.
     *
     * A beforeunload listener makes a page ineligible for the browser's
     * back/forward cache, so adding one would measurably slow down navigation
     * for every member on the site. pagehide fires in every case beforeunload
     * does, plus the mobile-Safari cases where beforeunload never fires at all.
     */
    window.addEventListener("pagehide", endSession);
  }

  function start() {
    if (state.started) return;
    state.started = true;

    trackPageView();
    startHeartbeat();
    watchSpaNavigation();
    watchVisibility();

    // Exposed for support and for the install check in the documentation.
    window.PSMTracker = {
      version: VERSION,
      config: CONFIG,
      state: function () {
        return {
          member_id: state.memberId,
          member_email: state.memberEmail,
          member_source: state.memberSource,
          anonymous: state.anonymous,
          fingerprint: state.fingerprint,
          fingerprint_source: state.fingerprintSource,
          session_id: state.sessionId,
          visitor_id: state.visitorId,
          endpoint: CONFIG.endpoint,
        };
      },
      // Manual page view, for themes that render content in a way the automatic
      // navigation watcher cannot see.
      trackPageView: trackPageView,
      identify: function (member) {
        var resolved = fromGlobalObject(member);
        if (!resolved) return false;
        state.memberId = resolved.id;
        state.memberEmail = resolved.email;
        state.memberName = resolved.name;
        state.anonymous = false;
        state.memberSource = "identify()";
        trackPageView();
        return true;
      },
    };

    log("started", window.PSMTracker.state());
  }

  function boot() {
    var resolved = resolveMember();
    state.memberSource = resolved.source;

    if (resolved.member && resolved.member.id) {
      state.memberId = resolved.member.id;
      state.memberEmail = resolved.member.email || null;
      state.memberName = resolved.member.name || null;
      state.anonymous = false;
    } else if (!CONFIG.trackAnonymous) {
      log(
        "No logged-in Kajabi member found on this page - nothing tracked. " +
          "This is expected on public pages. If it happens on a member page, check the Liquid snippet."
      );
      return;
    }

    resolveFingerprint(function (fingerprint, source) {
      state.fingerprint = fingerprint;
      state.fingerprintSource = source;

      // An anonymous visitor is keyed by device, so the same browser stays one
      // "member" row rather than a new one on every page.
      if (!state.memberId) {
        state.memberId = "anon:" + fingerprint;
        state.anonymous = true;
      }

      start();
    });
  }

  // The font probe needs <body>, so wait for the DOM either way.
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", function () {
      try {
        boot();
      } catch (e) {
        log("boot failed", e && e.message);
      }
    });
  } else {
    try {
      boot();
    } catch (e) {
      log("boot failed", e && e.message);
    }
  }
})();
