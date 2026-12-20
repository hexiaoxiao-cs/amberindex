(() => {
  "use strict";

  const AUTH_TOKEN_KEY = "amberindex_auth_token";
  const state = {
    activeTab: "search",
    searchTimer: null,
    searchSeq: 0,
    searchAbortCtrl: null,
    authPromptOpen: false,
  };

  function getStoredAuthToken() {
    try {
      return sessionStorage.getItem(AUTH_TOKEN_KEY) || "";
    } catch (_) {
      return "";
    }
  }

  function setStoredAuthToken(tok) {
    try {
      if (tok) sessionStorage.setItem(AUTH_TOKEN_KEY, tok);
      else sessionStorage.removeItem(AUTH_TOKEN_KEY);
    } catch (_) {
      // ignore storage restrictions
    }
  }

  function escapeHtml(val) {
    return String(val ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatBytes(bytes) {
    if (bytes === null || bytes === undefined) return "-";
    let v = Number(bytes);
    const units = ["B", "KiB", "MiB", "GiB", "TiB"];
    for (const unit of units) {
      if (v < 1024 || unit === "TiB") {
        return `${v.toFixed(v < 10 && unit !== "B" ? 2 : 1)} ${unit}`;
      }
      v /= 1024;
    }
    return `${bytes} B`;
  }

  function privacyBadge(tier) {
    if (tier === 0) return '<span class="pill pill-danger">Tier 0 · Blacklist</span>';
    if (tier === 2) return '<span class="pill pill-amber">Tier 2 · AI</span>';
    return '<span class="pill pill-muted">Tier 1 · Meta</span>';
  }

  function tierBadge(tier) {
    if (tier === "cold") return '<span class="pill pill-sky">cold</span>';
    if (tier === "staging") return '<span class="pill pill-amber">staging</span>';
    return '<span class="pill pill-ok">hot</span>';
  }

  let toastTimer = null;
  function showToast(msg) {
    const el = document.getElementById("toast");
    el.textContent = msg;
    el.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add("hidden"), 4000);
  }

  async function apiFetch(url, options = {}, _retriedAuth = false) {
    const method = String(options.method || "GET").toUpperCase();
    const extraHeaders = method !== "GET" && method !== "HEAD"
      ? { "X-AmberIndex-Action": "1" }
      : {};
    const token = getStoredAuthToken();
    const authHeaders = token ? { Authorization: `Bearer ${token}` } : {};
    const resp = await fetch(url, {
      ...options,
      headers: {
        "Content-Type": "application/json",
        ...extraHeaders,
        ...authHeaders,
        ...(options.headers || {}),
      },
    });
    if (resp.status === 401 && !_retriedAuth && !state.authPromptOpen) {
      state.authPromptOpen = true;
      try {
        const entered = window.prompt(
          "AmberIndex Web UI requires an auth token (`web.auth_token`). Enter bearer token:"
        );
        if (entered && entered.trim()) {
          setStoredAuthToken(entered.trim());
          state.authPromptOpen = false;
          return apiFetch(url, options, true);
        }
        setStoredAuthToken("");
      } finally {
        state.authPromptOpen = false;
      }
    }
    if (!resp.ok) {
      let detail = `${resp.status} ${resp.statusText}`;
      try {
        const err = await resp.json();
        if (err.detail) detail = err.detail;
      } catch (_) {
        // ignore JSON parse error
      }
      throw new Error(detail);
    }
    return resp.json();
  }

  async function copyText(text, label = "Copied to clipboard") {
    try {
      await navigator.clipboard.writeText(text);
      showToast(label);
    } catch (_) {
      showToast(text);
    }
  }

  // --- Navigation ---
  function switchTab(tabName) {
    state.activeTab = tabName;
    document.querySelectorAll(".nav-tab").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tab === tabName);
    });
    document.querySelectorAll(".tab-panel").forEach((sec) => {
      sec.classList.toggle("active", sec.id === `tab-${tabName}`);
    });
    if (tabName === "search") runSearch();
    if (tabName === "dashboard") loadDashboard();
    if (tabName === "tapes") loadTapesAndBatches();
    if (tabName === "policy") loadPrivacyEndpoints();
  }

  // --- Health & Volume Select ---
  async function loadHealth() {
    const pill = document.getElementById("health-pill");
    try {
      const h = await apiFetch("/api/health");
      const allOk = Object.values(h).every((s) => s && s.ok);
      pill.className = `pill ${allOk ? "pill-ok" : "pill-amber"}`;
      pill.textContent = allOk ? "All Systems Healthy" : "Degraded";
      renderHealthGrid(h);
    } catch (err) {
      pill.className = "pill pill-danger";
      pill.textContent = "API Offline";
    }
  }

  function renderHealthGrid(h) {
    const grid = document.getElementById("health-grid");
    const items = [
      ["PostgreSQL 17 + pgvector", h.postgres],
      ["Meilisearch Read-Model", h.meilisearch],
      ["Apache Tika (skipOcr)", h.tika],
      ["ntfy Notifications", h.ntfy],
    ];
    grid.innerHTML = items
      .map(([name, info]) => {
        const ok = info && info.ok;
        const badge = info && info.disabled
          ? '<span class="pill pill-muted">DISABLED</span>'
          : ok
            ? '<span class="pill pill-ok">HEALTHY</span>'
            : '<span class="pill pill-danger">DOWN</span>';
        return `<div class="health-card"><strong>${escapeHtml(name)}</strong>${badge}</div>`;
      })
      .join("");
  }

  async function populateVolumeFilter() {
    try {
      const data = await apiFetch("/api/volumes");
      const sel = document.getElementById("filter-volume");
      const current = sel.value;
      sel.innerHTML = '<option value="">All volumes</option>' +
        data.volumes
          .map(
            (v) =>
              `<option value="${escapeHtml(v.volume_id)}">${escapeHtml(v.volume_id)} (${escapeHtml(v.tier)})</option>`
          )
          .join("");
      sel.value = current;
    } catch (_) {
      // ignore on boot
    }
  }

  // --- Search & Browse ---
  async function runSearch() {
    const q = document.getElementById("search-input").value.trim();
    const tier = document.getElementById("filter-tier").value;
    const volume = document.getElementById("filter-volume").value;
    const docType = document.getElementById("filter-doctype").value;
    const privacy = document.getElementById("filter-privacy").value;
    const hybrid = document.getElementById("hybrid-toggle").checked;

    const params = new URLSearchParams();
    if (q) params.set("q", q);
    if (tier) params.set("tier", tier);
    if (volume) params.set("volume", volume);
    if (docType) params.set("doc_type", docType);
    if (privacy !== "") params.set("privacy_tier", privacy);
    if (hybrid) params.set("hybrid", "true");
    params.set("limit", "48");

    const metaEl = document.getElementById("search-meta");
    const grid = document.getElementById("search-results");
    metaEl.textContent = "Searching...";

    if (state.searchAbortCtrl) {
      state.searchAbortCtrl.abort();
    }
    const ctrl = new AbortController();
    state.searchAbortCtrl = ctrl;
    const seq = ++state.searchSeq;

    try {
      const data = await apiFetch(`/api/search?${params.toString()}`, { signal: ctrl.signal });
      if (seq !== state.searchSeq) return;
      metaEl.textContent = `${data.total} result(s)${data.hybrid_used ? " · Hybrid AI" : ""}`;
      if (!data.hits.length) {
        grid.innerHTML = `
          <div class="empty-state">
            <strong>No matching archived files found.</strong>
            <p class="small">Try broadening filters or click <em>Scan NAS-HOT</em> in Dashboard.</p>
          </div>`;
        return;
      }

      grid.innerHTML = data.hits
        .map((hit) => {
          const title = hit.filenames[0] || hit.sha256.slice(0, 16);
          const primaryPath = hit.paths[0] || "";
          const isTier0 = hit.privacy_tier === 0;

          let thumbHtml = "";
          if (hit.thumbnail_url) {
            thumbHtml = `
              <div class="result-thumb">
                <img src="${escapeHtml(hit.thumbnail_url)}" alt="${escapeHtml(title)}" loading="lazy" />
              </div>`;
          } else if (isTier0) {
            thumbHtml = `
              <div class="result-thumb thumb-tier0">
                <div class="thumb-placeholder">
                  <strong>Tier 0 Protected</strong>
                  <div class="small">Zero preview · Zero content indexed</div>
                </div>
              </div>`;
          } else {
            thumbHtml = `
              <div class="result-thumb">
                <div class="thumb-placeholder">
                  <div class="mono small">${escapeHtml(hit.doc_type || hit.mime_type)}</div>
                  <div class="small muted">${escapeHtml(formatBytes(hit.size_bytes))}</div>
                </div>
              </div>`;
          }

          const wtf = hit.where_to_find || {
            online_nas: [],
            optical_worm: [],
            offsite_nas: [],
            cold_archive: [],
            bareos_backups: [],
          };
          const whereBadges = [
            ...(wtf.online_nas || []).map(
              (n) => `<span class="pill pill-ok" title="${escapeHtml(n.rel_path)}">NAS · ${escapeHtml(n.label || n.volume_id)}</span>`
            ),
            ...(wtf.optical_worm || []).map(
              (o) => `<span class="pill pill-indigo">Blu-ray · ${escapeHtml(o.volume_id)}</span>`
            ),
            ...(wtf.offsite_nas || []).map(
              (r) => `<span class="pill pill-teal">Offsite · ${escapeHtml(r.volume_id)} (${escapeHtml(r.geo_zone)})</span>`
            ),
            ...(wtf.cold_archive || []).map(
              (c) => `<span class="pill pill-sky">${escapeHtml(c.driver === "disk" ? "Disk" : "LTFS")} · ${escapeHtml(c.volume_id)}</span>`
            ),
            ...(wtf.bareos_backups || []).map(
              (b) => `<span class="pill pill-violet">Bareos · ${escapeHtml(b.volume_id)}${b.job_id ? ` #${b.job_id}` : ""}</span>`
            ),
          ].join("");
          const fallbackVolBadges = whereBadges
            ? whereBadges
            : hit.volume_ids
                .map((v) => `<span class="pill pill-sky">${escapeHtml(v)}</span>`)
                .join("");
          const copyBadge = hit.verified_cold_copies >= 2
            ? '<span class="pill pill-ok">2x Cold Verified</span>'
            : hit.verified_cold_copies === 1
              ? '<span class="pill pill-amber">1x Cold</span>'
              : "";
          const av1Badge = hit.has_av1_online
            ? '<span class="pill pill-amber">AV1 Online</span>'
            : "";

          const summaryHtml = hit.summary
            ? `<div class="result-summary">${escapeHtml(hit.summary)}</div>`
            : "";

          return `
            <article class="result-card" data-sha="${escapeHtml(hit.sha256)}">
              ${thumbHtml}
              <div class="result-body">
                <div class="result-title">${escapeHtml(title)}</div>
                <div class="result-path">${escapeHtml(primaryPath)}</div>
                ${summaryHtml}
                <div class="badge-row">
                  ${privacyBadge(hit.privacy_tier)}
                  ${fallbackVolBadges}
                  ${copyBadge}
                  ${av1Badge}
                </div>
              </div>
            </article>`;
        })
        .join("");

      grid.querySelectorAll(".result-card").forEach((card) => {
        card.addEventListener("click", () => openObjectDrawer(card.dataset.sha));
      });
    } catch (err) {
      if (err && err.name === "AbortError") {
        return;
      }
      metaEl.textContent = "Error";
      grid.innerHTML = `<div class="empty-state">Search failed: ${escapeHtml(err.message)}</div>`;
    }
  }

  // --- Object Inspector Drawer ---
  function closeDrawer() {
    document.getElementById("drawer-backdrop").classList.add("hidden");
    document.getElementById("object-drawer").classList.add("hidden");
  }

  async function openObjectDrawer(sha256) {
    const backdrop = document.getElementById("drawer-backdrop");
    const drawer = document.getElementById("object-drawer");
    const titleEl = document.getElementById("drawer-title");
    const subEl = document.getElementById("drawer-subtitle");
    const bodyEl = document.getElementById("drawer-body");

    backdrop.classList.remove("hidden");
    drawer.classList.remove("hidden");
    titleEl.textContent = "Loading...";
    subEl.textContent = sha256;
    bodyEl.innerHTML = '<div class="muted">Fetching live catalog record from PostgreSQL...</div>';

    try {
      const data = await apiFetch(`/api/objects/${encodeURIComponent(sha256)}`);
      const obj = data.object;
      const firstLoc = data.locations.find((l) => l.state === "active") || data.locations[0];
      const fname = firstLoc ? firstLoc.rel_path.split("/").pop() : sha256.slice(0, 16);
      titleEl.textContent = fname;
      subEl.textContent = `${obj.sha256} · ${formatBytes(obj.size_bytes)} · ${obj.mime_type}`;

      const sections = [];

      // Privacy & identity strip
      sections.push(`
        <div class="badge-row">
          ${privacyBadge(obj.privacy_tier)}
          ${data.has_embedding ? '<span class="pill pill-amber">Vector Embedded</span>' : ""}
          <button class="btn btn-ghost btn-sm" id="copy-sha-btn">Copy SHA-256</button>
        </div>`);

      // Tier 0 notice OR media preview (local Web UI may render local Tier 0 proxies)
      const hideTier0 = obj.privacy_tier === 0 && !obj.local_sensitive_visible;
      if (hideTier0) {
        sections.push(`
          <div class="policy-verdict">
            <span class="pill pill-danger">Invariant 5 · Default-Deny Hard Blacklist</span>
            <p class="small muted" style="margin:8px 0 0;">
              This file is classified as Tier 0. Remote proxies, text, AI understanding,
              embeddings, and content fields are blocked and omitted.
            </p>
          </div>`);
      } else {
        const visualArt = data.artifacts.find((a) =>
          ["vlm_proxy_1024", "storyboard_3x3", "thumb_webp"].includes(a.artifact_type)
        );
        const audioArt = data.artifacts.find((a) => a.artifact_type === "audio_mono");
        if (visualArt || audioArt) {
          let mediaHtml = '<div class="drawer-section"><h4>Online Lightweight Proxy</h4>';
          if (visualArt) {
            mediaHtml += `<img class="preview-media" src="${escapeHtml(visualArt.url)}" alt="${escapeHtml(fname)}" />`;
          }
          if (audioArt) {
            mediaHtml += `<audio controls style="width:100%;margin-top:8px;" src="${escapeHtml(audioArt.url)}"></audio>`;
          }
          mediaHtml += "</div>";
          sections.push(mediaHtml);
        }
      }

      // Universal Search "Where To Find It" summary card
      const wtf = data.where_to_find || {
        online_nas: [],
        optical_worm: [],
        offsite_nas: [],
        cold_archive: [],
        bareos_backups: [],
      };
      const whereCards = [];
      if ((wtf.online_nas || []).length) {
        whereCards.push(
          `<div class="where-group"><span class="pill pill-ok">Online NAS / Hot Disk</span>` +
            wtf.online_nas
              .map(
                (n) =>
                  `<div class="where-item"><strong>${escapeHtml(n.label || n.volume_id)}</strong> <span class="mono small muted">${escapeHtml(n.rel_path)}</span></div>`
              )
              .join("") +
            `</div>`
        );
      }
      if ((wtf.optical_worm || []).length) {
        whereCards.push(
          `<div class="where-group"><span class="pill pill-indigo">Blu-ray WORM Disc (Optical)</span>` +
            wtf.optical_worm
              .map(
                (o) =>
                  `<div class="where-item"><strong>${escapeHtml(o.volume_id)}</strong> (${escapeHtml(o.media_profile)} · ${escapeHtml(o.geo_zone)}) <span class="mono small muted">${escapeHtml(o.rel_path)}</span></div>`
              )
              .join("") +
            `</div>`
        );
      }
      if ((wtf.offsite_nas || []).length) {
        whereCards.push(
          `<div class="where-group"><span class="pill pill-teal">Offsite Remote NAS</span>` +
            wtf.offsite_nas
              .map(
                (r) =>
                  `<div class="where-item"><strong>${escapeHtml(r.label || r.volume_id)}</strong> (${escapeHtml(r.geo_zone)}${r.encrypted ? " · E2E encrypted" : ""}) <span class="mono small muted">${escapeHtml(r.rel_path)}</span></div>`
              )
              .join("") +
            `</div>`
        );
      }
      if ((wtf.cold_archive || []).length) {
        whereCards.push(
          `<div class="where-group"><span class="pill pill-sky">Offline Cold Archive (LTFS / Cold HDD)</span>` +
            wtf.cold_archive
              .map(
                (c) =>
                  `<div class="where-item"><strong>${escapeHtml(c.volume_id)}</strong> (${escapeHtml(c.driver)}) <span class="mono small muted">${escapeHtml(c.container_path || c.rel_path)}${c.data_offset !== null ? ` @ offset ${c.data_offset}` : ""}</span></div>`
              )
              .join("") +
            `</div>`
        );
      }
      if ((wtf.bareos_backups || []).length) {
        whereCards.push(
          `<div class="where-group"><span class="pill pill-violet">Bareos Backup Tapes / Pools</span>` +
            wtf.bareos_backups
              .map(
                (b) =>
                  `<div class="where-item"><strong>${escapeHtml(b.volume_id)}</strong> <span class="small muted">Job #${escapeHtml(b.job_id)} · ${escapeHtml(b.client || "bareos")} · VolFile ${escapeHtml(b.tape_files || "-")} · Part ${escapeHtml(b.part || "1/1")}</span><br><span class="mono small muted">${escapeHtml(b.rel_path)}</span></div>`
              )
              .join("") +
            `</div>`
        );
      }
      if (whereCards.length) {
        sections.push(
          `<div class="drawer-section"><h4>Where To Find It</h4><div class="where-grid">${whereCards.join("")}</div></div>`
        );
      }

      // Physical Locations Ledger (1:N)
      const locRows = data.locations
        .map(
          (l) => `
          <tr>
            <td><strong>${escapeHtml(l.volume_id)}</strong> ${tierBadge(l.volume_tier)}</td>
            <td class="mono small">${escapeHtml(l.rel_path)}${l.container_path ? `<br><span class="muted">tar: ${escapeHtml(l.container_path)}</span>` : ""}</td>
            <td class="mono small">${l.data_offset !== null ? l.data_offset : "-"}</td>
            <td><span class="pill ${l.state === "active" ? "pill-ok" : "pill-muted"}">${escapeHtml(l.state)}</span>${l.verified_at ? '<br><span class="small muted">verified</span>' : ""}</td>
          </tr>`
        )
        .join("");

      sections.push(`
        <div class="drawer-section">
          <h4>Physical Locations (1:N Ledger)</h4>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Volume</th><th>Path / Container</th><th>O(1) Offset</th><th>State</th></tr></thead>
              <tbody>${locRows || '<tr><td colspan="4" class="muted">No locations</td></tr>'}</tbody>
            </table>
          </div>
        </div>`);

      // Ready-to-copy Restore Commands
      if (data.restore_commands.length) {
        const cmds = data.restore_commands
          .map(
            (c, i) => `
            <div class="cmd-box">
              <code>${escapeHtml(c.command)}</code>
              <button class="btn btn-sm btn-secondary copy-cmd-btn" data-idx="${i}">Copy</button>
            </div>`
          )
          .join("");
        sections.push(`<div class="drawer-section"><h4>O(1) Verified Restore Commands</h4>${cmds}</div>`);
      }

      // Asset Lineage Relations
      if (data.relations.length) {
        const relRows = data.relations
          .map(
            (r) => `
            <tr>
              <td><span class="pill pill-amber">${escapeHtml(r.relation_type)}</span></td>
              <td class="mono small">${escapeHtml(r.source_sha256.slice(0, 14))} &rarr; ${escapeHtml(r.derived_sha256.slice(0, 14))}</td>
              <td class="mono small muted">${escapeHtml(JSON.stringify(r.params))}</td>
            </tr>`
          )
          .join("");
        sections.push(`
          <div class="drawer-section">
            <h4>Asset Lineage (object_relations)</h4>
            <div class="table-wrap"><table><thead><tr><th>Type</th><th>Link</th><th>Params</th></tr></thead><tbody>${relRows}</tbody></table></div>
          </div>`);
      }

      // Enrichments (AI Understanding, ExifTool, Tika, Immich)
      if (!hideTier0 && data.enrichments.length) {
        const enrHtml = data.enrichments
          .map((e) => {
            const header = `${e.plugin_name} v${e.plugin_version}${e.model_id ? ` · ${e.model_id}` : ""}`;
            if (e.plugin_name === "tika" && e.payload.text_content) {
              return `
                <div class="drawer-section">
                  <h4>${escapeHtml(header)}</h4>
                  <pre class="text-box">${escapeHtml(e.payload.text_content.slice(0, 8000))}</pre>
                </div>`;
            }
            return `
              <div class="drawer-section">
                <h4>${escapeHtml(header)}</h4>
                <pre class="text-box">${escapeHtml(JSON.stringify(e.payload, null, 2))}</pre>
              </div>`;
          })
          .join("");
        sections.push(enrHtml);
      }

      bodyEl.innerHTML = sections.join("");

      const copyShaBtn = document.getElementById("copy-sha-btn");
      if (copyShaBtn) {
        copyShaBtn.addEventListener("click", () => copyText(obj.sha256, "SHA-256 copied"));
      }
      bodyEl.querySelectorAll(".copy-cmd-btn").forEach((btn) => {
        btn.addEventListener("click", () => {
          const item = data.restore_commands[Number(btn.dataset.idx)];
          if (item) copyText(item.command, "Restore command copied");
        });
      });
    } catch (err) {
      bodyEl.innerHTML = `<div class="empty-state">Failed to load object: ${escapeHtml(err.message)}</div>`;
    }
  }

  // --- Dashboard ---
  async function loadDashboard() {
    await loadHealth();
    try {
      const s = await apiFetch("/api/status");
      const cat = s.catalog;
      const stg = s.staging;

      document.getElementById("stats-cards").innerHTML = `
        <div class="stat-card">
          <div class="stat-label">Unique Objects (SHA-256)</div>
          <div class="stat-value">${cat.total_objects.toLocaleString()}</div>
          <div class="stat-sub">${escapeHtml(formatBytes(cat.total_unique_bytes))} deduplicated</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Privacy Distribution</div>
          <div class="stat-value" style="font-size:16px;margin-top:8px;">
            <span class="pill pill-amber">T2: ${cat.privacy_tiers.tier2}</span>
            <span class="pill pill-muted">T1: ${cat.privacy_tiers.tier1}</span>
            <span class="pill pill-danger">T0: ${cat.privacy_tiers.tier0}</span>
          </div>
          <div class="stat-sub">Strict Default-Deny enforced</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Cold Tape Volumes</div>
          <div class="stat-value">${cat.cold_volumes_count}</div>
          <div class="stat-sub">${cat.volumes_count} total registered volumes</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Pending Staging Batches</div>
          <div class="stat-value">${cat.pending_batches_count}</div>
          <div class="stat-sub">${s.track1 ? `${escapeHtml(s.track1.engine)}: ${s.track1.job_count ?? "?"} uncopied` : "Track 1 catalog not linked"}</div>
        </div>`;

      const cbBadge = document.getElementById("cb-badge");
      cbBadge.className = `pill ${stg.circuit_breaker_active ? "pill-danger" : "pill-ok"}`;
      cbBadge.textContent = stg.circuit_breaker_active ? "PAUSED (>=90%)" : "NORMAL";

      const pct = Math.min(100, Math.max(0, stg.usage_percent));
      document.getElementById("watermark-panel").innerHTML = `
        <div style="display:flex;justify-content:space-between;align-items:baseline;">
          <strong style="font-size:22px;">${pct.toFixed(1)}%</strong>
          <span class="muted small">${escapeHtml(formatBytes(stg.used_bytes))} / ${escapeHtml(formatBytes(stg.total_bytes))}</span>
        </div>
        <div class="meter">
          <div class="meter-fill meter-${escapeHtml(stg.level)}" style="width:${pct}%"></div>
        </div>
        <div class="badge-row">
          <span class="pill pill-muted">Warn: ${stg.thresholds.warn_percent}%</span>
          <span class="pill pill-amber">High: ${stg.thresholds.high_percent}%</span>
          <span class="pill pill-danger">Cap: ${stg.thresholds.circuit_breaker_percent}%</span>
          ${s.abort_flag_active ? '<span class="pill pill-danger">ABORT FLAG SET</span>' : ""}
        </div>`;

      const jobRows = [
        ["Stage 1 · Deterministic", s.jobs.stage1],
        ["Stage 2 · Local AI", s.jobs.stage2],
        ["Stage 3 · Projector", s.jobs.stage3],
      ]
        .map(
          ([label, j]) => `
          <tr>
            <td><strong>${escapeHtml(label)}</strong></td>
            <td>${j.pending}</td>
            <td>${j.running}</td>
            <td>${j.done}</td>
            <td class="muted">${j.skipped}</td>
            <td>${j.failed > 0 ? `<span class="pill pill-danger">${j.failed}</span>` : "0"}</td>
          </tr>`
        )
        .join("");

      document.getElementById("jobs-panel").innerHTML = `
        <div class="table-wrap">
          <table>
            <thead><tr><th>Stage</th><th>Pending</th><th>Running</th><th>Done</th><th>Skipped</th><th>Failed</th></tr></thead>
            <tbody>${jobRows}</tbody>
          </table>
        </div>`;

      await Promise.all([loadCompliance(), loadNodes(), loadImmichStatus()]);
    } catch (err) {
      showToast(`Dashboard error: ${err.message}`);
    }
  }

  async function loadNodes() {
    const el = document.getElementById("nodes-panel");
    const badge = document.getElementById("nodes-badge");
    if (!el) return;
    try {
      const data = await apiFetch("/api/nodes");
      const nodes = data.nodes || [];
      const onlineCount = nodes.filter((n) => n.health === "online").length;
      if (badge) {
        badge.className = `pill ${onlineCount > 0 ? "pill-ok" : "pill-muted"}`;
        badge.textContent = `${onlineCount}/${nodes.length} online · mTLS :${data.node_api_port}`;
      }
      if (!nodes.length) {
        el.innerHTML =
          '<p class="muted small">No distributed Archiver nodes registered yet. Issue a node cert with <code>amberctl pki issue-node</code> and run <code>amberctl node run</code>.</p>';
        return;
      }
      const rows = nodes
        .map((n) => {
          const pillCls =
            n.health === "online"
              ? "pill-ok"
              : n.health === "revoked"
                ? "pill-danger"
                : "pill-amber";
          const caps = (n.capabilities || [])
            .map((c) => `<span class="pill pill-sky">${escapeHtml(c)}</span>`)
            .join(" ");
          return `
            <tr>
              <td><strong>${escapeHtml(n.node_id)}</strong><div class="muted small">${escapeHtml(n.display_name)}</div></td>
              <td><span class="pill ${pillCls}">${escapeHtml(n.health.toUpperCase())}</span></td>
              <td>${caps || '<span class="muted">-</span>'}</td>
              <td>${escapeHtml(n.geo_zone)}</td>
              <td><code>${escapeHtml(n.cert_fingerprint_short || "-")}</code></td>
              <td class="muted small">${n.heartbeat_age_seconds != null ? `${n.heartbeat_age_seconds}s ago` : "-"}</td>
            </tr>`;
        })
        .join("");
      el.innerHTML = `
        <div class="table-wrap">
          <table>
            <thead><tr><th>Node</th><th>Health</th><th>Capabilities</th><th>Geo</th><th>Cert Pin</th><th>Heartbeat</th></tr></thead>
            <tbody>${rows}</tbody>
          </table>
        </div>`;
    } catch (err) {
      el.innerHTML = `<p class="muted small">Failed to load Archiver nodes: ${escapeHtml(err.message)}</p>`;
    }
  }

  async function loadCompliance() {
    const el = document.getElementById("compliance-panel");
    const badge = document.getElementById("compliance-badge");
    if (!el) return;
    try {
      const c = await apiFetch("/api/compliance");
      if (badge) {
        badge.className = `pill ${c.non_compliant_objects === 0 ? "pill-ok" : "pill-amber"}`;
        badge.textContent = `${c.compliant_objects}/${c.total_objects} (${c.compliance_percent}%)`;
      }
      const mediaPills = Object.entries(c.by_media_class || {})
        .map(([k, v]) => `<span class="pill pill-sky">${escapeHtml(k)}: ${v}</span>`)
        .join("");
      const geoPills = Object.entries(c.by_geo_zone || {})
        .map(([k, v]) => `<span class="pill pill-teal">geo:${escapeHtml(k)}: ${v}</span>`)
        .join("");
      const rows = (c.profiles || [])
        .map((p) => {
          const gaps = [
            ...Object.entries(p.missing_by_media_class || {}).map(([m, n]) => `missing ${m}: ${n}`),
            ...Object.entries(p.missing_by_geo_zone || {}).map(([g, n]) => `missing geo:${g}: ${n}`),
          ];
          return `
            <tr>
              <td><strong>${escapeHtml(p.name)}</strong><br><span class="small muted">${escapeHtml(p.description || "")}</span></td>
              <td>${p.total_objects} (${escapeHtml(formatBytes(p.total_bytes))})</td>
              <td><span class="pill ${p.non_compliant_objects === 0 ? "pill-ok" : "pill-amber"}">${p.compliant_objects}/${p.total_objects} (${p.compliance_percent}%)</span></td>
              <td class="small">${gaps.length ? escapeHtml(gaps.join(" · ")) : '<span class="pill pill-ok">All requirements met</span>'}</td>
            </tr>`;
        })
        .join("");
      el.innerHTML = `
        ${mediaPills || geoPills ? `<div class="badge-row" style="margin-bottom:10px;">${mediaPills}${geoPills}</div>` : ""}
        <div class="table-wrap">
          <table>
            <thead><tr><th>Protection Profile</th><th>Objects</th><th>Compliance</th><th>Actionable Gaps</th></tr></thead>
            <tbody>${rows || '<tr><td colspan="4" class="muted">No objects cataloged yet.</td></tr>'}</tbody>
          </table>
        </div>`;
    } catch (err) {
      el.innerHTML = `<div class="muted small">Compliance unavailable: ${escapeHtml(err.message)}</div>`;
    }
  }

  async function loadImmichStatus() {
    const el = document.getElementById("immich-panel");
    if (!el) return;
    try {
      const im = await apiFetch("/api/immich/status");
      if (!im.exists) {
        el.innerHTML = `<div class="muted small">Immich mount not present at <code class="mono">${escapeHtml(im.upload_location)}</code>. Mount your Immich UPLOAD_LOCATION read-only and enable <code>immich.enabled: true</code> in <code>amberindex.yaml</code>.</div>`;
        return;
      }
      const db = im.latest_db_backup;
      const dbPill = db
        ? `<span class="pill ${db.is_fresh ? "pill-ok" : "pill-danger"}">DB Dump: ${db.is_fresh ? "FRESH" : "STALE"} (${db.age_hours}h)</span>`
        : '<span class="pill pill-amber">DB Dump: Missing</span>';
      const cov = im.coverage;
      const warns = (im.warnings || [])
        .map((w) => `<div class="small" style="color:var(--amber);margin-top:6px;">⚠ ${escapeHtml(w)}</div>`)
        .join("");
      el.innerHTML = `
        <div class="badge-row" style="margin-bottom:10px;">
          <span class="pill pill-sky">${im.included_files.toLocaleString()} Originals/Dumps (${escapeHtml(formatBytes(im.included_bytes))})</span>
          <span class="pill pill-muted">Skipped Caches: ${escapeHtml(formatBytes(im.excluded_cache_bytes))}</span>
          ${dbPill}
          <span class="pill ${cov.dual_copy_percent >= 100 && cov.total_tracked_files > 0 ? "pill-ok" : "pill-amber"}">2x LTO Coverage: ${cov.dual_copy_verified}/${cov.total_tracked_files} (${cov.dual_copy_percent}%)</span>
        </div>
        <div class="muted small">Read-only source: <code class="mono">${escapeHtml(im.upload_location)}</code> · Dirs: ${escapeHtml((im.present_include_dirs || []).join(", ") || "-")}</div>
        ${warns}`;
    } catch (err) {
      el.innerHTML = `<div class="muted small">Immich status unavailable: ${escapeHtml(err.message)}</div>`;
    }
  }

  // --- Tapes & Batches ---
  async function loadTapesAndBatches() {
    try {
      const [bData, vData] = await Promise.all([
        apiFetch("/api/batches"),
        apiFetch("/api/volumes"),
      ]);

      const batchesEl = document.getElementById("batches-panel");
      if (!bData.batches.length) {
        batchesEl.innerHTML = '<div class="muted">No staging batches created yet.</div>';
      } else {
        const rows = bData.batches
          .map((b) => {
            const lockPill = b.evicted_at
              ? '<span class="pill pill-muted">EVICTED</span>'
              : b.can_evict
                ? '<span class="pill pill-ok">UNLOCKED (READY)</span>'
                : `<span class="pill pill-amber">LOCKED (${escapeHtml(b.eviction_status)})</span>`;
            return `
              <tr>
                <td class="mono small"><strong>${escapeHtml(b.batch_id)}</strong></td>
                <td class="mono small">${escapeHtml(b.pair_id)}</td>
                <td>${escapeHtml(formatBytes(b.total_bytes))}</td>
                <td>${b.stage1_done ? '<span class="pill pill-ok">DONE</span>' : '<span class="pill pill-amber">PENDING</span>'}</td>
                <td class="mono small">${b.copy_a_verified ? `<span class="pill pill-ok">${escapeHtml(b.copy_a_volume)}</span>` : "-"}</td>
                <td class="mono small">${b.copy_b_verified ? `<span class="pill pill-ok">${escapeHtml(b.copy_b_volume)}</span>` : "-"}</td>
                <td>${lockPill}</td>
              </tr>`;
          })
          .join("");
        batchesEl.innerHTML = `
          <div class="table-wrap">
            <table>
              <thead><tr><th>Batch</th><th>Pair</th><th>Size</th><th>Stage 1</th><th>Copy A</th><th>Copy B</th><th>Dual-Copy Lock</th></tr></thead>
              <tbody>${rows}</tbody>
            </table>
          </div>`;
      }

      const volGrid = document.getElementById("volumes-grid");
      if (!vData.volumes.length) {
        volGrid.innerHTML = '<div class="empty-state">No volumes registered yet. Run a scan or initialize a tape pair.</div>';
      } else {
        volGrid.innerHTML = vData.volumes
          .map((v) => {
            const pct = v.usage_percent !== null ? Math.min(100, v.usage_percent) : null;
            return `
              <div class="card">
                <div class="card-head">
                  <strong class="mono">${escapeHtml(v.volume_id)}</strong>
                  ${tierBadge(v.tier)}
                </div>
                <div class="badge-row" style="margin-bottom:10px;">
                  <span class="pill pill-muted">${escapeHtml(v.driver)}</span>
                  <span class="pill ${v.status === "sealed" ? "pill-amber" : "pill-ok"}">${escapeHtml(v.status)}</span>
                  ${v.pair_id ? `<span class="pill pill-sky">Pair ${escapeHtml(v.pair_id)}</span>` : ""}
                </div>
                <div class="small muted">Active indexed files: <strong>${v.active_files_count}</strong></div>
                ${
                  pct !== null
                    ? `<div class="meter"><div class="meter-fill ${pct >= 93 ? "meter-circuit_breaker" : "meter-green"}" style="width:${pct}%"></div></div>
                       <div class="small muted">${pct.toFixed(1)}% (${escapeHtml(formatBytes(v.used_bytes))} / ${escapeHtml(formatBytes(v.capacity_bytes))})</div>`
                    : ""
                }
                ${v.encryption_kad ? `<div class="mono small muted" style="margin-top:8px;">AES-256 KAD: ${escapeHtml(v.encryption_kad)}</div>` : ""}
              </div>`;
          })
          .join("");
      }
    } catch (err) {
      showToast(`Failed loading tapes: ${err.message}`);
    }
  }

  // --- Privacy Policy & Locality Matrix ---
  async function loadPrivacyEndpoints() {
    const el = document.getElementById("endpoints-locality-panel");
    try {
      const data = await apiFetch("/api/privacy/endpoints");
      const priv = data.privacy;
      const rows = data.endpoints
        .map((ep) => {
          const locPill = ep.locality === "local"
            ? '<span class="pill pill-ok">LOCAL</span>'
            : '<span class="pill pill-amber">REMOTE</span>';
          const redactPill = ep.desensitize_outbound
            ? '<span class="pill pill-amber">DESENSITIZED</span>'
            : '<span class="pill pill-muted">RAW LOCAL</span>';
          const t0Pill = ep.sensitive_tier0 === "allow"
            ? '<span class="pill pill-ok">ALLOW (LOCAL)</span>'
            : ep.sensitive_tier0 === "block"
              ? '<span class="pill pill-danger">BLOCK</span>'
              : `<span class="pill pill-amber">${escapeHtml(ep.sensitive_tier0.toUpperCase())}</span>`;
          return `
            <tr>
              <td><strong>${escapeHtml(ep.name)}</strong></td>
              <td class="mono small muted">${escapeHtml(ep.target)}</td>
              <td>${locPill}</td>
              <td>${redactPill}</td>
              <td>${t0Pill}</td>
            </tr>`;
        })
        .join("");

      const des = data.desensitizer || {};
      const engCls =
        des.active_engine === "presidio" || des.active_engine === "presidio_http"
          ? "pill-ok"
          : "pill-amber";
      const engLabel =
        des.active_engine === "presidio"
          ? "Microsoft Presidio (local NER)"
          : des.active_engine === "presidio_http"
            ? "Microsoft Presidio (HTTP)"
            : "Built-in Regex";

      el.innerHTML = `
        <div class="badge-row" style="margin-bottom:12px;">
          <span class="pill ${engCls}">Engine: ${escapeHtml(engLabel)}</span>
          <span class="pill ${priv.allow_sensitive_on_local ? "pill-ok" : "pill-danger"}">allow_sensitive_on_local: ${priv.allow_sensitive_on_local}</span>
          <span class="pill ${priv.desensitize_remote_requests ? "pill-ok" : "pill-danger"}">desensitize_remote_requests: ${priv.desensitize_remote_requests}</span>
          <span class="pill pill-sky">remote_tier0_policy: ${escapeHtml(priv.remote_tier0_policy)}</span>
        </div>
        ${des.note ? `<div class="muted small" style="margin-bottom:10px;">${escapeHtml(des.note)}</div>` : ""}
        <div class="table-wrap">
          <table>
            <thead><tr><th>Service / Processor</th><th>Target</th><th>Locality</th><th>Outbound Redaction</th><th>Tier 0 Policy</th></tr></thead>
            <tbody>${rows}</tbody>
          </table>
        </div>`;
    } catch (err) {
      el.innerHTML = `<div class="muted">Failed to load endpoint locality: ${escapeHtml(err.message)}</div>`;
    }
  }

  async function runDesensitizePreview(textVal) {
    const out = document.getElementById("desensitize-result");
    try {
      const res = await apiFetch("/api/privacy/desensitize", {
        method: "POST",
        body: JSON.stringify({ text: textVal }),
      });
      const badges = Object.entries(res.redaction_counts)
        .map(([k, n]) => `<span class="pill pill-amber">${escapeHtml(k)}: ${n}</span>`)
        .join("");
      const engTag = res.active_engine
        ? `<span class="pill pill-sky">Engine: ${escapeHtml(res.active_engine)}${res.loaded_languages?.length ? ` (${escapeHtml(res.loaded_languages.join(", "))})` : ""}</span>`
        : "";
      out.innerHTML = `
        <div class="policy-verdict">
          <div class="badge-row" style="margin-bottom:10px;">
            ${engTag}
            <span class="pill pill-ok">Total Redactions: ${res.total_redactions}</span>
            ${badges}
          </div>
          <pre class="text-box">${escapeHtml(res.desensitized_text)}</pre>
        </div>`;
    } catch (err) {
      out.innerHTML = `<div class="policy-verdict"><span class="pill pill-danger">Error</span> ${escapeHtml(err.message)}</div>`;
    }
  }

  async function runPolicyCheck(pathVal, mimeVal, isDir) {
    const out = document.getElementById("policy-result");
    try {
      const res = await apiFetch("/api/policy/check", {
        method: "POST",
        body: JSON.stringify({
          path: pathVal,
          mime_type: mimeVal || null,
          is_dir: isDir,
        }),
      });

      const decisions = res.endpoint_decisions || {};
      const caps = Object.entries(decisions)
        .map(([k, mode]) => {
          const cls = mode === "allow_local"
            ? "pill-ok"
            : mode === "desensitize"
              ? "pill-amber"
              : "pill-danger";
          const label = mode === "allow_local"
            ? "LOCAL ALLOW"
            : mode === "desensitize"
              ? "REMOTE DESENSITIZE"
              : "DENY";
          return `<span class="pill ${cls}">${label} · ${escapeHtml(k)}</span>`;
        })
        .join("");

      out.innerHTML = `
        <div class="policy-verdict">
          <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
            ${privacyBadge(res.tier)}
            <code class="mono small">${escapeHtml(res.normalized_path || "(empty)")}</code>
          </div>
          <p class="small" style="margin:10px 0 4px;"><strong>Matched rule:</strong> <code class="mono">${escapeHtml(res.matched_rule)}</code> (${escapeHtml(res.rule_kind)})</p>
          <p class="small muted" style="margin:0;">${escapeHtml(res.reason)}</p>
          <div class="cap-grid">${caps}</div>
        </div>`;
    } catch (err) {
      out.innerHTML = `<div class="policy-verdict"><span class="pill pill-danger">Error</span> ${escapeHtml(err.message)}</div>`;
    }
  }

  // --- Actions ---
  async function bindActions() {
    document.getElementById("act-scan").addEventListener("click", async (e) => {
      const btn = e.currentTarget;
      btn.disabled = true;
      try {
        const res = await apiFetch("/api/actions/scan", {
          method: "POST",
          body: JSON.stringify({ volume: "NAS-HOT" }),
        });
        showToast(
          `Scan complete: ${res.scanned_files} files (${res.new_objects} new, ${res.cache_hits} cached, ${res.tier0_files} Tier 0)`
        );
        await Promise.all([loadDashboard(), populateVolumeFilter()]);
      } catch (err) {
        showToast(`Scan failed: ${err.message}`);
      } finally {
        btn.disabled = false;
      }
    });

    document.getElementById("act-reindex").addEventListener("click", async (e) => {
      const btn = e.currentTarget;
      btn.disabled = true;
      try {
        const res = await apiFetch("/api/actions/reindex", { method: "POST" });
        showToast(`Rebuilt Meilisearch index (${res.reindexed} documents)`);
      } catch (err) {
        showToast(`Reindex failed: ${err.message}`);
      } finally {
        btn.disabled = false;
      }
    });

    document.getElementById("act-evict").addEventListener("click", async (e) => {
      const btn = e.currentTarget;
      btn.disabled = true;
      try {
        const res = await apiFetch("/api/actions/evict", { method: "POST" });
        const count = res.evicted_batches.length;
        const blocked = Object.keys(res.blocked_batches).length;
        showToast(`Evicted ${count} batch(es); ${blocked} batch(es) remain protected by Dual-Copy Lock.`);
        await loadDashboard();
      } catch (err) {
        showToast(`Eviction check failed: ${err.message}`);
      } finally {
        btn.disabled = false;
      }
    });

    document.getElementById("act-abort").addEventListener("click", async () => {
      try {
        const res = await apiFetch("/api/actions/abort", { method: "POST" });
        showToast(`Abort flag created: ${res.abort_flag_file}`);
        await loadDashboard();
      } catch (err) {
        showToast(`Abort failed: ${err.message}`);
      }
    });

    const immichBtn = document.getElementById("act-immich-scan");
    if (immichBtn) {
      immichBtn.addEventListener("click", async (e) => {
        const btn = e.currentTarget;
        btn.disabled = true;
        try {
          const res = await apiFetch("/api/actions/immich/scan", { method: "POST" });
          showToast(`Immich scan complete: ${res.scanned_files} files (${res.new_objects} new)`);
          await Promise.all([loadDashboard(), populateVolumeFilter()]);
        } catch (err) {
          showToast(`Immich scan failed: ${err.message}`);
        } finally {
          btn.disabled = false;
        }
      });
    }
  }

  // --- Init ---
  function init() {
    document.querySelectorAll(".nav-tab").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });
    document.getElementById("brand-home").addEventListener("click", () => switchTab("search"));
    document.getElementById("refresh-btn").addEventListener("click", () => {
      loadHealth();
      populateVolumeFilter();
      switchTab(state.activeTab);
    });

    const searchInput = document.getElementById("search-input");
    searchInput.addEventListener("input", () => {
      clearTimeout(state.searchTimer);
      state.searchTimer = setTimeout(runSearch, 200);
    });
    searchInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        clearTimeout(state.searchTimer);
        runSearch();
      }
    });
    document.getElementById("search-btn").addEventListener("click", runSearch);
    ["filter-tier", "filter-volume", "filter-doctype", "filter-privacy", "hybrid-toggle"].forEach(
      (id) => document.getElementById(id).addEventListener("change", runSearch)
    );
    document.getElementById("clear-filters-btn").addEventListener("click", () => {
      searchInput.value = "";
      document.getElementById("filter-tier").value = "";
      document.getElementById("filter-volume").value = "";
      document.getElementById("filter-doctype").value = "";
      document.getElementById("filter-privacy").value = "";
      document.getElementById("hybrid-toggle").checked = false;
      runSearch();
    });

    document.getElementById("drawer-close").addEventListener("click", closeDrawer);
    document.getElementById("drawer-backdrop").addEventListener("click", closeDrawer);

    document.getElementById("policy-form").addEventListener("submit", (e) => {
      e.preventDefault();
      runPolicyCheck(
        document.getElementById("policy-path").value,
        document.getElementById("policy-mime").value,
        document.getElementById("policy-isdir").checked
      );
    });
    document.getElementById("desensitize-form").addEventListener("submit", (e) => {
      e.preventDefault();
      runDesensitizePreview(document.getElementById("desensitize-input").value);
    });
    document.querySelectorAll(".quick-examples .chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        document.getElementById("policy-path").value = chip.dataset.example;
        document.getElementById("policy-mime").value = chip.dataset.mime || "";
        document.getElementById("policy-isdir").checked = false;
        runPolicyCheck(chip.dataset.example, chip.dataset.mime || "", false);
      });
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") closeDrawer();
      const active = document.activeElement;
      const isEditing =
        active &&
        (active.tagName === "INPUT" ||
          active.tagName === "TEXTAREA" ||
          active.tagName === "SELECT" ||
          active.isContentEditable);
      if (e.key === "/" && !isEditing) {
        e.preventDefault();
        switchTab("search");
        searchInput.focus();
      }
    });

    bindActions();
    loadHealth();
    populateVolumeFilter();
    runSearch();
  }

  document.addEventListener("DOMContentLoaded", init);
})();
