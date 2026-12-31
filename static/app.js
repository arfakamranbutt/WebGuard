(() => {
  const $ = id => document.getElementById(id);
  const RING_CIRC = 301.59;

  let currentReport = null;
  let activeFilter = "all";
  let allTechOpen = false;
  let stepTimer = null;

  function el(tag, text, className) {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = text;
    if (className) node.className = className;
    return node;
  }

  function toneForFinding(f) {
    if (f.status === "Pass") return "tone-green";
    if (f.status === "Inconclusive" || f.status === "N/A") return "tone-gray";
    if (f.severity === "High") return "tone-red";
    if (f.severity === "Medium" && f.status === "Missing") return "tone-red";
    return "tone-amber";
  }

  function statusLabel(f) {
    if (f.status === "Pass") return "✓ Good";
    if (f.status === "Warning") return "! Improve";
    if (f.status === "Missing") return f.severity === "High" ? "✕ Urgent" : "✕ Missing";
    if (f.status === "Inconclusive") return "? Unchecked";
    return "– N/A";
  }

  function gradeTone(grade) {
    if (grade === "A+" || grade === "A") return "tone-green";
    if (grade === "B" || grade === "C") return "tone-amber";
    return "tone-red";
  }

  function matchesFilter(f, filter) {
    if (filter === "all") return true;
    if (filter === "attention") return f.status === "Missing" || f.status === "Warning";
    if (filter === "passed") return f.status === "Pass";
    return f.status === "Inconclusive" || f.status === "N/A";
  }

  function startLoadingSteps() {
    const items = Array.from(document.querySelectorAll("#scan-steps .step-item"));
    let idx = 0;
    items.forEach((li, i) => {
      li.classList.remove("done", "active");
      if (i === 0) li.classList.add("active");
    });
    clearInterval(stepTimer);
    stepTimer = setInterval(() => {
      if (idx < items.length - 1) {
        items[idx].classList.remove("active");
        items[idx].classList.add("done");
        idx += 1;
        items[idx].classList.add("active");
      }
    }, 650);
  }

  function stopLoadingSteps() {
    clearInterval(stepTimer);
    stepTimer = null;
  }

  async function copyText(text, button, defaultLabel) {
    try {
      await navigator.clipboard.writeText(text);
      button.textContent = "Copied!";
    } catch {
      button.textContent = "Copy manually";
    }
    setTimeout(() => { button.textContent = defaultLabel; }, 1600);
  }

  function buildSnippetSection(snippets, preferredStack) {
    const keys = Object.keys(snippets || {});
    if (!keys.length) return null;

    const labelMap = { nginx: "Nginx", apache: "Apache", vercel: "vercel.json", nextjs: "Next.js" };
    let selected = keys.includes(preferredStack) ? preferredStack : keys[0];

    const wrap = el("div");
    wrap.append(el("div", "Copy-paste fix snippet:", "muted-note"));

    const tabs = el("div", undefined, "snippet-tabs");
    const codeBox = el("div", undefined, "code-wrap");
    const pre = el("pre", snippets[selected]);
    const copyBtn = el("button", "Copy", "copy-btn");
    copyBtn.type = "button";
    copyBtn.addEventListener("click", () => copyText(snippets[selected], copyBtn, "Copy"));

    keys.forEach(k => {
      const btn = el("button", labelMap[k] || k, "tab-btn" + (k === selected ? " active" : ""));
      btn.type = "button";
      btn.addEventListener("click", () => {
        selected = k;
        pre.textContent = snippets[k];
        tabs.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
        btn.classList.add("active");
      });
      tabs.append(btn);
    });

    codeBox.append(pre, copyBtn);
    wrap.append(tabs, codeBox);
    return wrap;
  }

  function makeCard(f, detectedStack) {
    const card = el("article", undefined, `finding-card ${toneForFinding(f)}`);

    const head = el("div", undefined, "card-head");
    const titleBox = el("div");
    titleBox.append(
      el("h4", f.friendly_title || f.check_name, "card-title"),
      el("div", f.technical_name || f.check_name, "card-tech")
    );
    head.append(titleBox, el("span", statusLabel(f), "status-pill"));
    card.append(head);

    if (f.status === "Missing" || f.status === "Warning") {
      const tags = el("div", undefined, "tag-row");
      tags.append(
        el("span", `Importance: ${f.severity}`, "mini-tag"),
        el("span", `Who fixes: ${f.who_fixes}`, "mini-tag"),
        el("span", `Effort: ${f.effort}`, "mini-tag")
      );
      card.append(tags);
    }

    card.append(el("p", f.verdict || f.explanation, "card-verdict"));

    if (f.analogy) {
      const analogy = el("div", undefined, "analogy-box");
      analogy.append(el("strong", "Think of it like: "), f.analogy);
      card.append(analogy);
    }

    const impact = el("p", undefined, "info-line");
    impact.append(el("strong", "What this means: "), f.impact || f.why_it_matters || "");
    card.append(impact);

    const step = el("p", undefined, "info-line");
    step.append(el("strong", "What to do: "), f.action_step || f.recommended_fix || "");
    card.append(step);

    const hasSnippets = f.snippets && Object.keys(f.snippets).length > 0;
    if (f.evidence || hasSnippets) {
      const details = el("details", undefined, "dev-drawer");
      if (allTechOpen) details.open = true;
      details.append(el("summary", hasSnippets
        ? "Show technical details & fix code (for your developer)"
        : "Show technical details (for your developer)"));

      const body = el("div", undefined, "drawer-body");
      if (f.evidence) {
        body.append(
          el("div", "Observed value:", "muted-note"),
          el("div", f.evidence, "evidence-box")
        );
      }
      if (hasSnippets) {
        const snippetBlock = buildSnippetSection(f.snippets, detectedStack);
        if (snippetBlock) body.append(snippetBlock);
      }
      details.append(body);
      card.append(details);
    }

    return card;
  }

  function renderFindings() {
    const container = $("findings-container");
    if (!currentReport) return;

    const filtered = currentReport.findings.filter(f => matchesFilter(f, activeFilter));
    if (!filtered.length) {
      container.replaceChildren(el("div", "No checks match this filter.", "panel muted-note"));
      return;
    }

    const categories = currentReport.categories || [];
    const nodes = [];

    for (const cat of categories) {
      const items = filtered.filter(f => f.category === cat.id);
      if (!items.length) continue;

      const section = el("section", undefined, "cat-section");
      const header = el("div", undefined, "cat-header");
      header.append(el("h3", cat.title), el("p", cat.subtitle));

      const grid = el("div", undefined, "cards-grid");
      items.forEach(f => grid.append(makeCard(f, currentReport.detected_stack)));

      section.append(header, grid);
      nodes.push(section);
    }

    container.replaceChildren(...nodes);
  }

  function updateFilterCounts() {
    const all = currentReport.findings;
    const labels = {
      all: `All checks (${all.length})`,
      attention: `Needs attention (${all.filter(f => matchesFilter(f, "attention")).length})`,
      passed: `Passed (${all.filter(f => matchesFilter(f, "passed")).length})`,
      other: `Skipped / N/A (${all.filter(f => matchesFilter(f, "other")).length})`,
    };
    document.querySelectorAll(".filter-btn").forEach(btn => {
      const key = btn.dataset.filter;
      btn.textContent = labels[key];
      btn.classList.toggle("active", key === activeFilter);
    });
  }

  function renderDiff(diff) {
    const box = $("diff-box");
    if (!diff || !diff.has_previous) {
      box.classList.add("hidden");
      return;
    }

    const delta = diff.score_delta;
    const badge = $("diff-delta");
    badge.className = "diff-delta " + (delta > 0 ? "up" : delta < 0 ? "down" : "flat");
    badge.textContent = delta > 0
      ? `↑ +${delta} pts (from ${diff.previous_grade} / ${diff.previous_score})`
      : delta < 0
      ? `↓ ${delta} pts (from ${diff.previous_grade} / ${diff.previous_score})`
      : `= Same score as last scan (${diff.previous_grade} / ${diff.previous_score})`;

    const items = [];
    (diff.fixed || []).forEach(x => items.push(el("span", `✓ Fixed: ${x.title} (${x.from} → ${x.to})`, "diff-chip fixed")));
    (diff.regressed || []).forEach(x => items.push(el("span", `⚠ Newly broken: ${x.title} (${x.from} → ${x.to})`, "diff-chip regressed")));
    if (!items.length) {
      items.push(el("span", "No individual check changed status since the last scan.", "diff-chip"));
    }

    $("diff-lists").replaceChildren(...items);
    box.classList.remove("hidden");
  }

  function renderHistoryChart(history) {
    const box = $("history-box");
    if (!history || history.length < 2) {
      box.classList.add("hidden");
      return;
    }

    $("history-subtitle").textContent = `Last ${history.length} scan(s) — click any dot to open that report`;
    const ns = "http://www.w3.org/2000/svg";
    const W = 720, H = 140, padL = 36, padR = 20, padT = 16, padB = 26;
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", `0 0 ${W} ${H}`);

    const xAt = i => padL + (i / (history.length - 1)) * (W - padL - padR);
    const yAt = score => padT + ((100 - Math.max(0, Math.min(100, score))) / 100) * (H - padT - padB);

    [0, 50, 100].forEach(val => {
      const y = yAt(val);
      const line = document.createElementNS(ns, "line");
      line.setAttribute("x1", padL); line.setAttribute("x2", W - padR);
      line.setAttribute("y1", y); line.setAttribute("y2", y);
      line.setAttribute("class", "history-grid");
      const lbl = document.createElementNS(ns, "text");
      lbl.setAttribute("x", 4); lbl.setAttribute("y", y + 4);
      lbl.setAttribute("class", "history-axis");
      lbl.textContent = String(val);
      svg.append(line, lbl);
    });

    const d = history.map((pt, i) => `${i === 0 ? "M" : "L"} ${xAt(i).toFixed(1)} ${yAt(pt.score).toFixed(1)}`).join(" ");
    const path = document.createElementNS(ns, "path");
    path.setAttribute("d", d);
    path.setAttribute("class", "history-line");
    svg.append(path);

    history.forEach((pt, i) => {
      const link = document.createElementNS(ns, "a");
      link.setAttribute("href", `/report/${encodeURIComponent(pt.share_slug)}`);
      const dot = document.createElementNS(ns, "circle");
      dot.setAttribute("cx", xAt(i).toFixed(1));
      dot.setAttribute("cy", yAt(pt.score).toFixed(1));
      dot.setAttribute("r", "5.5");
      dot.setAttribute("class", "history-dot");
      const tip = document.createElementNS(ns, "title");
      tip.textContent = `${pt.grade} (${pt.score}/100) — ${new Date(pt.created_at).toLocaleString()}`;
      dot.append(tip);
      link.append(dot);
      svg.append(link);

      if (i === 0 || i === history.length - 1) {
        const dt = document.createElementNS(ns, "text");
        dt.setAttribute("x", xAt(i).toFixed(1));
        dt.setAttribute("y", H - 6);
        dt.setAttribute("text-anchor", i === 0 ? "start" : "end");
        dt.setAttribute("class", "history-axis");
        dt.textContent = new Date(pt.created_at).toLocaleDateString();
        svg.append(dt);
      }
    });

    $("history-chart").replaceChildren(svg);
    box.classList.remove("hidden");
  }

  function buildDeveloperSummary(data) {
    const lines = [
      `WebGuard Security Summary — ${data.final_url}`,
      `Overall Grade: ${data.grade} (${data.score}/100)`,
      `Summary: ${data.verdict.headline}`,
    ];
    if (data.share_slug) {
      lines.push(`Report Link: ${window.location.origin}/report/${data.share_slug}`);
    }
    lines.push("");

    const issues = data.findings.filter(f => f.status === "Missing" || f.status === "Warning");
    if (!issues.length) {
      lines.push("All checked public-facing security protections passed!");
    } else {
      lines.push("Items to address:");
      issues.forEach((f, idx) => {
        lines.push(`${idx + 1}. [${f.severity} / ${f.status}] ${f.friendly_title} (${f.technical_name})`);
        lines.push(`   - Finding: ${f.verdict}`);
        lines.push(`   - Next step: ${f.action_step}`);
        if (f.evidence) lines.push(`   - Observed: ${f.evidence}`);
      });
    }
    lines.push("", "Note: Passive public-header, TLS, cookie, and DNS check only (non-intrusive).");
    return lines.join("\n");
  }

  function showReport(data) {
    currentReport = data;
    activeFilter = "all";
    allTechOpen = false;
    $("toggle-all-tech").textContent = "Show All Technical Details";

    const ring = $("grade-ring-progress");
    const gradeWrap = ring.closest(".grade-wrap");
    gradeWrap.classList.remove("tone-green", "tone-amber", "tone-red");
    gradeWrap.classList.add(gradeTone(data.grade));
    const offset = RING_CIRC * (1 - Math.max(0, Math.min(100, data.score)) / 100);
    ring.setAttribute("stroke-dashoffset", offset.toFixed(2));
    $("grade-letter").textContent = data.grade;
    $("grade-score").textContent = `${data.score} / 100`;

    $("verdict-title").textContent = data.verdict.headline;
    $("verdict-subtitle").textContent = data.verdict.detail;
    let target = `Scanned: ${data.scanned_url}`;
    if (data.final_url !== data.scanned_url) target += ` → ended at ${data.final_url}`;
    const when = data.scanned_at ? new Date(data.scanned_at).toLocaleString() : new Date().toLocaleString();
    $("target-meta").textContent = `${target} · ${when}`;

    const stackNames = {
      vercel: "Vercel", nextjs: "Next.js", nginx: "Nginx",
      apache: "Apache", cloudflare: "Cloudflare", unknown: "Unknown server",
    };
    const badges = [el("span", `Platform: ${stackNames[data.detected_stack] || "Unknown"}`, "meta-pill")];
    if (data.tls_days_left !== null && data.tls_days_left !== undefined) {
      badges.push(el("span", `SSL valid: ${data.tls_days_left} days left`, "meta-pill"));
    }
    if (data.redirect_chain && data.redirect_chain.length > 1) {
      badges.push(el("span", `Redirects: ${data.redirect_chain.length - 1}`, "meta-pill"));
    }
    if (data.db_saved) {
      badges.push(el("span", "Saved to history", "meta-pill"));
    }
    $("scan-badges").replaceChildren(...badges);

    const s = data.summary;
    const tiles = [
      ["Passed", s.passed, "t-green"],
      ["Needs attention", s.needs_attention, s.needs_attention ? "t-amber" : ""],
      ["Skipped / N/A", (s.inconclusive || 0) + (s.not_applicable || 0), ""],
      ["Total checks", s.total, ""],
    ];
    $("summary-stats").replaceChildren(...tiles.map(([lbl, num, cls]) => {
      const box = el("div", undefined, `stat-tile ${cls}`);
      box.append(el("span", String(num), "num"), el("span", lbl, "lbl"));
      return box;
    }));

    const priorities = data.verdict.top_priorities || [];
    if (priorities.length) {
      $("priority-list").replaceChildren(...priorities.map(p => {
        const li = el("li", undefined, "priority-item");
        const top = el("div", undefined, "priority-top");
        top.append(
          el("span", p.title),
          el("span", `${p.severity} · ${p.effort}`, "mini-tag"),
          el("span", `Owner: ${p.who_fixes}`, "mini-tag")
        );
        li.append(top, el("p", p.verdict, "priority-desc"));
        return li;
      }));
      $("priority-box").classList.remove("hidden");
    } else {
      $("priority-box").classList.add("hidden");
    }

    renderDiff(data.diff);
    renderHistoryChart(data.history);

    const watchBox = $("watch-box");
    if (data.domain && data.db_saved) {
      watchBox.classList.remove("hidden");
      $("watch-status").classList.add("hidden");
    } else {
      watchBox.classList.add("hidden");
    }

    $("copy-share-link").classList.toggle("hidden", !data.share_slug);

    updateFilterCounts();
    renderFindings();
    $("report").classList.remove("hidden");
    $("report").scrollIntoView({ behavior: "smooth", block: "start" });
  }

  async function runScan(rawUrl) {
    $("error").classList.add("hidden");
    $("report").classList.add("hidden");
    $("loading").classList.remove("hidden");
    $("scan-button").disabled = true;
    startLoadingSteps();

    try {
      const resp = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: rawUrl }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || "Could not scan that website.");
      showReport(data);
    } catch (err) {
      const known = !(err instanceof SyntaxError || err instanceof TypeError);
      const msg = known ? err.message : "Something went wrong reaching the scanner. Please try again.";
      const isGuard = /only scans public|standard web ports/i.test(msg);
      $("error").classList.toggle("is-guard", isGuard);
      $("error-title").textContent = isGuard ? "Blocked Safely by SSRF Guard" : "Could Not Complete Scan";
      $("error-msg").textContent = msg;
      $("error").classList.remove("hidden");
    } finally {
      stopLoadingSteps();
      $("loading").classList.add("hidden");
      $("scan-button").disabled = false;
    }
  }

  $("scan-form").addEventListener("submit", e => {
    e.preventDefault();
    runScan($("url").value);
  });

  $("quick-try").addEventListener("click", e => {
    const btn = e.target.closest(".chip");
    if (!btn) return;
    $("url").value = btn.dataset.url;
    runScan(btn.dataset.url);
  });

  $("filter-bar").addEventListener("click", e => {
    const btn = e.target.closest(".filter-btn");
    if (!btn || !currentReport) return;
    activeFilter = btn.dataset.filter;
    updateFilterCounts();
    renderFindings();
  });

  $("copy-share-link").addEventListener("click", () => {
    if (!currentReport || !currentReport.share_slug) return;
    const fullUrl = `${window.location.origin}/report/${currentReport.share_slug}`;
    copyText(fullUrl, $("copy-share-link"), "Copy Share Link");
  });

  $("copy-dev-summary").addEventListener("click", () => {
    if (!currentReport) return;
    copyText(buildDeveloperSummary(currentReport), $("copy-dev-summary"), "Copy Summary for Developer");
  });

  $("watch-form").addEventListener("submit", async e => {
    e.preventDefault();
    if (!currentReport || !currentReport.domain) return;
    const statusEl = $("watch-status");
    const btn = $("watch-btn");
    btn.disabled = true;
    statusEl.classList.remove("hidden", "ok", "err");
    statusEl.textContent = "Saving monitoring settings…";

    try {
      const resp = await fetch("/api/watch", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          domain: currentReport.domain,
          webhook_url: $("watch-webhook").value.trim(),
          last_score: currentReport.score,
        }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || "Could not enable monitoring.");
      statusEl.classList.add("ok");
      statusEl.textContent = data.alerts_enabled
        ? `Daily monitor + Discord alerts active for ${data.domain}.`
        : `Daily monitor active for ${data.domain} (history updates automatically).`;
    } catch (err) {
      statusEl.classList.add("err");
      statusEl.textContent = err.message;
    } finally {
      btn.disabled = false;
    }
  });

  $("toggle-all-tech").addEventListener("click", () => {
    allTechOpen = !allTechOpen;
    document.querySelectorAll(".dev-drawer").forEach(d => { d.open = allTechOpen; });
    $("toggle-all-tech").textContent = allTechOpen ? "Hide Technical Details" : "Show All Technical Details";
  });

  $("print-btn").addEventListener("click", () => window.print());

  // Auto-load saved report when visiting /report/<slug>
  const initialTag = $("initial-report");
  if (initialTag) {
    try {
      showReport(JSON.parse(initialTag.textContent));
    } catch { /* ignore malformed payload */ }
  }
})();