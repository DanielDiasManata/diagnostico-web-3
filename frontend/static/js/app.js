"use strict";

let currentJobId = null;
let currentEventSource = null;
let currentScanId = null;
let currentReport = null;

document.addEventListener("DOMContentLoaded", () => {
  setupNavigation();
  setupSubtabs();
  setupScanForm();
  setupExportButtons();
  setupMonitorTab();
  setupHistoryTab();
  setupSettingsTab();
  loadSettings();
});

function esc(val) {
  if (val === null || val === undefined) return "";
  return String(val)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function setupNavigation() {
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      const targetTab = btn.getAttribute("data-tab");
      document.getElementById(targetTab).classList.add("active");

      if (targetTab === "tab-monitoramento") loadMonitorData();
      if (targetTab === "tab-historico") loadHistoryData();
      if (targetTab === "tab-configuracoes") loadSettings();
    });
  });
}

function setupSubtabs() {
  document.querySelectorAll(".subtab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".subtab-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".subtab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      document.getElementById(btn.getAttribute("data-subtab")).classList.add("active");
    });
  });
}

function showError(msg) {
  const box = document.getElementById("error-banner");
  box.textContent = msg;
  box.classList.remove("hidden");
}

function hideError() {
  const box = document.getElementById("error-banner");
  box.classList.add("hidden");
  box.textContent = "";
}

function setupScanForm() {
  const form = document.getElementById("scan-form");
  const btnStart = document.getElementById("btn-start-scan");
  const btnCancel = document.getElementById("btn-cancel-scan");

  btnCancel.addEventListener("click", async () => {
    if (!currentJobId) return;
    await fetch(`/api/scan/cancel/${currentJobId}`, { method: "POST" });
    document.getElementById("progress-label").textContent = "Cancelando operação...";
  });

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    hideError();

    const target = document.getElementById("target-input").value.trim();
    const scanPorts = document.getElementById("chk-scan-ports").checked;
    const portMode = document.getElementById("port-mode").value;
    const portTimeout = parseFloat(document.getElementById("port-timeout").value) || 1.0;
    const portConcurrency = parseInt(document.getElementById("port-concurrency").value, 10) || 100;
    const ownerAuthorized = document.getElementById("chk-owner-auth").checked;

    if (!target) {
      showError("Por favor, informe um domínio, URL ou IP público.");
      return;
    }

    if (scanPorts && !ownerAuthorized) {
      showError("Marque a declaração obrigatória de autorização do proprietário antes de iniciar a varredura de portas.");
      return;
    }

    btnStart.disabled = true;
    btnCancel.classList.remove("hidden");
    document.getElementById("export-actions").classList.add("hidden");
    const progWrap = document.getElementById("progress-container");
    progWrap.classList.remove("hidden");
    updateProgress(3, "Enviando solicitação ao motor de diagnóstico...");

    try {
      const resp = await fetch("/api/scan/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target,
          scan_ports: scanPorts,
          port_mode: portMode,
          port_timeout: portTimeout,
          port_concurrency: portConcurrency,
          owner_authorized: ownerAuthorized,
        }),
      });

      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data.detail || "Erro ao iniciar análise.");
      }

      currentJobId = data.job_id;
      listenJobStream(currentJobId);
    } catch (err) {
      btnStart.disabled = false;
      btnCancel.classList.add("hidden");
      progWrap.classList.add("hidden");
      showError(err.message);
    }
  });
}

function updateProgress(pct, message) {
  document.getElementById("progress-fill").style.width = `${pct}%`;
  document.getElementById("progress-percent").textContent = `${pct}%`;
  document.getElementById("progress-label").textContent = message;
}

function listenJobStream(jobId) {
  if (currentEventSource) {
    currentEventSource.close();
  }
  const es = new EventSource(`/api/scan/stream/${jobId}`);
  currentEventSource = es;

  es.onmessage = (event) => {
    const payload = JSON.parse(event.data);
    if (payload.type === "progress") {
      updateProgress(payload.progress, payload.message);
    } else if (payload.type === "completed") {
      es.close();
      finishScanUI();
      renderReport(payload.result);
    } else if (payload.type === "error") {
      es.close();
      finishScanUI();
      showError(payload.message);
    }
  };

  es.onerror = () => {
    es.close();
    finishScanUI();
  };
}

function finishScanUI() {
  document.getElementById("btn-start-scan").disabled = false;
  document.getElementById("btn-cancel-scan").classList.add("hidden");
}

function renderReport(report) {
  currentReport = report;
  currentScanId = report.scan_id || null;

  document.getElementById("results-area").classList.remove("hidden");
  if (currentScanId) {
    document.getElementById("export-actions").classList.remove("hidden");
  }

  const ps = report.posture_score || {};
  document.getElementById("kpi-score").textContent = ps.total_score !== undefined ? `${ps.total_score}/100 (Grau ${ps.grade})` : "N/D";
  document.getElementById("kpi-overall").textContent = report.overall_status || "Concluído";
  document.getElementById("kpi-ip").textContent = report.primary_ip || "Não resolvido";

  const httpsCode = report.availability?.https?.status_code;
  const httpCode = report.availability?.http?.status_code;
  document.getElementById("kpi-http").textContent = httpsCode
    ? `HTTPS ${httpsCode} (${report.availability.https.response_time_ms} ms)`
    : httpCode
    ? `HTTP ${httpCode} (${report.availability.http.response_time_ms} ms)`
    : "Indisponível";

  const ssl = report.ssl || {};
  document.getElementById("kpi-ssl").textContent = ssl.valid
    ? `Válido (${ssl.days_remaining} dias)`
    : ssl.available
    ? "Inválido / Alerta"
    : "Não disponível";

  const openPorts = report.ports?.open_ports || [];
  document.getElementById("kpi-ports").textContent = report.ports?.skipped
    ? "Não executada"
    : `${openPorts.length} aberta(s)`;

  const pillars = ps.pillars || {};
  const pillarRows = Object.values(pillars).map((p) => {
    const badgeCls = p.score >= 20 ? "badge-ok" : p.score >= 12 ? "badge-warn" : "badge-err";
    const deds = (p.deductions || []).length ? p.deductions.map((d) => `<div>${esc(d)}</div>`).join("") : "<em>Nenhuma dedução — configuração adequada.</em>";
    return `<tr><td><strong>${esc(p.label)}</strong></td><td><span class="badge ${badgeCls}">${p.score} / ${p.max} pts</span></td><td>${deds}</td></tr>`;
  });
  if (ps.total_score !== undefined) {
    pillarRows.push(`<tr><td><strong>SCORE CONSOLIDADO</strong></td><td><strong>${ps.total_score} / 100 (Grau ${esc(ps.grade)})</strong></td><td><strong>${esc(ps.classification)}</strong></td></tr>`);
  }
  document.getElementById("posture-table-body").innerHTML = pillarRows.join("");

  const emailSec = report.email_security || {};
  const emailRecsBox = document.getElementById("email-recs-list");
  if (!emailSec.applicable) {
    emailRecsBox.innerHTML = '<div class="diag-item"><span class="badge badge-info">INFO</span><span>Auditoria de autenticação de e-mail aplicável apenas a domínios.</span></div>';
    document.getElementById("email-table-body").innerHTML = "";
  } else {
    const erecs = emailSec.recommendations || [];
    emailRecsBox.innerHTML = erecs.length
      ? erecs.map((r) => {
          const cls = r.severidade === "erro" ? "badge-err" : r.severidade === "alerta" ? "badge-warn" : "badge-info";
          return `<div class="diag-item"><span class="badge ${cls}">${esc(r.severidade.toUpperCase())}</span><strong>${esc(r.titulo)}:</strong><span>${esc(r.detalhe)}</span></div>`;
        }).join("")
      : '<div class="diag-item"><span class="badge badge-ok">OK</span><span>Configuração SPF e DMARC em conformidade básica.</span></div>';

    const spf = emailSec.spf || {};
    const dmarc = emailSec.dmarc || {};
    const mta = emailSec.mta_sts || {};
    const bimi = emailSec.bimi || {};
    const lookupBadge = spf.within_rfc_limit ? '<span class="badge badge-ok">Dentro do limite</span>' : '<span class="badge badge-err">Excede limite RFC 7208</span>';
    document.getElementById("email-table-body").innerHTML = [
      ["Registro SPF", esc(spf.record || "Ausente")],
      ["SPF DNS Lookups (RFC 7208)", `${spf.dns_lookups ?? 0} / ${spf.dns_lookups_limit ?? 10} ${lookupBadge}`],
      ["Política SPF (all)", esc(spf.all_policy || "N/D")],
      ["Registro DMARC", esc(dmarc.record || "Ausente")],
      ["Política DMARC (p / sp)", `p=${esc(dmarc.policy || "ausente")} | sp=${esc(dmarc.subdomain_policy || "ausente")} | pct=${esc(dmarc.percentage || "N/D")}%`],
      ["Alinhamento DMARC (DKIM / SPF)", `adkim=${esc(dmarc.dkim_alignment || "N/D")} | aspf=${esc(dmarc.spf_alignment || "N/D")}`],
      ["Relatórios DMARC (RUA)", esc(dmarc.rua_reporting || "Não configurado")],
      ["MTA-STS (_mta-sts)", mta.present ? `<span class="badge badge-ok">Ativo</span> ${esc(mta.record)}` : '<span class="badge badge-warn">Ausente</span>'],
      ["SMTP TLS-RPT (_smtp._tls)", mta.tls_rpt_present ? `<span class="badge badge-ok">Ativo</span> ${esc(mta.tls_rpt_record)}` : '<span class="badge badge-info">Ausente</span>'],
      ["BIMI (default._bimi)", bimi.present ? `<span class="badge badge-ok">Ativo</span> ${esc(bimi.record)}` : '<span class="badge badge-info">Ausente</span>'],
    ].map(([k, v]) => `<tr><th style="width:240px;">${k}</th><td>${v}</td></tr>`).join("");
  }

  const ct = report.ct_logs || {};
  const ctAlert = document.getElementById("ct-alert-box");
  if (ct.error) {
    ctAlert.textContent = ct.error;
    ctAlert.classList.remove("hidden");
  } else {
    ctAlert.classList.add("hidden");
  }
  if (!ct.applicable) {
    document.getElementById("ct-summary-text").textContent = "Consulta de Certificate Transparency aplicável apenas a nomes de domínio.";
    document.getElementById("ct-subdomains-box").innerHTML = "";
    document.getElementById("ct-certs-table-body").innerHTML = "";
  } else {
    document.getElementById("ct-summary-text").textContent = `Domínio base consultado: ${ct.queried_domain || report.target} | Entradas públicas encontradas: ${ct.total_entries || 0} | Subdomínios únicos: ${ct.unique_subdomains_count || 0}`;
    const subs = ct.unique_subdomains || [];
    document.getElementById("ct-subdomains-box").innerHTML = subs.length
      ? subs.map((s) => `<span class="badge badge-info">${esc(s)}</span>`).join(" ")
      : "<span>Nenhum subdomínio adicional encontrado nos logs públicos.</span>";
    const rcerts = ct.recent_certificates || [];
    document.getElementById("ct-certs-table-body").innerHTML = rcerts.length
      ? rcerts.map((c) => `<tr><td>${esc(c.common_name)}</td><td>${esc(c.issuer)}</td><td>${esc(c.not_before)}</td><td>${esc(c.not_after)}</td><td>${esc(c.entry_timestamp)}</td></tr>`).join("")
      : '<tr><td colspan="5">Nenhum registro de certificado recente retornado.</td></tr>';
  }

  const rdap = report.rdap || {};
  const rdapAlert = document.getElementById("rdap-alert");
  if (rdap.error) {
    rdapAlert.textContent = rdap.error;
    rdapAlert.classList.remove("hidden");
  } else {
    rdapAlert.classList.add("hidden");
  }
  const infra = rdap.registry_infrastructure || {};
  document.getElementById("rdap-table-body").innerHTML = [
    ["Alvo Consultado", esc(rdap.queried_target)],
    ["Domínio Registrável", esc(rdap.registrable_domain)],
    ["Existência Confirmada", rdap.exists ? '<span class="badge badge-ok">Registrado</span>' : '<span class="badge badge-warn">Não localizado</span>'],
    ["Registrador", esc(rdap.registrar)],
    ["Data de Criação", esc(rdap.created_at)],
    ["Data de Vencimento", esc(rdap.expires_at)],
    ["Última Atualização", esc(rdap.updated_at)],
    ["Status do Domínio", esc((rdap.status || []).join(", ") || "N/D")],
    ["Nameservers", esc((rdap.nameservers || []).join(", ") || "N/D")],
    ["DNSSEC", esc(infra.dnssec_assinado || "N/D")],
    ["Fonte RDAP", esc(rdap.rdap_source || "N/D")],
  ]
    .map(([k, v]) => `<tr><th style="width:230px;">${k}</th><td>${v}</td></tr>`)
    .join("");

  const diagStack = document.getElementById("dns-diagnostics-list");
  const diags = report.dns?.diagnostics || [];
  if (diags.length === 0) {
    diagStack.innerHTML = '<div class="diag-item"><span class="badge badge-ok">OK</span><span>Nenhuma inconsistência crítica detectada nos registros DNS.</span></div>';
  } else {
    diagStack.innerHTML = diags
      .map((d) => {
        const cls = d.nivel === "erro" ? "badge-err" : d.nivel === "alerta" ? "badge-warn" : "badge-info";
        return `<div class="diag-item"><span class="badge ${cls}">${esc(d.nivel.toUpperCase())}</span><strong>${esc(d.registro)}:</strong><span>${esc(d.mensagem)}</span></div>`;
      })
      .join("");
  }

  const recs = report.dns?.records || {};
  const recordOrder = ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA", "SPF", "DKIM", "DMARC", "PTR"];
  document.getElementById("dns-table-body").innerHTML = recordOrder
    .map((rtype) => {
      const vals = recs[rtype] || [];
      const badge = vals.length > 0 ? '<span class="badge badge-ok">Presente</span>' : '<span class="badge badge-warn">Ausente</span>';
      const content = vals.length > 0 ? vals.map((v) => `<div>${esc(v)}</div>`).join("") : "<em>Nenhum registro encontrado</em>";
      return `<tr><td><strong>${rtype}</strong></td><td>${badge}</td><td>${content}</td></tr>`;
    })
    .join("");

  const http = report.availability?.http || {};
  const https = report.availability?.https || {};
  document.getElementById("availability-table-body").innerHTML = [
    ["Resolução DNS", report.availability?.dns_resolved ? '<span class="badge badge-ok">Resolvido</span>' : '<span class="badge badge-err">Falhou</span>'],
    ["Disponibilidade do Servidor", report.availability?.server_available ? '<span class="badge badge-ok">Online</span>' : '<span class="badge badge-err">Offline</span>'],
    ["HTTP (Porta 80)", http.reachable ? `Código ${http.status_code} (${http.response_time_ms} ms)` : esc(http.error || "Falha")],
    ["URL Final HTTP", esc(http.final_url || "N/D")],
    ["Redirecionamentos HTTP", esc((http.redirects || []).map((r) => `${r.status_code} -> ${r.location}`).join(" | ") || "Nenhum")],
    ["HTTPS (Porta 443)", https.reachable ? `Código ${https.status_code} (${https.response_time_ms} ms)` : esc(https.error || "Falha")],
    ["URL Final HTTPS", esc(https.final_url || "N/D")],
    ["Redirecionamentos HTTPS", esc((https.redirects || []).map((r) => `${r.status_code} -> ${r.location}`).join(" | ") || "Nenhum")],
  ]
    .map(([k, v]) => `<tr><th style="width:200px;">${k}</th><td>${v}</td></tr>`)
    .join("");

  const sslIssues = document.getElementById("ssl-issues-box");
  const issues = ssl.validation_issues || [];
  if (ssl.error || issues.length > 0) {
    sslIssues.textContent = ssl.error || issues.join(" | ");
    sslIssues.classList.remove("hidden");
  } else {
    sslIssues.classList.add("hidden");
  }

  document.getElementById("ssl-table-body").innerHTML = [
    ["Status do Certificado", ssl.valid ? '<span class="badge badge-ok">Válido e Confiável</span>' : '<span class="badge badge-err">Inválido / Indisponível</span>'],
    ["Emissor (CA)", esc(ssl.issuer || "N/D")],
    ["Sujeito", esc(ssl.subject || "N/D")],
    ["Domínios no Certificado (SAN)", esc((ssl.san_domains || []).join(", ") || "N/D")],
    ["Início da Vigência", esc(ssl.not_before || "N/D")],
    ["Vencimento", esc(ssl.not_after || "N/D")],
    ["Dias Restantes", ssl.days_remaining !== null && ssl.days_remaining !== undefined ? `${ssl.days_remaining} dias` : "N/D"],
    ["Protocolo TLS Negociado", esc(ssl.tls_protocol || "N/D")],
    ["Cifra Utilizada", esc(ssl.cipher_suite || "N/D")],
  ]
    .map(([k, v]) => `<tr><th style="width:200px;">${k}</th><td>${v}</td></tr>`)
    .join("");

  const activeHdrs = Object.keys(https.headers || {}).length > 0 ? https.headers : http.headers || {};
  const hdrEntries = Object.entries(activeHdrs);
  document.getElementById("raw-headers-table-body").innerHTML = hdrEntries.length
    ? hdrEntries.map(([k, v]) => `<tr><td><strong>${esc(k)}</strong></td><td>${esc(v)}</td></tr>`).join("")
    : '<tr><td colspan="2">Nenhum cabeçalho HTTP capturado.</td></tr>';

  const host = report.hosting || {};
  document.getElementById("hosting-note").textContent = host.estimation_note || "";
  document.getElementById("hosting-table-body").innerHTML = [
    ["Endereço IP Analisado", esc(host.ip || "N/D")],
    ["ASN", esc(host.asn || "Não identificado")],
    ["Organização / Provedor", esc(host.organization || "Não identificado")],
    ["Operadora / Rede", esc(host.network_operator || "Não identificado")],
    ["Faixa de IP / Bloco", esc(host.ip_range || "Não identificado")],
    ["País (Registro RIR)", esc(host.country || "Não identificado")],
    ["Indícios de CDN", esc((host.cdn_indicators || []).join(" | ") || "Nenhum indício claro detectado")],
    ["Indícios de Proxy Reverso", esc((host.reverse_proxy_indicators || []).join(" | ") || "Nenhum indício claro detectado")],
  ]
    .map(([k, v]) => `<tr><th style="width:230px;">${k}</th><td>${v}</td></tr>`)
    .join("");

  const ports = report.ports || {};
  const summaryBar = document.getElementById("ports-summary-bar");
  if (ports.skipped) {
    summaryBar.innerHTML = `<span>${esc(ports.reason)}</span>`;
    document.getElementById("ports-table-body").innerHTML = '<tr><td colspan="4">Varredura não executada.</td></tr>';
  } else {
    summaryBar.innerHTML = `
      <span><strong>Escopo:</strong> ${esc(ports.mode)}</span>
      <span><strong>Verificadas:</strong> ${ports.total_scanned}/${ports.total_planned}</span>
      <span><strong>Abertas:</strong> ${ports.open_count}</span>
      <span><strong>Fechadas (RST):</strong> ${ports.closed_count}</span>
      <span><strong>Sem resposta / Filtradas:</strong> ${ports.filtered_count}</span>
      <span><strong>Duração:</strong> ${ports.duration_seconds}s</span>
    `;
    if (openPorts.length === 0) {
      document.getElementById("ports-table-body").innerHTML =
        '<tr><td colspan="4">Nenhuma porta TCP aberta identificada no intervalo analisado.</td></tr>';
    } else {
      document.getElementById("ports-table-body").innerHTML = openPorts
        .map(
          (p) =>
            `<tr><td><strong>${p.port}</strong></td><td>TCP</td><td><span class="badge badge-ok">${esc(p.state)}</span></td><td>${esc(p.service)}</td></tr>`
        )
        .join("");
    }
  }

  const sec = report.security || {};
  document.getElementById("sec-headers-table-body").innerHTML = (sec.security_headers || [])
    .map((h) => {
      const badge =
        h.status === "presente"
          ? '<span class="badge badge-ok">Presente</span>'
          : '<span class="badge badge-warn">Ausente</span>';
      return `<tr><td><strong>${esc(h.header)}</strong></td><td>${badge}</td><td><div>${esc(h.value)}</div><small class="help-text">${esc(h.description)}</small></td></tr>`;
    })
    .join("");

  const repRows = [];
  (sec.dnsbl || []).forEach((b) => {
    const cls = b.status === "limpo" ? "badge-ok" : b.status === "listado" ? "badge-err" : "badge-info";
    repRows.push(`<tr><td>${esc(b.lista)}</td><td><span class="badge ${cls}">${esc(b.status.toUpperCase())}</span></td><td>${esc(b.detalhe)}</td></tr>`);
  });
  (sec.external_reputation || []).forEach((e) => {
    const cls = e.configurado ? "badge-info" : "badge-warn";
    repRows.push(`<tr><td>${esc(e.fonte)}</td><td><span class="badge ${cls}">${esc(e.status)}</span></td><td>${esc(e.detalhe)}</td></tr>`);
  });
  document.getElementById("reputation-table-body").innerHTML = repRows.join("");

  const techAndFindings = [];
  (sec.technologies || []).forEach((t) => {
    techAndFindings.push(
      `<tr><td><span class="badge badge-info">TECNOLOGIA</span> ${esc(t.categoria)}</td><td><strong>${esc(t.tecnologia)}</strong> — ${esc(t.evidencia)}</td></tr>`
    );
  });
  (sec.findings || []).forEach((f) => {
    const cls = f.severidade === "erro" ? "badge-err" : f.severidade === "alerta" ? "badge-warn" : "badge-info";
    techAndFindings.push(
      `<tr><td><span class="badge ${cls}">${esc(f.severidade.toUpperCase())}</span></td><td><strong>${esc(f.titulo)}:</strong> ${esc(f.evidencia)}</td></tr>`
    );
  });
  document.getElementById("findings-table-body").innerHTML = techAndFindings.length
    ? techAndFindings.join("")
    : '<tr><td colspan="2">Nenhuma exposição crítica identificada.</td></tr>';
}

function setupExportButtons() {
  document.getElementById("btn-export-pdf").addEventListener("click", () => {
    if (currentScanId) window.open(`/api/export/${currentScanId}/pdf`, "_blank");
  });
  document.getElementById("btn-export-pdf-sanitized").addEventListener("click", () => {
    if (currentScanId) window.open(`/api/export/${currentScanId}/pdf?sanitized=true`, "_blank");
  });
  document.getElementById("btn-export-csv").addEventListener("click", () => {
    if (currentScanId) window.open(`/api/export/${currentScanId}/csv`, "_blank");
  });
  document.getElementById("btn-export-json").addEventListener("click", () => {
    if (currentScanId) window.open(`/api/export/${currentScanId}/json`, "_blank");
  });
  document.getElementById("btn-add-to-monitor").addEventListener("click", async () => {
    if (!currentReport?.target) return;
    await fetch("/api/monitor", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target: currentReport.target, interval_minutes: 60 }),
    });
    alert(`Domínio '${currentReport.target}' adicionado à lista de monitoramento.`);
  });
}

function setupMonitorTab() {
  document.getElementById("btn-refresh-monitor").addEventListener("click", loadMonitorData);
  document.getElementById("monitor-add-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const target = document.getElementById("monitor-target-input").value.trim();
    const interval = parseInt(document.getElementById("monitor-interval-input").value, 10) || 60;
    const resp = await fetch("/api/monitor", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target, interval_minutes: interval }),
    });
    if (!resp.ok) {
      const err = await resp.json();
      alert(err.detail || "Erro ao adicionar domínio.");
      return;
    }
    document.getElementById("monitor-target-input").value = "";
    loadMonitorData();
  });
}

async function loadMonitorData() {
  const resp = await fetch("/api/monitor");
  const data = await resp.json();

  const tbody = document.getElementById("monitored-table-body");
  tbody.innerHTML = (data.targets || []).length
    ? data.targets
        .map(
          (t) => `
      <tr>
        <td><strong>${esc(t.target)}</strong></td>
        <td>${t.enabled ? '<span class="badge badge-ok">Ativo</span>' : '<span class="badge badge-warn">Pausado</span>'}</td>
        <td>${t.interval_minutes} min</td>
        <td>${esc(t.last_ip || "Pendente")}</td>
        <td>${esc(t.last_http_status || "—")}</td>
        <td>${t.last_ssl_days !== null && t.last_ssl_days !== undefined ? `${t.last_ssl_days}d` : "—"}</td>
        <td>${esc(t.last_checked_at || "Nunca")}</td>
        <td>
          <button class="btn btn-secondary btn-sm" onclick="runMonitorNow(${t.id})">Verificar Agora</button>
          <button class="btn btn-secondary btn-sm" onclick="toggleMonitor(${t.id}, ${!t.enabled})">${t.enabled ? "Pausar" : "Ativar"}</button>
          <button class="btn btn-danger btn-sm" onclick="deleteMonitor(${t.id})">Remover</button>
        </td>
      </tr>`
        )
        .join("")
    : '<tr><td colspan="8">Nenhum domínio cadastrado no monitoramento.</td></tr>';

  const abody = document.getElementById("monitor-alerts-table-body");
  abody.innerHTML = (data.alerts || []).length
    ? data.alerts
        .map((a) => {
          const cls = a.severity === "erro" ? "badge-err" : "badge-warn";
          return `<tr><td><span class="badge ${cls}">${esc(a.severity.toUpperCase())}</span></td><td>${esc(a.target)}</td><td>${esc(a.category)}</td><td>${esc(a.message)}</td><td>${esc(a.created_at)}</td></tr>`;
        })
        .join("")
    : '<tr><td colspan="5">Nenhum alerta registrado até o momento.</td></tr>';
}

window.runMonitorNow = async (id) => {
  await fetch(`/api/monitor/run/${id}`, { method: "POST" });
  loadMonitorData();
};

window.toggleMonitor = async (id, enabled) => {
  await fetch(`/api/monitor/${id}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ enabled }),
  });
  loadMonitorData();
};

window.deleteMonitor = async (id) => {
  await fetch(`/api/monitor/${id}`, { method: "DELETE" });
  loadMonitorData();
};

function setupHistoryTab() {
  document.getElementById("btn-refresh-history").addEventListener("click", () => loadHistoryData());
  document.getElementById("btn-filter-history").addEventListener("click", () => {
    const f = document.getElementById("history-filter-target").value.trim();
    loadHistoryData(f);
  });

  document.getElementById("btn-compare-scans").addEventListener("click", async () => {
    const idA = document.getElementById("compare-id-a").value;
    const idB = document.getElementById("compare-id-b").value;
    if (!idA || !idB) {
      alert("Informe os dois IDs de análise para comparar.");
      return;
    }
    const resp = await fetch(`/api/history/compare/${idA}/${idB}`);
    const data = await resp.json();
    const box = document.getElementById("compare-result-box");
    box.classList.remove("hidden");
    if (!resp.ok) {
      box.innerHTML = `<div class="alert-box alert-error">${esc(data.detail)}</div>`;
      return;
    }
    if (!data.has_changes) {
      box.innerHTML = `<div class="note-box">Nenhuma alteração detectada entre a análise #${data.scan_a.id} e #${data.scan_b.id}.</div>`;
      return;
    }
    box.innerHTML = `
      <table class="data-table">
        <thead><tr><th>Campo Alterado</th><th>Anterior (#${data.scan_a.id})</th><th>Atual (#${data.scan_b.id})</th></tr></thead>
        <tbody>
          ${data.differences.map((d) => `<tr><td><strong>${esc(d.campo)}</strong></td><td>${esc(d.anterior)}</td><td>${esc(d.atual)}</td></tr>`).join("")}
        </tbody>
      </table>
    `;
  });
}

async function loadHistoryData(targetFilter = "") {
  const url = targetFilter ? `/api/history?target=${encodeURIComponent(targetFilter)}` : "/api/history";
  const resp = await fetch(url);
  const data = await resp.json();
  const tbody = document.getElementById("history-table-body");

  tbody.innerHTML = (data.items || []).length
    ? data.items
        .map(
          (item) => `
      <tr>
        <td>#${item.id}</td>
        <td><strong>${esc(item.target)}</strong></td>
        <td>${esc(item.created_at)}</td>
        <td>${esc(item.status_summary)}</td>
        <td>${esc(item.primary_ip || "N/D")}</td>
        <td>${esc(item.http_status || "N/D")}</td>
        <td>${item.ssl_days_remaining !== null && item.ssl_days_remaining !== undefined ? `${item.ssl_days_remaining}d` : "N/D"}</td>
        <td>
          <button class="btn btn-secondary btn-sm" onclick="openHistoryReport(${item.id})">Abrir</button>
          <a class="btn btn-secondary btn-sm" href="/api/export/${item.id}/pdf" target="_blank">PDF</a>
        </td>
      </tr>`
        )
        .join("")
    : '<tr><td colspan="8">Nenhum registro no histórico.</td></tr>';
}

window.openHistoryReport = async (scanId) => {
  const resp = await fetch(`/api/history/${scanId}`);
  if (!resp.ok) return;
  const item = await resp.json();
  document.querySelector('.nav-btn[data-tab="tab-diagnostico"]').click();
  renderReport(item.report);
};

function setupSettingsTab() {
  document.getElementById("settings-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const payload = {
      auto_monitor_enabled: document.getElementById("set-auto-monitor").checked ? "true" : "false",
      abuseipdb_api_key: document.getElementById("set-abuseipdb").value.trim(),
      virustotal_api_key: document.getElementById("set-virustotal").value.trim(),
    };
    await fetch("/api/settings", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const badge = document.getElementById("settings-saved-msg");
    badge.classList.remove("hidden");
    setTimeout(() => badge.classList.add("hidden"), 3000);
  });
}

async function loadSettings() {
  const resp = await fetch("/api/settings");
  if (!resp.ok) return;
  const s = await resp.json();
  document.getElementById("set-auto-monitor").checked = s.auto_monitor_enabled === "true";
  document.getElementById("set-abuseipdb").value = s.abuseipdb_api_key || "";
  document.getElementById("set-virustotal").value = s.virustotal_api_key || "";
}
