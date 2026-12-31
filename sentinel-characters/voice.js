// Sentinel Atlas voice commands (phase 3).
// One command table for spoken PT/EN commands. Every handler calls the same
// real app handler as the matching button or view; no simulated data.
(function () {
  "use strict";

  var STR = {
    en: {
      state: { idle: "VOICE OFF", listening: "LISTENING", processing: "PROCESSING", speaking: "SPEAKING", error: "VOICE ERROR" },
      unsupported: "Voice commands are not available in this browser. Use the text commands instead.",
      httpsOnly: "Voice commands need HTTPS. Open the app over HTTPS.",
      notRecognized: "Heard \"{heard}\". Command not recognised. Nothing was done.",
      done: "Done.",
      error: "Voice command failed: {msg}",
      guardianOpened: "Guardian opened.",
      guardianStarted: "Guardian scan started.",
      complianceOpened: "Compliance and ASI opened. The scan is running.",
      whatsappOpened: "WhatsApp Defense opened.",
      terminalOpened: "Terminal opened.",
      viewOpened: "Opened view: {view}.",
      unknownView: "I do not know the view \"{view}\". Nothing was done.",
      needTarget: "Say a target. Example: analyze target 127.0.0.1. Nothing was done.",
      nmapStarted: "Nmap started for {target}.",
      nmapBlocked: "Nmap is waiting for the permission box in Security Tools. Fill it and run again.",
      unknownTool: "I do not know the tool \"{tool}\". Say nmap, wireshark, cyberchef or guardian.",
      wiresharkBlocked: "Wireshark is waiting for the permission box in Security Tools.",
      wiresharkNoFile: "Choose a capture file in Security Tools first.",
      wiresharkStarted: "Wireshark analysis requested.",
      cyberchefNeedInput: "Paste text for CyberChef first.",
      cyberchefStarted: "CyberChef recipe requested.",
      backdoorStarted: "Backdoor Guardian scan requested.",
      toolsChecked: "Tool status check requested.",
      victimNoAnalysis: "There is no analysis yet. Analyze a message first.",
      victimNeedConsent: "Tick the consent box in the victim report first.",
      victimRequested: "Victim report requested.",
      agentStarted: "Sent to the Auto Agent."
    },
    pt: {
      state: { idle: "VOZ DESLIGADA", listening: "A OUVIR", processing: "A PROCESSAR", speaking: "A FALAR", error: "ERRO DE VOZ" },
      unsupported: "Os comandos de voz não estão disponíveis neste navegador. Usa os comandos de texto.",
      httpsOnly: "Os comandos de voz precisam de HTTPS. Abre a app por HTTPS.",
      notRecognized: "Ouvi \"{heard}\". Comando não reconhecido. Nada foi feito.",
      done: "Feito.",
      error: "O comando de voz falhou: {msg}",
      guardianOpened: "Guardião aberto.",
      guardianStarted: "Análise do Guardião iniciada.",
      complianceOpened: "Compliance e ASI abertos. A análise está a correr.",
      whatsappOpened: "WhatsApp Defense aberto.",
      terminalOpened: "Terminal aberto.",
      viewOpened: "Vista aberta: {view}.",
      unknownView: "Não conheço a vista \"{view}\". Nada foi feito.",
      needTarget: "Diz um alvo. Exemplo: analisar alvo 127.0.0.1. Nada foi feito.",
      nmapStarted: "Nmap iniciado para {target}.",
      nmapBlocked: "O Nmap espera a caixa de permissão em Ferramentas de Segurança. Marca-a e corre outra vez.",
      unknownTool: "Não conheço a ferramenta \"{tool}\". Diz nmap, wireshark, cyberchef ou guardian.",
      wiresharkBlocked: "O Wireshark espera a caixa de permissão em Ferramentas de Segurança.",
      wiresharkNoFile: "Escolhe primeiro um ficheiro de captura em Ferramentas de Segurança.",
      wiresharkStarted: "Análise Wireshark pedida.",
      cyberchefNeedInput: "Cola primeiro texto para o CyberChef.",
      cyberchefStarted: "Receita CyberChef pedida.",
      backdoorStarted: "Análise do Guardião Backdoor pedida.",
      toolsChecked: "Verificação do estado das ferramentas pedida.",
      victimNoAnalysis: "Ainda não há análise. Analisa primeiro uma mensagem.",
      victimNeedConsent: "Marca primeiro a caixa de consentimento no relatório de vítima.",
      victimRequested: "Relatório de vítima pedido.",
      agentStarted: "Enviado para o Agente Automático."
    }
  };

  var VIEW_ALIASES = {
    dashboard: "dashboard", painel: "dashboard", inicio: "dashboard", home: "dashboard",
    alerts: "alerts", alertas: "alerts", "threat alerts": "alerts", "alertas de ameaca": "alerts",
    globe: "globe", globo: "globe", "globe intel": "globe", "globo intel": "globe",
    mindmap: "mindmap", "mapa mental": "mindmap", "live mind map": "mindmap", "mapa mental ao vivo": "mindmap",
    connectionsmap: "connectionsmap", "mapa de ligacoes": "connectionsmap", "connections map": "connectionsmap", "mapa de conexoes": "connectionsmap",
    live: "live", "live intel": "live", "intel em direto": "live", "ameacas ao vivo": "live",
    osint: "osint", "osint explorer": "osint", "explorador osint": "osint",
    geo: "geo", "geo intel": "geo", geointel: "geo",
    evidence: "evidence", provas: "evidence", relatorios: "evidence", "evidence reports": "evidence", "provas e relatorios": "evidence",
    knowledge: "knowledge", conhecimento: "knowledge", "knowledge base": "knowledge", "base de conhecimento": "knowledge",
    agent: "agent", "auto agent": "agent", agente: "agent", "agente automatico": "agent",
    analyst: "analyst", analista: "analyst", "ai analyst": "analyst", "analista de ia": "analyst",
    buffy: "buffy",
    guardian: "guardian", guardiao: "guardian", "ai guardian": "guardian", "guardiao de ia": "guardian",
    debugger: "debugger", depurador: "debugger", "ai debugger": "debugger", "depurador de ia": "debugger",
    bots: "bots", "bot team": "bots", "equipa de bots": "bots",
    whatsapp: "whatsapp", "whatsapp defense": "whatsapp", "defesa whatsapp": "whatsapp", "defesa do whatsapp": "whatsapp",
    worker: "worker", "worker defense": "worker", "worker e defesa": "worker",
    manager: "manager", "ops manager": "manager", gestor: "manager", "gestor de operacoes": "manager",
    terminal: "terminal", "terminal ide": "terminal", "terminal e ide": "terminal",
    fieldkit: "fieldkit", "field kit": "fieldkit", "kit de campo": "fieldkit",
    compliance: "compliance", conformidade: "compliance", owasp: "compliance", nist: "compliance", asi: "compliance", "owasp nist": "compliance", "owasp asi": "compliance", "compliance asi": "compliance",
    locphish: "locphish", "location phishing": "locphish", "location-phishing awareness": "locphish",
    cyberskills: "cyberskills", "cyber skills": "cyberskills", competencias: "cyberskills", "competencias ciber": "cyberskills",
    team: "team", equipa: "team", "team console": "team",
    artemis: "artemis",
    securitytools: "securitytools", "security tools": "securitytools", ferramentas: "securitytools", "ferramentas de seguranca": "securitytools",
    programming: "programming", programacao: "programming",
    command: "command", "command center": "command", "centro de comando": "command"
  };

  // Single command table. Each entry names one handler in HANDLERS below.
  var COMMANDS = [
    {
      id: "open.guardian", handler: "openGuardian", arg: null,
      patterns: [
        /^(?:abrir|abre|mostrar|mostra|ir para|vai para) (?:o |a )?(?:ai guardian|guardian|guardiao)(?: de ia| ai)?$/,
        /^(?:open|show|go to) (?:the )?(?:ai guardian|guardian)$/
      ]
    },
    {
      id: "run.guardian", handler: "runGuardianScan", arg: null,
      patterns: [
        /^(?:correr|corre|executar|executa|fazer) (?:o )?(?:guardian|guardiao)(?: scan| analise)?$/,
        /^(?:run|start|execute) (?:the )?(?:guardian|ai guardian)(?: scan)?$/
      ]
    },
    {
      id: "open.compliance", handler: "openCompliance", arg: null,
      patterns: [
        /^(?:abrir|abre|mostrar|mostra|ir para|vai para) (?:o |a )?(?:compliance|conformidade|owasp|nist|asi)(?:[ \/]+(?:nist|asi|owasp|compliance))?$/,
        /^(?:open|show|go to) (?:the )?(?:compliance|owasp|nist|asi)(?:[ \/]+(?:nist|asi|owasp|compliance))?$/
      ]
    },
    {
      id: "open.whatsapp", handler: "openWhatsapp", arg: null,
      patterns: [
        /^(?:abrir|abre|mostrar|mostra|ir para|vai para) (?:o |a )?(?:whatsapp|whatsapp defense|defesa whatsapp|defesa do whatsapp)$/,
        /^(?:open|show|go to) (?:the )?(?:whatsapp|whatsapp defense)$/
      ]
    },
    {
      id: "open.terminal", handler: "openTerminal", arg: null,
      patterns: [
        /^(?:abrir|abre|mostrar|mostra|ir para|vai para) (?:o |a )?(?:terminal|terminal ide|terminal e ide)$/,
        /^(?:open|show|go to) (?:the )?(?:terminal|terminal ide|terminal and ide)$/
      ]
    },
    {
      id: "analyze.target", handler: "analyzeTarget", arg: "target",
      patterns: [
        /^(?:analisar|analisa|escanear|escaneia|scan|verificar|verifica) (?:o )?(?:alvo|target|host|ip) (?:ip )?(\S+)$/,
        /^(?:analyze|analyse|scan|check) (?:the )?(?:target|host|ip) (?:ip )?(\S+)$/
      ]
    },
    {
      id: "analyze.target.missing", handler: "missingTarget", arg: null,
      patterns: [
        /^(?:analisar|analisa|escanear|escaneia|scan) (?:o )?(?:alvo|target)$/,
        /^(?:analyze|analyse|scan) (?:the )?(?:target)$/
      ]
    },
    {
      id: "run.tool", handler: "runTool", arg: "tool",
      patterns: [
        /^(?:correr|corre|executar|executa) (?:a )?ferramenta(?: (.+))?$/,
        /^(?:correr|corre|executar|executa) ((?:nmap|wireshark|tshark|pcap|capinfos|cyberchef|backdoor|guardian|tools?)(?: .+)?)$/,
        /^(?:run|start|execute|use) (?:the )?tool(?: (.+))?$/,
        /^(?:run|start|execute) ((?:nmap|wireshark|tshark|pcap|capinfos|cyberchef|backdoor|guardian|tools?)(?: .+)?)$/
      ]
    },
    {
      id: "victim.report", handler: "victimReport", arg: null,
      patterns: [
        /^(?:pedir|pede|criar|cria|gerar|gera|mostrar|mostra) (?:o )?relatorio (?:de |da )?vitima$/,
        /^relatorio (?:de |da )?vitima$/,
        /^(?:request|make|create|build|show|get) (?:the )?victim report$/,
        /^victim report$/
      ]
    },
    {
      id: "agent.command", handler: "agentCommand", arg: "command",
      patterns: [
        /^(?:agent|agente) (.+)$/,
        /^jarvis (.+)$/
      ]
    },
    {
      id: "view.open", handler: "openViewByName", arg: "view",
      patterns: [
        /^(?:abrir|abre|mostrar|mostra|ir para|vai para|mudar para|trocar para) (?:a |o |as |os )?(.+)$/,
        /^(?:open|show|go to|switch to|change to) (?:the )?(.+)$/
      ]
    }
  ];

  function fold(s) {
    var v = String(s == null ? "" : s);
    try { v = v.normalize("NFD").replace(/[\u0300-\u036f]/g, ""); } catch (e) {}
    return v.toLowerCase().replace(/\s+/g, " ").trim();
  }
  function lang() {
    try {
      if (window.getSentinelLang && window.getSentinelLang() === "pt") return "pt";
      if (typeof getSentinelLang === "function" && getSentinelLang() === "pt") return "pt";
    } catch (e) {}
    return "en";
  }
  function tr(key, vars) {
    var l = lang();
    var s = (STR[l] && STR[l][key]) || STR.en[key] || key;
    if (vars) for (var k in vars) s = s.split("{" + k + "}").join(String(vars[k] == null ? "" : vars[k]));
    return s;
  }
  function stateLabel(state) {
    var l = lang();
    var map = (STR[l] && STR[l].state) || STR.en.state;
    return map[state] || map.idle;
  }
  function goView(name) {
    try {
      var tab = document.querySelector('.tab[data-view="' + String(name).replace(/"/g, "") + '"]');
      if (!tab) return false;
      tab.click();
      return true;
    } catch (e) { return false; }
  }
  function byId(id) { try { return document.getElementById(id); } catch (e) { return null; } }
  function clickEl(id) { var el = byId(id); if (!el) return false; try { el.click(); return true; } catch (e) { return false; } }
  function reply(key, vars) { return { ok: true, say: tr(key, vars) }; }

  var HANDLERS = {
    openGuardian: function () { if (!goView("guardian")) return { ok: false, say: tr("unknownView", { view: "guardian" }) }; return reply("guardianOpened"); },
    runGuardianScan: function () {
      if (!goView("guardian")) return { ok: false, say: tr("unknownView", { view: "guardian" }) };
      if (!clickEl("g-scan")) return { ok: false, say: tr("error", { msg: "scan button missing" }) };
      return reply("guardianStarted");
    },
    openCompliance: function () { if (!goView("compliance")) return { ok: false, say: tr("unknownView", { view: "compliance" }) }; return reply("complianceOpened"); },
    openWhatsapp: function () { if (!goView("whatsapp")) return { ok: false, say: tr("unknownView", { view: "whatsapp" }) }; return reply("whatsappOpened"); },
    openTerminal: function () { if (!goView("terminal")) return { ok: false, say: tr("unknownView", { view: "terminal" }) }; return reply("terminalOpened"); },
    missingTarget: function () { return reply("needTarget"); },
    analyzeTarget: function (args) {
      var target = String((args && args.target) || "").replace(/[.,;]+$/, "").trim();
      if (!target) return reply("needTarget");
      if (!goView("securitytools")) return { ok: false, say: tr("unknownView", { view: "securitytools" }) };
      var input = byId("st-nmap-target");
      if (input) input.value = target;
      var okBox = byId("st-nmap-ok");
      var runBtn = byId("st-nmap-run");
      if (!runBtn) return { ok: false, say: tr("error", { msg: "Nmap button missing" }) };
      if (!okBox || !okBox.checked) {
        runBtn.click();
        return reply("nmapBlocked");
      }
      runBtn.click();
      return reply("nmapStarted", { target: target });
    },
    runTool: function (args) {
      var phrase = fold((args && args.tool) || "");
      if (!phrase) return { ok: false, say: tr("unknownTool", { tool: "" }) };
      var words = phrase.split(" ");
      var name = words[0];
      var rest = words.slice(1).join(" ");
      if (name === "ferramenta" || name === "tool") { name = words[1] || ""; rest = words.slice(2).join(" "); }
      var aliases = {
        nmap: "nmap", wireshark: "wireshark", tshark: "wireshark", pcap: "wireshark", capinfos: "wireshark",
        cyberchef: "cyberchef",
        backdoor: "guardian", guardian: "guardian", tool: "status", tools: "status", status: "status", check: "status"
      };
      var tool = aliases[name];
      if (!tool) return { ok: false, say: tr("unknownTool", { tool: name || phrase }) };
      if (!goView("securitytools")) return { ok: false, say: tr("unknownView", { view: "securitytools" }) };
      if (tool === "nmap") {
        if (rest) { var ti = byId("st-nmap-target"); if (ti) ti.value = rest.replace(/[.,;]+$/, ""); }
        var ok = byId("st-nmap-ok");
        if (!ok || !ok.checked) { clickEl("st-nmap-run"); return reply("nmapBlocked"); }
        clickEl("st-nmap-run");
        return reply("nmapStarted", { target: (byId("st-nmap-target") && byId("st-nmap-target").value) || "127.0.0.1" });
      }
      if (tool === "wireshark") {
        var poke = byId("st-pcap-ok");
        var file = byId("st-pcap-file");
        if (!poke || !poke.checked) { clickEl("st-pcap-run"); return reply("wiresharkBlocked"); }
        if (!file || !file.files || !file.files[0]) { clickEl("st-pcap-run"); return reply("wiresharkNoFile"); }
        clickEl("st-pcap-run");
        return reply("wiresharkStarted");
      }
      if (tool === "cyberchef") {
        var ccIn = byId("st-cc-input");
        if (!ccIn || !ccIn.value.trim()) { clickEl("st-cc-run"); return reply("cyberchefNeedInput"); }
        clickEl("st-cc-run");
        return reply("cyberchefStarted");
      }
      if (tool === "guardian") { clickEl("st-bg-run"); return reply("backdoorStarted"); }
      if (tool === "status") { clickEl("st-check"); return reply("toolsChecked"); }
      return { ok: false, say: tr("unknownTool", { tool: phrase }) };
    },
    victimReport: function () {
      if (!goView("whatsapp")) return { ok: false, say: tr("unknownView", { view: "whatsapp" }) };
      var consent = byId("vr-consent");
      var hasAnalysis = false;
      try { hasAnalysis = typeof lastWhatsAppAnalysis !== "undefined" && !!lastWhatsAppAnalysis; } catch (e) { hasAnalysis = false; }
      if (!hasAnalysis) { clickEl("vr-build"); return { ok: false, say: tr("victimNoAnalysis") }; }
      if (!consent || !consent.checked) { clickEl("vr-build"); return { ok: false, say: tr("victimNeedConsent") }; }
      clickEl("vr-build");
      return reply("victimRequested");
    },
    openViewByName: function (args) {
      var asked = fold((args && args.view) || "");
      var target = VIEW_ALIASES[asked];
      if (!target) return { ok: false, say: tr("unknownView", { view: asked || "?" }) };
      if (!goView(target)) return { ok: false, say: tr("unknownView", { view: asked }) };
      return reply("viewOpened", { view: target });
    },
    agentCommand: function (args) {
      var cmd = String((args && args.command) || "").trim();
      if (!cmd) return { ok: false, say: tr("error", { msg: "empty command" }) };
      try {
        if (typeof window.agentExecute === "function") window.agentExecute(cmd, { source: "voice" });
      } catch (e) { return { ok: false, say: tr("error", { msg: String(e.message || e) }) }; }
      return reply("agentStarted");
    }
  };

  function parse(raw) {
    var text = fold(raw);
    if (!text) return null;
    text = text.replace(/^(?:sentinel|atlas)[,.:;\s-]+/, "").replace(/[?!,;:]+$/, "").replace(/\.$/, "").trim();
    if (!text) return null;
    for (var i = 0; i < COMMANDS.length; i++) {
      var cmd = COMMANDS[i];
      for (var j = 0; j < cmd.patterns.length; j++) {
        var m = cmd.patterns[j].exec(text);
        if (!m) continue;
        var args = {};
        if (cmd.arg && m[1] != null) args[cmd.arg] = String(m[1]).trim();
        return { id: cmd.id, command: cmd, args: args };
      }
    }
    return null;
  }

  function run(raw) {
    var heard = String(raw == null ? "" : raw).trim();
    if (!heard) return Promise.resolve({ ok: false, matched: false, say: "" });
    var match = parse(heard);
    if (!match) return Promise.resolve({ ok: false, matched: false, say: tr("notRecognized", { heard: heard }) });
    var handler = HANDLERS[match.command.handler];
    if (typeof handler !== "function") return Promise.resolve({ ok: false, matched: true, id: match.id, say: tr("error", { msg: "handler missing: " + match.command.handler }) });
    return Promise.resolve()
      .then(function () { return handler(match.args); })
      .then(function (res) {
        if (typeof res === "string") res = { ok: true, say: res };
        res = res || {};
        return { ok: res.ok !== false, matched: true, id: match.id, say: res.say || tr("done") };
      })
      .catch(function (e) {
        return { ok: false, matched: true, id: match.id, say: tr("error", { msg: String((e && e.message) || e) }) };
      });
  }

  function setUiState(state, text) {
    try {
      var bar = document.getElementById("voiceBar");
      if (!bar) return;
      var badge = document.getElementById("voiceBarState");
      var textEl = document.getElementById("voiceBarText");
      if (badge) {
        badge.textContent = stateLabel(state);
        badge.className = "badge " + (state === "error" ? "err" : state === "listening" ? "ok" : state === "processing" || state === "speaking" ? "warn" : "");
      }
      if (textEl) textEl.textContent = text ? String(text).slice(0, 180) : "";
      bar.setAttribute("data-state", state || "idle");
    } catch (e) {}
  }

  function init() {
    try {
      var bar = document.getElementById("voiceBar");
      if (!bar) return;
      var SR = window.SpeechRecognition || window.webkitSpeechRecognition;
      var secure = false;
      try { secure = window.isSecureContext !== false && (location.protocol === "https:" || location.hostname === "localhost" || location.hostname === "127.0.0.1"); } catch (e) { secure = false; }
      var startBtn = document.getElementById("voiceBarStart");
      var stopBtn = document.getElementById("voiceBarStop");
      var msg = document.getElementById("voiceBarMsg");
      if (!SR || !secure) {
        if (startBtn) startBtn.hidden = true;
        if (stopBtn) stopBtn.hidden = true;
        if (msg) msg.textContent = !secure ? tr("httpsOnly") : tr("unsupported");
        bar.classList.add("unsupported");
        setUiState("error", "");
        return;
      }
      bar.classList.remove("unsupported");
      if (startBtn) {
        startBtn.hidden = false;
        startBtn.onclick = function () { if (typeof window.toggleMic === "function") window.toggleMic(true); };
      }
      if (stopBtn) {
        stopBtn.hidden = false;
        stopBtn.onclick = function () {
          if (typeof window.stopSentinelVoice === "function") window.stopSentinelVoice();
          else if (typeof window.toggleMic === "function") window.toggleMic(false);
          setUiState("idle", "");
        };
      }
      if (msg) msg.textContent = "";
      var listening = false;
      try { listening = typeof voiceWanted !== "undefined" && !!voiceWanted; } catch (e) {}
      setUiState(listening ? "listening" : "idle", "");
    } catch (e) {}
  }

  window.SentinelVoice = {
    COMMANDS: COMMANDS,
    HANDLERS: HANDLERS,
    VIEW_ALIASES: VIEW_ALIASES,
    STR: STR,
    fold: fold,
    parse: parse,
    run: run,
    init: init,
    setUiState: setUiState,
    tr: tr
  };
  if (typeof window.addEventListener === "function") {
    window.addEventListener("sentinel:lang", function () { init(); });
  }
  if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
    document.addEventListener("DOMContentLoaded", init);
  }
})();
