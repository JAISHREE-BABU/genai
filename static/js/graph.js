(function () {
  var dataEl = document.getElementById("scenario-data");
  var container = document.getElementById("topology-network");
  if (!dataEl || !container || typeof vis === "undefined") return;

  var scenario = JSON.parse(dataEl.textContent);
  var hosts = scenario.hosts || [];
  var edges = scenario.edges || [];
  var chain = scenario.attack_chain || [];

  var style = getComputedStyle(document.documentElement);
  var color = function (name) { return style.getPropertyValue(name).trim(); };
  var CRIT_COLOR = {
    critical: color("--critical"), high: color("--high"),
    medium: color("--medium"), low: color("--low"),
  };
  var LINE = color("--line");
  var TEXT_DIM = color("--text-dim");
  var TEXT = color("--text");

  var hostsById = {};
  hosts.forEach(function (h) { hostsById[h.id] = h; });

  var orgPrefix = (scenario.organisation && scenario.organisation.name) ? scenario.organisation.name + "-" : "";
  function shortLabel(hostname) {
    return orgPrefix && hostname.indexOf(orgPrefix) === 0 ? hostname.slice(orgPrefix.length) : hostname;
  }

  function nodeColor(host) {
    var fill = CRIT_COLOR[host.criticality] || TEXT_DIM;
    var hasWeakness = host.weaknesses && host.weaknesses.length > 0;
    return {
      background: fill,
      border: hasWeakness ? TEXT : fill,
      highlight: { background: fill, border: TEXT },
    };
  }

  var nodes = new vis.DataSet(hosts.map(function (h) {
    return {
      id: h.id,
      label: shortLabel(h.hostname),
      title: h.hostname + " (" + h.ip_address + ") — " + h.role.replace("_", " "),
      color: nodeColor(h),
      borderWidth: (h.weaknesses && h.weaknesses.length > 0) ? 3 : 1,
      font: { color: TEXT, face: "IBM Plex Mono", size: 11 },
      shape: "dot",
      size: h.role === "domain_controller" || h.criticality === "critical" ? 18 : 12,
    };
  }));

  var edgeDataset = new vis.DataSet(edges.map(function (e, i) {
    return { id: "e" + i, from: e[0], to: e[1], color: { color: LINE, opacity: 1 }, width: 1.5 };
  }));

  var network = new vis.Network(container, { nodes: nodes, edges: edgeDataset }, {
    physics: {
      enabled: true,
      solver: "barnesHut",
      barnesHut: { gravitationalConstant: -4000, springLength: 130, springConstant: 0.05, damping: 0.5 },
      stabilization: { iterations: 300 },
    },
    interaction: { hover: true, tooltipDelay: 100 },
    nodes: { borderWidthSelected: 3 },
    edges: { smooth: { type: "continuous" } },
  });

  // Freeze the layout once it settles - a static diagram reads better for
  // "glance at the network" than one that keeps jittering.
  network.once("stabilizationIterationsDone", function () {
    network.setOptions({ physics: false });
  });

  // -- timeline ---------------------------------------------------------

  var listEl = document.getElementById("timeline-list");
  var detailEl = document.getElementById("timeline-detail");
  if (!listEl) return;

  if (chain.length === 0) {
    listEl.innerHTML = '<div class="empty-timeline">No attack chain for this scenario.</div>';
    return;
  }

  chain.forEach(function (step, i) {
    var btn = document.createElement("button");
    btn.className = "timeline-step";
    btn.dataset.index = i;
    var targetHost = hostsById[step.target_host];
    var targetLabel = targetHost ? targetHost.hostname : step.target_host;
    btn.innerHTML =
      '<div class="step-order">Step ' + step.order + " &middot; " + step.tactic + "</div>" +
      '<div class="step-technique">' + step.technique_name + ' <span class="mono">(' + step.technique_id + ')</span></div>' +
      '<div class="step-hosts">' + step.source_host + " &rarr; " + targetLabel + "</div>";
    btn.addEventListener("click", function () { selectStep(i); });
    listEl.appendChild(btn);
  });

  function pathHostsUpTo(index) {
    var ids = [];
    for (var i = 0; i <= index; i++) {
      if (chain[i].source_host !== "internet") ids.push(chain[i].source_host);
      ids.push(chain[i].target_host);
    }
    return ids;
  }

  function pathEdgesUpTo(index) {
    var pairs = [];
    for (var i = 0; i <= index; i++) {
      if (chain[i].source_host !== "internet") {
        pairs.push([chain[i].source_host, chain[i].target_host]);
      }
    }
    return pairs;
  }

  function selectStep(index) {
    listEl.querySelectorAll(".timeline-step").forEach(function (el, i) {
      el.classList.toggle("is-active", i === index);
    });

    var activeHostIds = pathHostsUpTo(index);
    var activeEdgePairs = pathEdgesUpTo(index);
    var currentTarget = chain[index].target_host;

    nodes.update(hosts.map(function (h) {
      var active = activeHostIds.indexOf(h.id) !== -1;
      var isCurrent = h.id === currentTarget;
      return {
        id: h.id,
        opacity: active ? 1 : 0.15,
        // node "opacity" fades the circle but vis-network does not apply it
        // to the label text, so an inactive node's hostname stayed fully
        // legible - dim the font colour explicitly to match.
        font: { color: active ? TEXT : "rgba(136, 150, 160, 0.25)", face: "IBM Plex Mono", size: 11 },
        borderWidth: isCurrent ? 4 : ((h.weaknesses && h.weaknesses.length > 0) ? 3 : 1),
      };
    }));

    edgeDataset.update(edges.map(function (e, i) {
      var isActive = activeEdgePairs.some(function (p) {
        return (p[0] === e[0] && p[1] === e[1]) || (p[0] === e[1] && p[1] === e[0]);
      });
      return { id: "e" + i, color: { color: LINE, opacity: isActive ? 1 : 0.1 }, width: isActive ? 2.5 : 1 };
    }));

    var step = chain[index];
    detailEl.innerHTML =
      "<strong>Rationale:</strong> " + step.rationale + "<br>" +
      "<strong>Observable:</strong> " + (step.observables && step.observables[0] || "—") + "<br>" +
      "<strong>Missed control:</strong> " + step.missed_control;

    if (currentTarget && nodes.get(currentTarget)) {
      network.focus(currentTarget, { scale: 1.1, animation: { duration: 400, easingFunction: "easeInOutQuad" } });
    }
  }

  selectStep(0);
})();
