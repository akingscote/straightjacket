const services = [
  { id: "https", name: "HTTPS", protocol: "TCP", ports: ["443"] },
  { id: "http", name: "HTTP", protocol: "TCP", ports: ["80"] },
  { id: "dns-udp", name: "DNS queries", protocol: "UDP", ports: ["53"] },
  { id: "dns-tcp", name: "DNS over TCP", protocol: "TCP", ports: ["53"] },
  { id: "ssh", name: "SSH", protocol: "TCP", ports: ["22"] },
  { id: "ntp", name: "NTP", protocol: "UDP", ports: ["123"] },
  { id: "postgres", name: "PostgreSQL", protocol: "TCP", ports: ["5432"] },
  { id: "mysql", name: "MySQL", protocol: "TCP", ports: ["3306"] },
  { id: "redis", name: "Redis", protocol: "TCP", ports: ["6379"] },
  { id: "mqtt", name: "MQTT", protocol: "TCP", ports: ["1883"] },
  { id: "mqtts", name: "MQTT over TLS", protocol: "TCP", ports: ["8883"] },
  { id: "quic", name: "QUIC / HTTP/3", protocol: "UDP", ports: ["443"] },
  { id: "diameter", name: "Diameter", protocol: "SCTP", ports: ["3868"] },
];

function unique(values) {
  return [...new Set(values)];
}

function lines(text) {
  return unique(
    text
      .split(/\r?\n/)
      .map((value) => value.trim())
      .filter(Boolean),
  );
}

function ports(text) {
  const tokens = unique(
    text
      .split(",")
      .map((value) => value.trim())
      .filter(Boolean),
  );
  for (const token of tokens) {
    const bounds = token.split("-").map(Number);
    if (
      !/^\d{1,5}(?:-\d{1,5})?$/.test(token) ||
      bounds.some((value) => value < 1 || value > 65535) ||
      bounds[0] > bounds.at(-1)
    )
      throw new Error(
        "Ports must use values or ascending ranges between 1 and 65535.",
      );
  }
  return tokens;
}

export function renderNetworking({
  id,
  values,
  product,
  node,
  button,
  external,
  panel,
  form,
  field,
  getters,
  heading,
  note,
  severity,
  planned,
  onPolicies,
  onPreview,
}) {
  function group(title, description) {
    const section = node("section", undefined, "network-editor-group");
    section.append(node("h3", title));
    if (description) section.append(note(description));
    form.append(section);
    return section;
  }
  function move(input, section) {
    section.append(input.parentElement);
    return input;
  }
  function servicePicker(identifier, actionTitle, action) {
    const label = node("label", "Well-known service");
    const select = node("select");
    if (identifier) select.id = identifier;
    select.append(new Option("Choose a service and transport", ""));
    for (const service of services)
      select.append(
        new Option(
          `${service.name} - ${service.protocol} ${service.ports.join(", ")}`,
          service.id,
        ),
      );
    label.append(select);
    const status = note("");
    status.setAttribute("role", "status");
    const add = button(actionTitle, () => {
      const service = services.find((entry) => entry.id === select.value);
      if (!service) {
        status.textContent = "Choose a service first.";
        return;
      }
      try {
        action(service);
        status.textContent = `${service.name}: ${service.protocol} ${service.ports.join(", ")} loaded into this draft. Not saved or applied.`;
      } catch (failure) {
        status.textContent = failure.message;
      }
    });
    const wrapper = node("div", undefined, "space-y-3");
    wrapper.append(label, add, status);
    return wrapper;
  }

  if (id === "port-filtering") {
    heading(
      "Protocols & services",
      "Choose application services, then review their explicit transport protocols and ports.",
    );
    planned();
    const inputs = {};
    form.append(
      servicePicker("service-preset", "Add service ports", (service) => {
        const input = inputs[service.protocol];
        input.value = unique([...ports(input.value), ...service.ports]).join(
          ", ",
        );
      }),
    );
    for (const [protocol, description] of [
      [
        "TCP",
        "Connection-oriented byte streams. HTTPS uses TCP 443; HTTP uses TCP 80.",
      ],
      [
        "UDP",
        "Datagrams. DNS commonly uses UDP 53; QUIC / HTTP/3 uses UDP 443, separately from HTTPS over TCP.",
      ],
      [
        "SCTP",
        "Message-oriented transport with associations; separate from TCP and UDP. Cilium SCTP support is beta and must be explicitly enabled and reviewed.",
      ],
    ]) {
      const section = group(protocol, description);
      const key = `${protocol.toLowerCase()}_ports`;
      const input = move(
        field(key, `${protocol} allowed destination ports`),
        section,
      );
      input.placeholder = "For example: 443, 8000-8100";
      getters[key] = () => ports(input.value);
      inputs[protocol] = input;
    }
    const icmp = group(
      "ICMP",
      "Network control messages have no ports. Choose all or none per IP family, rather than individual message types.",
    );
    for (const [key, legacy, label] of [
      ["icmp_mode", "icmp_types", "ICMP / IPv4"],
      ["icmpv6_mode", "icmpv6_types", "ICMPv6 / IPv6"],
    ]) {
      const input = move(
        field(key, label, "select", [
          ["allow", "Allow all message types (draft)"],
          ["deny", "Block all message types (draft)"],
        ]),
        icmp,
      );
      input.options[0].text = "Unspecified / retain existing draft";
      getters[key] = () => input.value || undefined;
      getters[legacy] = () => (input.value ? [] : values[legacy]);
      if (Array.isArray(values[legacy]) && values[legacy].length)
        icmp.append(
          note(
            `Existing ${label} types: ${values[legacy].join(", ")}. Retained unless you explicitly select all or none.`,
            "notice",
          ),
        );
    }
    form.append(
      note(
        "Service names are conveniences, not protocol detection or permission to bypass DNS, peers, TLS inspection or default-deny. Empty port lists add no allowed ports. Blocking ICMP can break error delivery and path MTU; blocking ICMPv6 can break IPv6. These proposals enable neither SCTP nor IPv6 on the cluster.",
      ),
    );
    severity();
    return;
  }

  if (id === "ip-filtering") {
    heading(
      "IP filtering",
      "Separate inbound source addresses from outbound destination addresses, for each IP family.",
    );
    planned();
    panel.append(
      note(
        "External peer proposals only. Cilium normally identifies managed Pods by labels, not by their current IP addresses. These lists do not override domain restrictions or combine automatically with the other editors.",
      ),
    );
    for (const version of [4, 6]) {
      const section = group(
        `IPv${version}`,
        version === 4
          ? "Addresses or network CIDRs, for example 192.0.2.10 or 198.51.100.0/24."
          : "Addresses or network CIDRs, for example 2001:db8::10 or 2001:db8:1::/48. Does not enable IPv6.",
      );
      const grid = node("div", undefined, "grid gap-4 md:grid-cols-2");
      for (const [direction, directionLabel] of [
        ["ingress", "Inbound sources"],
        ["egress", "Outbound destinations"],
      ])
        for (const action of ["allow", "deny"]) {
          const key = `ipv${version}_${direction}_${action}`;
          const input = move(
            field(
              key,
              `IPv${version} ${directionLabel.toLowerCase()} - ${action}`,
              "textarea",
            ),
            grid,
          );
          input.value = Array.isArray(values[key])
            ? values[key].join("\n")
            : "";
          input.placeholder = "One address or CIDR per line";
          getters[key] = () => lines(input.value);
        }
      section.append(grid);
    }
    form.append(
      note(
        "CIDRs must be network addresses, with no host bits set. Wrong-family values are rejected. Empty lists make no proposal, not allow-all. A matching explicit deny wins over an allow; /0 ranges cover an entire family and need particular care. No policy is generated by this editor.",
      ),
    );
    return;
  }

  heading(
    "Cilium firewall rules",
    "Build peer + transport rules using Cilium's ingress/egress and explicit deny model.",
  );
  planned();
  panel.append(
    note(
      "Cilium uses endpoint selectors, ingress/egress allow rules and ingressDeny/egressDeny rules. Allows are additive across policies; explicit denies take precedence, not first-match ordering. Connection tracking handles permitted reply traffic: there is no per-rule stateful/stateless switch.",
      "notice",
    ),
  );
  panel.append(
    button(
      "Review shared Cilium policy YAML",
      () => onPolicies("cilium"),
      "secondary",
    ),
  );
  const scope = group(
    "1. Workload scope",
    "This is a rule-fragment editor, not a complete policy. The final endpointSelector must exclude the explicit platform system namespaces. No target selector or clusterwide policy is created here.",
  );
  scope.append(
    note(
      "IP lists, domain lists and port lists are separate proposals. Cilium allow policies are not an automatic intersection; adding a broad L3/L4 rule can bypass a narrower L7 rule.",
    ),
  );
  const section = group(
    "2. Peer & transport rules",
    "Each row matches a traffic direction, peer and explicit protocol/ports. No row order or priority is implied.",
  );
  const rows = node("div", undefined, "space-y-4");
  const editors = [];
  const previewError = node("div", "", "error");
  previewError.id = "firewall-preview-error";
  previewError.setAttribute("role", "alert");
  const preview = node(
    "pre",
    "Preview is a non-deployable JSON fragment, not a manifest.",
    "command",
  );
  preview.id = "firewall-preview";
  let previewRequest = 0;
  function clearPreview() {
    previewRequest++;
    preview.textContent =
      "Draft changed. Preview again to review the current fragments.";
    previewError.textContent = "";
  }
  form.addEventListener("input", clearPreview);
  form.addEventListener("change", clearPreview);
  function addRule(value) {
    const card = node(
      "section",
      undefined,
      "network-editor-group firewall-rule",
    );
    const controls = {};
    const top = node("div", undefined, "section-heading");
    top.append(node("h4", "Peer + transport"));
    const entry = {
      card,
      read: () => ({
        ...value,
        ...Object.fromEntries(
          Object.entries(controls).map(([key, input]) => [
            key,
            key === "ports" ? ports(input.value) : input.value,
          ]),
        ),
      }),
    };
    top.append(
      button(
        "Remove rule",
        () => {
          editors.splice(editors.indexOf(entry), 1);
          card.remove();
          clearPreview();
        },
        "secondary",
      ),
    );
    card.append(top);
    const grid = node("div", undefined, "grid gap-4 md:grid-cols-2");
    function control(key, label, choices) {
      const wrapper = node("label", label);
      const input = node(choices ? "select" : "input");
      if (choices) {
        input.append(new Option("Choose...", ""));
        for (const [id, text] of choices) input.append(new Option(text, id));
      } else input.type = "text";
      input.value = Array.isArray(value[key])
        ? value[key].join(", ")
        : (value[key] ?? "");
      input.dataset.ruleField = key;
      input.setAttribute("aria-label", label);
      input.required = key !== "description";
      controls[key] = input;
      wrapper.append(input);
      grid.append(wrapper);
      return input;
    }
    control("direction", "Direction", [
      ["ingress", "Ingress - inbound"],
      ["egress", "Egress - outbound"],
    ]);
    control("action", "Action", [
      ["allow", "Allow"],
      ["deny", "Explicit deny (wins over allow)"],
    ]);
    control("peer_type", "Peer type", [
      ["cidr", "External IPv4 / IPv6 CIDR"],
      ["endpoints", "Endpoint labels"],
      ["entity", "Cilium entity"],
      ["fqdn", "Exact FQDN (egress allow only)"],
    ]);
    const peer = control("peer", "Peer value");
    control(
      "protocol",
      "Transport protocol",
      ["TCP", "UDP", "SCTP"].map((protocol) => [protocol, protocol]),
    );
    const portInput = control("ports", "Destination ports");
    portInput.placeholder = "443, 8000-8100";
    control("description", "Rule note (local only)");
    const mapping = note("");
    mapping.classList.add("break-all");
    function explain() {
      const type = controls.peer_type.value;
      peer.placeholder =
        {
          cidr: "203.0.113.0/24 or 2001:db8::/32",
          endpoints: "app=backend, k8s:io.kubernetes.pod.namespace=payments",
          entity: "world, cluster, host, remote-node or kube-apiserver",
          fqdn: "api.example.com",
        }[type] || "";
      const prefix = controls.direction.value === "ingress" ? "from" : "to";
      const section =
        controls.direction.value +
        (controls.action.value === "deny" ? "Deny" : "");
      const field =
        {
          cidr: prefix + "CIDR",
          endpoints: prefix + "Endpoints",
          entity: prefix + "Entities",
          fqdn: "toFQDNs[].matchName",
        }[type] || "peer";
      mapping.textContent = `Cilium mapping: spec.${section}[].${field} + toPorts[].ports[].protocol/port. FQDN is egress allow only; deny has no L7/FQDN support.`;
    }
    for (const input of Object.values(controls))
      input.addEventListener("change", explain);
    explain();
    card.append(
      grid,
      mapping,
      servicePicker(null, "Use service in this rule", (service) => {
        controls.protocol.value = service.protocol;
        portInput.value = service.ports.join(", ");
        clearPreview();
      }),
    );
    editors.push(entry);
    rows.append(card);
  }
  section.append(rows);
  if (
    values.rules != null &&
    (!Array.isArray(values.rules) ||
      values.rules.some(
        (rule) => !rule || typeof rule !== "object" || Array.isArray(rule),
      ))
  ) {
    section.append(
      note(
        "The saved rules value is not a list. Fix it through Advanced local YAML before using this builder.",
        "error",
      ),
    );
  } else {
    for (const value of values.rules || []) addRule(value);
    section.append(
      button(
        "Add rule",
        () => {
          addRule({
            direction: "egress",
            action: "allow",
            peer_type: "cidr",
            peer: "",
            protocol: "TCP",
            ports: ["443"],
            description: "",
          });
          clearPreview();
        },
        "secondary",
      ),
    );
    getters.rules = () => editors.map((entry) => entry.read());
  }
  if (
    values.evaluation_model != null ||
    values.ingress_default != null ||
    values.egress_default != null
  )
    section.append(
      note(
        "Legacy evaluation/default choices are retained in Advanced local YAML, but are not Cilium switches and are not used in the rule preview. No legacy setting is silently converted.",
        "notice",
      ),
    );
  field("rule_notes", "Deployment rule notes", "textarea");
  const review = group(
    "3. Review Cilium-shaped fragments",
    "No endpointSelector, namespace boundary, DNS proxy, TLS inspection, SNI or HTTP rules are included. Never apply this fragment directly; review the native policy and existing policies together.",
  );
  const previewButton = button(
    "Preview rule fragments",
    async () => {
      const request = ++previewRequest;
      previewButton.disabled = true;
      previewError.textContent = "";
      try {
        if (!getters.rules)
          throw new Error(
            "Fix the saved rules list in Advanced local YAML first.",
          );
        if (!form.reportValidity()) return;
        const result = await onPreview({ rules: getters.rules() });
        if (request === previewRequest)
          preview.textContent = JSON.stringify(result.fragments, null, 2);
      } catch (failure) {
        if (request === previewRequest) {
          preview.textContent =
            "Preview unavailable. Correct the rule fields and try again.";
          previewError.textContent = failure.message;
        }
      } finally {
        previewButton.disabled = false;
      }
    },
    "secondary",
  );
  review.append(previewButton, previewError, preview);
  form.append(
    note(
      "CIDRs describe external peers, not managed Pod identities. Entity selections can be broad. DNS-based rules need a separate DNS-proxy allow rule. SCTP is beta, not enabled by these drafts; ICMP all-or-nothing intent belongs in Protocols & services.",
    ),
  );
  severity();
}
