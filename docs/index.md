---
title: An infrastructure harness for AI
description: Model-agnostic sandboxing, observation and workload control on Azure Kubernetes Service.
---

<div class="project-hero">
  <img class="project-logo" src="/straightjacket.svg" alt="Straightjacket: a digital brain in a straitjacket" width="164" height="164">
  <p class="eyebrow">ISOLATE / OBSERVE / CONTROL</p>
  <h1>Straightjacket</h1>
  <p class="hero-tagline">Give agents room to work.<br>Keep control of the infrastructure.</p>
  <p class="hero-description">An experimental, model-agnostic sandbox harness for containerised AI workloads. Built on Azure AKS, gVisor and Cilium.</p>
  <div class="hero-actions">
    <a class="primary-action" href="./deployment.html">Deploy the lab <span aria-hidden="true">&rarr;</span></a>
    <a href="https://akingscote.co.uk/posts/project-straightjacket/">Read the project story <span aria-hidden="true">&nearr;</span></a>
  </div>
</div>

::: warning A concept, not a production platform
Straightjacket explores an idea: more infrastructure visibility and control,
without tying a workload to a particular model, SDK or agent framework.
It is not ready for real or sensitive workloads, and makes no containment,
zero-loss or support guarantee. Azure resources incur charges.
:::

## The idea

An agent's tool configuration is not the whole security boundary. Its generated
scripts, subprocesses and network traffic matter too.

Straightjacket puts controls beneath the application: isolate compatible Linux
containers, observe several independent signals, and pause a sandbox to make
time for investigation. The application still has to work with gVisor, restricted
execution and the configured network and certificate policies.

<div class="capability-grid">
  <a class="capability" href="./workload-sandbox.html"><span class="card-label">01 / ISOLATE</span><strong>A sandbox, not just a container</strong><span>Mandatory gVisor, restricted execution and default-deny networking across workload namespaces.</span></a>
  <a class="capability" href="./telemetry.html"><span class="card-label">02 / OBSERVE</span><strong>Signals at several layers</strong><span>Guest syscalls, network flows, DNS, inspected HTTP and packet evidence. Different sources, explicit coverage.</span></a>
  <a class="capability" href="./sandbox-controller.html"><span class="card-label">03 / CONTROL</span><strong>Pause. Investigate. Resume.</strong><span>Optional whole-Pod controls and sensitive runtime checkpoints. Pause lasts until explicitly released.</span></a>
  <a class="capability" href="./transparent-credentials.html"><span class="card-label">04 / SEPARATE</span><strong>Keep credentials outside the guest</strong><span>Optional, scoped HTTP header injection on the trusted proxy path, preserving normal upstream URLs.</span></a>
</div>

## How it fits together

<div class="system-strip" role="group" aria-label="Reference system boundaries, not live topology">
  <div><small>YOUR WORKLOAD</small><strong>Containers in gVisor</strong><span>One Pod, one sandbox</span></div>
  <span class="system-arrow" aria-hidden="true">&rarr;</span>
  <div><small>THE HARNESS</small><strong>Isolation + network policy</strong><span>Independent collection and control</span></div>
  <span class="system-arrow" aria-hidden="true">&rarr;</span>
  <div><small>YOUR INTERFACES</small><strong>CLI, apps, integrations</strong><span>Optional separate processing engine</span></div>
</div>

The workload companion is a local interface, not the broker or the security
boundary. Core APIs also serve the CLI and other consumers. The optional
processing engine lives on a separate AKS cluster; its current deterministic
review path requires a human decision, not an automatic benign verdict.

[Explore the architecture](architecture.md) · [Understand the limitations](limitations.md)

## Start here

| I want to… | Read |
| --- | --- |
| Provision an isolated lab | [Deploy](deployment.md) |
| Use the CLI or browser app | [Use Straightjacket](usage.md) |
| Understand what is actually captured | [Telemetry](telemetry.md) |
| See the idea demonstrated | [Project video](https://youtu.be/amCNTfqXc8A) |
| Work on the code | [Development](development.md) |

## See it in action

[Watch the demonstration](https://youtu.be/amCNTfqXc8A) or read the
[supporting blog post](https://akingscote.co.uk/posts/project-straightjacket/).
The recordings illustrate specific experiments, not proof of a currently
deployed or production-qualified system.

## Open source, with attribution

Created by **Ashley Kingscote**. Apache-2.0 permits use, modification and
redistribution, including commercial use, with its notice and attribution
obligations. Preserve the original and third-party notices.
[Licensing and credit](license.md).
