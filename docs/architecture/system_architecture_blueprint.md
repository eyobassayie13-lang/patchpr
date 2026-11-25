# PATCHPR
## System Architecture Blueprint
*A practical architecture for a deterministic API migration engine, GitHub automation, and a future SaaS platform.*

<div style="border: 1.5px solid #0066cc; background-color: #f0f7ff; border-radius: 6px; padding: 14px 18px; margin: 16px 0; color: #0f172a;">
  <p style="margin: 0 0 8px 0; font-weight: 700; color: #0066cc; font-size: 15px;">Architecture recommendation</p>
  <p style="margin: 0; font-weight: 600;">A modular monolith with an independently executable migration engine and isolated background workers.</p>
</div>

<div style="border: 1.5px solid #0066cc; background-color: #f0f7ff; border-radius: 6px; padding: 14px 18px; margin: 16px 0; color: #0f172a;">
  <p style="margin: 0 0 8px 0; font-weight: 700; color: #0066cc; font-size: 15px;">Design objective</p>
  <p style="margin: 0;">Make API migrations predictable, reviewable, and safe. AI proposes code edits; deterministic checks and verification decide whether they can proceed.</p>
</div>

*Prepared for the PatchPR project • November 2026*

---

## 1. Executive Architecture

PatchPR should be built as three cooperating layers. Keep the existing Python migration engine independent from the SaaS and GitHub layers. This avoids turning the core migration logic into a web application dependency.

### Architectural Layers

<table style="width: 100%; border-collapse: collapse; margin: 16px 0; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; font-size: 14px; border: 1px solid #cbd5e1;">
  <thead>
    <tr style="background-color: #0f1f38; color: #ffffff;">
      <th style="padding: 10px 14px; text-align: left; border: 1px solid #334155; font-weight: 600; width: 22%;">Layer</th>
      <th style="padding: 10px 14px; text-align: left; border: 1px solid #334155; font-weight: 600; width: 50%;">Purpose</th>
      <th style="padding: 10px 14px; text-align: left; border: 1px solid #334155; font-weight: 600; width: 28%;">Status</th>
    </tr>
  </thead>
  <tbody>
    <tr style="background-color: #ffffff; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600;">Migration Engine</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">OpenAPI diffing, AST discovery, constrained patch generation, sandbox verification, CLI.</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; color: #0284c7; font-weight: 500;">Core implemented; remaining live stress tests pending.</td>
    </tr>
    <tr style="background-color: #f8fafc; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600;">Automation Platform</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">GitHub App integration, webhook gateway, job manager, background worker.</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Milestones 2B and 2C.</td>
    </tr>
    <tr style="background-color: #ffffff; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600;">SaaS Platform</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Users, organizations, repositories, monitoring, migration history, notifications and billing.</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Milestone 3.</td>
    </tr>
  </tbody>
</table>

### Recommended Architectural Style

<div style="border: 1.5px solid #0066cc; background-color: #f0f7ff; border-radius: 6px; padding: 14px 18px; margin: 16px 0; color: #0f172a;">
  <p style="margin: 0 0 6px 0; font-weight: 700; color: #0066cc; font-size: 15px;">Modular monolith + isolated execution worker</p>
  <p style="margin: 0; line-height: 1.5;">Start with a single Python application organized into clear modules. Run repository migration jobs in a separately deployable worker process. Avoid microservices until real scaling or operational needs justify them.</p>
</div>

#### Why this approach:
- **Simpler development, debugging, and deployment.**
- **Lower infrastructure cost and fewer network failure points.**
- **Clear module boundaries** without premature distributed-system complexity.
- **Independent execution:** The engine can run from the CLI, a worker, or another integration without depending on FastAPI or PostgreSQL.

---

### System Context and Data Flow

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 860 480" width="100%" height="auto" style="background:#0b1120; border-radius:8px; border:1px solid #1e293b; font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;">
  <defs>
    <marker id="arrow" viewBox="0 0 10 10" refX="6" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#60a5fa"/>
    </marker>
  </defs>

  <!-- Top Source Node -->
  <rect x="230" y="20" width="400" height="44" rx="8" fill="#1e293b" stroke="#38bdf8" stroke-width="1.5"/>
  <text x="430" y="47" fill="#f8fafc" font-size="13" font-weight="600" text-anchor="middle">DEVELOPER / GITHUB / DASHBOARD / API MONITOR</text>

  <!-- Paths branching -->
  <path d="M 330 64 L 330 110" stroke="#60a5fa" stroke-width="1.5" marker-end="url(#arrow)"/>
  <path d="M 530 64 L 530 110" stroke="#60a5fa" stroke-width="1.5" marker-end="url(#arrow)"/>

  <!-- Left: CLI Path -->
  <rect x="250" y="110" width="160" height="38" rx="6" fill="#0f172a" stroke="#64748b" stroke-width="1.5"/>
  <text x="330" y="134" fill="#38bdf8" font-size="13" font-weight="600" text-anchor="middle">CLI PATH (Local)</text>

  <!-- Right: Automation Path -->
  <rect x="450" y="110" width="160" height="38" rx="6" fill="#0f172a" stroke="#64748b" stroke-width="1.5"/>
  <text x="530" y="134" fill="#a855f7" font-size="13" font-weight="600" text-anchor="middle">AUTOMATION PATH</text>

  <!-- Automation Steps Container -->
  <rect x="440" y="170" width="180" height="150" rx="6" fill="#111827" stroke="#374151" stroke-width="1" stroke-dasharray="3 3"/>
  <text x="450" y="190" fill="#9ca3af" font-size="11" font-weight="600">CLOUD PIPELINE</text>

  <rect x="455" y="200" width="150" height="28" rx="4" fill="#1f2937" stroke="#4b5563" stroke-width="1"/>
  <text x="530" y="218" fill="#e5e7eb" font-size="11" text-anchor="middle">Webhook / API Gateway</text>

  <rect x="455" y="235" width="150" height="28" rx="4" fill="#1f2937" stroke="#4b5563" stroke-width="1"/>
  <text x="530" y="253" fill="#e5e7eb" font-size="11" text-anchor="middle">Auth + Event Validation</text>

  <rect x="455" y="270" width="150" height="28" rx="4" fill="#1f2937" stroke="#4b5563" stroke-width="1"/>
  <text x="530" y="288" fill="#e5e7eb" font-size="11" text-anchor="middle">Job Manager &amp; Queue</text>

  <path d="M 530 148 L 530 170" stroke="#60a5fa" stroke-width="1.5" marker-end="url(#arrow)"/>
  <path d="M 530 320 L 530 350" stroke="#60a5fa" stroke-width="1.5" marker-end="url(#arrow)"/>

  <!-- Worker Node -->
  <rect x="440" y="350" width="180" height="34" rx="6" fill="#1e1b4b" stroke="#818cf8" stroke-width="1.5"/>
  <text x="530" y="372" fill="#c7d2fe" font-size="12" font-weight="600" text-anchor="middle">Migration Worker</text>

  <!-- Convergence to Engine -->
  <!-- CLI line to Engine -->
  <path d="M 330 148 L 330 395 L 430 395" stroke="#60a5fa" stroke-width="1.5" marker-end="url(#arrow)"/>
  <!-- Worker line to Engine -->
  <path d="M 530 384 L 530 405 L 430 405" stroke="#60a5fa" stroke-width="1.5" marker-end="url(#arrow)"/>

  <!-- Core Migration Engine Box -->
  <rect x="60" y="370" width="360" height="85" rx="8" fill="#0f2942" stroke="#0284c7" stroke-width="2"/>
  <text x="240" y="392" fill="#38bdf8" font-size="13" font-weight="700" text-anchor="middle">PatchPR Migration Engine Core</text>

  <!-- 4 Engine components inside -->
  <rect x="75" y="405" width="70" height="36" rx="4" fill="#1e293b" stroke="#475569"/>
  <text x="110" y="422" fill="#f1f5f9" font-size="10" font-weight="600" text-anchor="middle">OpenAPI</text>
  <text x="110" y="434" fill="#94a3b8" font-size="9" text-anchor="middle">Diff</text>

  <rect x="155" y="405" width="70" height="36" rx="4" fill="#1e293b" stroke="#475569"/>
  <text x="190" y="422" fill="#f1f5f9" font-size="10" font-weight="600" text-anchor="middle">AST</text>
  <text x="190" y="434" fill="#94a3b8" font-size="9" text-anchor="middle">Locator</text>

  <rect x="235" y="405" width="85" height="36" rx="4" fill="#1e293b" stroke="#475569"/>
  <text x="277" y="422" fill="#f1f5f9" font-size="10" font-weight="600" text-anchor="middle">AI Patcher</text>
  <text x="277" y="434" fill="#94a3b8" font-size="9" text-anchor="middle">Groq/Gemini</text>

  <rect x="330" y="405" width="75" height="36" rx="4" fill="#1e293b" stroke="#475569"/>
  <text x="367" y="422" fill="#f1f5f9" font-size="10" font-weight="600" text-anchor="middle">Isolated</text>
  <text x="367" y="434" fill="#94a3b8" font-size="9" text-anchor="middle">Verifier</text>

  <!-- Flow to Result -->
  <path d="M 420 412 L 670 412" stroke="#10b981" stroke-width="2" marker-end="url(#arrow)"/>

  <!-- Result Box -->
  <rect x="680" y="380" width="150" height="65" rx="6" fill="#064e3b" stroke="#10b981" stroke-width="1.5"/>
  <text x="755" y="405" fill="#a7f3d0" font-size="12" font-weight="700" text-anchor="middle">MIGRATION RESULT</text>
  <text x="755" y="422" fill="#ecfdf5" font-size="11" text-anchor="middle">&#8226; GitHub Branch + PR</text>
  <text x="755" y="436" fill="#ecfdf5" font-size="11" text-anchor="middle">&#8226; Status Dashboard</text>
</svg>

<details>
<summary><b>View System Context Mermaid Source</b></summary>

```mermaid
flowchart TD
    INIT["DEVELOPER / GITHUB / DASHBOARD / API MONITOR"]
    INIT -->|Local Invocation| CLI["CLI Path"]
    INIT -->|Webhook / Monitored Drift| AUTO["Automation Path"]

    subgraph CLI_PATH ["Developer CLI Flow"]
        CLI --> CLI_ENGINE["Migration Engine CLI (Local)"]
    end

    subgraph AUTO_PATH ["Automation Platform Flow"]
        AUTO --> GATEWAY["Webhook/API Gateway"]
        GATEWAY --> AUTH["Auth + Event Validation"]
        AUTH --> JOB_MGR["Job Manager"]
        JOB_MGR --> QUEUE["PostgreSQL + Queue"]
        QUEUE --> WORKER["Migration Worker"]
        WORKER --> WORKER_ENGINE["Migration Engine"]
    end

    subgraph ENGINE_CORE ["Migration Engine Core"]
        DIFF["OpenAPI Diff"]
        LOC["AST Locator"]
        PATCH["AI Patcher (Groq / Gemini)"]
        VERIFY["Isolated Verifier"]

        DIFF --> LOC --> PATCH --> VERIFY
    end

    CLI_ENGINE --> DIFF
    WORKER_ENGINE --> DIFF

    VERIFY --> RESULT["Migration Result"]
    RESULT --> PR["GitHub Branch + PR"]
    RESULT --> DASH["Job Status / Dashboard"]
```
</details>

---

### End-to-End System Architecture

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 980 1020" width="100%" height="auto" style="background:#0a0e17; border-radius:8px; border:1px solid #1e293b; font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;">
  <defs>
    <marker id="arr" viewBox="0 0 10 10" refX="6" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b"/>
    </marker>
  </defs>

  <!-- SUBGRAPH 1: Users and Integrations -->
  <rect x="25" y="45" width="880" height="95" rx="8" fill="#161b26" stroke="#2d3748" stroke-width="1.5"/>
  <text x="465" y="65" fill="#94a3b8" font-size="12" font-weight="600" text-anchor="middle">Users and Integrations</text>

  <rect x="40" y="78" width="180" height="46" rx="8" fill="#032b56" stroke="#1d4ed8" stroke-width="1.5"/>
  <text x="130" y="106" fill="#f8fafc" font-size="13" font-weight="600" text-anchor="middle">SaaS Dashboard</text>

  <rect x="260" y="78" width="180" height="46" rx="8" fill="#032b56" stroke="#1d4ed8" stroke-width="1.5"/>
  <text x="350" y="106" fill="#f8fafc" font-size="13" font-weight="600" text-anchor="middle">GitHub App</text>

  <rect x="480" y="78" width="200" height="46" rx="8" fill="#032b56" stroke="#1d4ed8" stroke-width="1.5"/>
  <text x="580" y="106" fill="#f8fafc" font-size="13" font-weight="600" text-anchor="middle">External API Providers</text>

  <rect x="715" y="78" width="170" height="46" rx="8" fill="#032b56" stroke="#1d4ed8" stroke-width="1.5"/>
  <text x="800" y="106" fill="#f8fafc" font-size="13" font-weight="600" text-anchor="middle">PatchPR CLI</text>

  <!-- SUBGRAPH 2: PatchPR Migration Engine -->
  <rect x="470" y="165" width="280" height="415" rx="8" fill="#161b26" stroke="#2d3748" stroke-width="1.5"/>
  <text x="610" y="185" fill="#94a3b8" font-size="12" font-weight="600" text-anchor="middle">PatchPR Migration Engine</text>

  <!-- Differ -->
  <rect x="510" y="200" width="200" height="44" rx="8" fill="#032b56" stroke="#1d4ed8" stroke-width="1.5"/>
  <text x="610" y="227" fill="#f8fafc" font-size="13" font-weight="600" text-anchor="middle">OpenAPI Differ</text>

  <path d="M 610 244 L 610 268" stroke="#64748b" stroke-width="1.5" marker-end="url(#arr)"/>

  <!-- Locator -->
  <rect x="510" y="270" width="200" height="44" rx="8" fill="#032b56" stroke="#1d4ed8" stroke-width="1.5"/>
  <text x="610" y="297" fill="#f8fafc" font-size="13" font-weight="600" text-anchor="middle">AST Locator</text>

  <path d="M 610 314 L 610 338" stroke="#64748b" stroke-width="1.5" marker-end="url(#arr)"/>

  <!-- Patcher -->
  <rect x="510" y="340" width="200" height="44" rx="8" fill="#032b56" stroke="#1d4ed8" stroke-width="1.5"/>
  <text x="610" y="367" fill="#f8fafc" font-size="13" font-weight="600" text-anchor="middle">Constrained AI Patcher</text>

  <path d="M 610 384 L 610 408" stroke="#64748b" stroke-width="1.5" marker-end="url(#arr)"/>

  <!-- Verifier -->
  <rect x="510" y="410" width="200" height="44" rx="8" fill="#032b56" stroke="#1d4ed8" stroke-width="1.5"/>
  <text x="610" y="437" fill="#f8fafc" font-size="13" font-weight="600" text-anchor="middle">Sandbox Verifier</text>

  <!-- Feedback arrow from Verifier to Patcher -->
  <path d="M 510 425 L 490 425 L 490 362 L 508 362" fill="none" stroke="#64748b" stroke-width="1.5" marker-end="url(#arr)"/>

  <path d="M 610 454 L 610 478" stroke="#64748b" stroke-width="1.5" marker-end="url(#arr)"/>

  <!-- Result -->
  <rect x="510" y="480" width="200" height="44" rx="8" fill="#032b56" stroke="#1d4ed8" stroke-width="1.5"/>
  <text x="610" y="507" fill="#f8fafc" font-size="13" font-weight="600" text-anchor="middle">Migration Result</text>

  <!-- SUBGRAPH 3: External Services -->
  <rect x="420" y="605" width="530" height="95" rx="8" fill="#161b26" stroke="#2d3748" stroke-width="1.5"/>
  <text x="685" y="625" fill="#94a3b8" font-size="12" font-weight="600" text-anchor="middle">External Services</text>

  <rect x="435" y="638" width="150" height="46" rx="8" fill="#032b56" stroke="#1d4ed8" stroke-width="1.5"/>
  <text x="510" y="666" fill="#f8fafc" font-size="13" font-weight="600" text-anchor="middle">LLM Providers</text>

  <rect x="605" y="638" width="160" height="46" rx="8" fill="#032b56" stroke="#1d4ed8" stroke-width="1.5"/>
  <text x="685" y="666" fill="#f8fafc" font-size="13" font-weight="600" text-anchor="middle">Git / GitHub API</text>

  <rect x="785" y="638" width="150" height="46" rx="8" fill="#032b56" stroke="#1d4ed8" stroke-width="1.5"/>
  <text x="860" y="666" fill="#f8fafc" font-size="12" font-weight="600" text-anchor="middle">OpenAPI Specs</text>

  <!-- SUBGRAPH 4: Automation and Control Plane -->
  <rect x="25" y="690" width="410" height="310" rx="8" fill="#161b26" stroke="#2d3748" stroke-width="1.5"/>
  <text x="230" y="710" fill="#94a3b8" font-size="12" font-weight="600" text-anchor="middle">Automation and Control Plane</text>

  <!-- Webhook Gateway -->
  <rect x="40" y="730" width="200" height="44" rx="8" fill="#032b56" stroke="#1d4ed8" stroke-width="1.5"/>
  <text x="140" y="757" fill="#f8fafc" font-size="13" font-weight="600" text-anchor="middle">Webhook/API Gateway</text>

  <!-- Scheduler -->
  <rect x="260" y="730" width="160" height="44" rx="8" fill="#032b56" stroke="#1d4ed8" stroke-width="1.5"/>
  <text x="340" y="757" fill="#f8fafc" font-size="12" font-weight="600" text-anchor="middle">API Change Scheduler</text>

  <path d="M 140 774 L 140 798" stroke="#64748b" stroke-width="1.5" marker-end="url(#arr)"/>

  <!-- Auth -->
  <rect x="40" y="800" width="200" height="44" rx="8" fill="#032b56" stroke="#1d4ed8" stroke-width="1.5"/>
  <text x="140" y="821" fill="#f8fafc" font-size="11" font-weight="600" text-anchor="middle">Authentication and</text>
  <text x="140" y="835" fill="#f8fafc" font-size="11" font-weight="600" text-anchor="middle">Authorization</text>

  <path d="M 140 844 L 140 868" stroke="#64748b" stroke-width="1.5" marker-end="url(#arr)"/>

  <!-- Scheduler to Job Manager -->
  <path d="M 340 774 L 340 890 L 252 890" fill="none" stroke="#64748b" stroke-width="1.5" marker-end="url(#arr)"/>

  <!-- Job Manager -->
  <rect x="40" y="870" width="200" height="44" rx="8" fill="#032b56" stroke="#1d4ed8" stroke-width="1.5"/>
  <text x="140" y="897" fill="#f8fafc" font-size="13" font-weight="600" text-anchor="middle">Job Manager</text>

  <path d="M 90 914 L 90 940" stroke="#64748b" stroke-width="1.5" marker-end="url(#arr)"/>
  <path d="M 190 914 L 190 940" stroke="#64748b" stroke-width="1.5" marker-end="url(#arr)"/>

  <!-- PostgreSQL -->
  <rect x="40" y="942" width="100" height="44" rx="8" fill="#032b56" stroke="#1d4ed8" stroke-width="1.5"/>
  <text x="90" y="969" fill="#f8fafc" font-size="12" font-weight="600" text-anchor="middle">PostgreSQL</text>

  <!-- Job Queue -->
  <rect x="150" y="942" width="100" height="44" rx="8" fill="#032b56" stroke="#1d4ed8" stroke-width="1.5"/>
  <text x="200" y="969" fill="#f8fafc" font-size="12" font-weight="600" text-anchor="middle">Job Queue</text>

  <!-- ROUTING LINES ACROSS SUBGRAPHS -->
  <path d="M 800 124 L 800 222 L 712 222" fill="none" stroke="#64748b" stroke-width="1.5" marker-end="url(#arr)"/>
  <path d="M 350 124 L 350 670 L 140 670 L 140 728" fill="none" stroke="#64748b" stroke-width="1.5" marker-end="url(#arr)"/>
  <path d="M 100 124 L 100 728" fill="none" stroke="#64748b" stroke-width="1.5" marker-end="url(#arr)"/>
  <path d="M 580 124 L 580 710 L 370 710 L 370 728" fill="none" stroke="#64748b" stroke-width="1.5" marker-end="url(#arr)"/>
  <path d="M 420 752 L 860 752 L 860 686" fill="none" stroke="#64748b" stroke-width="1.5" marker-end="url(#arr)"/>
  <path d="M 860 638 L 860 210 L 712 210" fill="none" stroke="#64748b" stroke-width="1.5" marker-end="url(#arr)"/>
  <path d="M 540 384 L 540 636" fill="none" stroke="#64748b" stroke-width="1.5" marker-end="url(#arr)"/>
  <path d="M 685 524 L 685 636" fill="none" stroke="#64748b" stroke-width="1.5" marker-end="url(#arr)"/>
  <path d="M 510 515 L 30 515 L 30 964 L 38 964" fill="none" stroke="#64748b" stroke-width="1.5" marker-end="url(#arr)"/>
  <path d="M 250 964 L 960 964 L 960 230 L 712 230" fill="none" stroke="#64748b" stroke-width="1.5" marker-end="url(#arr)"/>
  <path d="M 90 986 L 90 1010 L 10 1010 L 10 102 L 38 102" fill="none" stroke="#64748b" stroke-width="1.5" marker-end="url(#arr)"/>
</svg>

<details>
<summary><b>View System Architecture Mermaid Source</b></summary>

```mermaid
flowchart TD
    subgraph UI ["Users and Integrations"]
        direction LR
        saas["SaaS Dashboard"]
        gh_app["GitHub App"]
        ext_api["External API Providers"]
        cli["PatchPR CLI"]
    end

    subgraph ENGINE ["PatchPR Migration Engine"]
        direction TB
        differ["OpenAPI Differ"]
        locator["AST Locator"]
        patcher["Constrained AI Patcher"]
        verifier["Sandbox Verifier"]
        result["Migration Result"]

        differ --> locator
        locator --> patcher
        patcher --> verifier
        verifier --> result
        verifier -->|Feedback / Retry Loop| patcher
    end

    subgraph EXT ["External Services"]
        direction LR
        llm["LLM Providers"]
        git["Git / GitHub API"]
        specs["OpenAPI Specifications"]
    end

    subgraph CONTROL ["Automation and Control Plane"]
        direction TB
        webhook["Webhook/API Gateway"]
        scheduler["API Change Scheduler"]
        auth["Authentication and Authorization"]
        job_mgr["Job Manager"]
        job_queue["Job Queue"]
        db[("PostgreSQL")]

        webhook --> auth
        auth --> job_mgr
        scheduler --> job_mgr
        job_mgr --> db
        job_mgr --> job_queue
    end

    %% Direct connections between components
    cli --> differ
    gh_app --> webhook
    saas --> webhook
    ext_api --> scheduler
    scheduler --> specs
    specs --> differ
    patcher --> llm
    result --> git
    result --> db
    job_queue --> differ
    git --> webhook
    db --> saas
```
</details>

### Two Execution Paths

- **CLI Path**: A developer invokes the engine locally. It operates completely standalone without requiring the SaaS control plane.
- **Automated Path**: A GitHub event or monitored API change creates a job. A worker invokes the same engine and reports the result.

---

## 2. Migration Engine

This is PatchPR's core intellectual and technical product. Preserve the deterministic-first pipeline already implemented.

### Component Boundaries

<table style="width: 100%; border-collapse: collapse; margin: 16px 0; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; font-size: 14px; border: 1px solid #cbd5e1;">
  <thead>
    <tr style="background-color: #0f1f38; color: #ffffff;">
      <th style="padding: 10px 14px; text-align: left; border: 1px solid #334155; font-weight: 600; width: 20%;">Component</th>
      <th style="padding: 10px 14px; text-align: left; border: 1px solid #334155; font-weight: 600; width: 45%;">Responsibility</th>
      <th style="padding: 10px 14px; text-align: left; border: 1px solid #334155; font-weight: 600; width: 35%;">Important boundary</th>
    </tr>
  </thead>
  <tbody>
    <tr style="background-color: #ffffff; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600; font-family: monospace; color: #0369a1;">models.py</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Pydantic models and shared data contracts.</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Keep contracts explicit and versionable.</td>
    </tr>
    <tr style="background-color: #f8fafc; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600; font-family: monospace; color: #0369a1;">differ.py</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Detect breaking OpenAPI 3.0/3.1 changes.</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600; color: #b91c1c;">No LLM guessing in schema diffing.</td>
    </tr>
    <tr style="background-color: #ffffff; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600; font-family: monospace; color: #0369a1;">locator.py</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Find affected Python and TypeScript code with Tree-sitter.</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">AST discovery remains deterministic.</td>
    </tr>
    <tr style="background-color: #f8fafc; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600; font-family: monospace; color: #0369a1;">patcher.py</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Generate constrained structured edits.</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 500;">AI proposes edits; it does not approve them.</td>
    </tr>
    <tr style="background-color: #ffffff; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600; font-family: monospace; color: #0369a1;">verifier.py</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Apply changes in a temporary workspace and run checks.</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600; color: #b91c1c;">Never mutate the real repository before verification.</td>
    </tr>
    <tr style="background-color: #f8fafc; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600; font-family: monospace; color: #0369a1;">cli.py</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Developer-facing interface.</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Keep CLI orchestration thin.</td>
    </tr>
  </tbody>
</table>

### Recommended Additions as They Become Necessary

- `pipeline.py` — **Orchestration**: Coordinates input validation, diffing, locating, patch generation, verification, and result creation. It should not duplicate component logic.
- `providers/` — **Model Provider Adapters**: Keep Groq and Gemini networking, timeouts, retries, and structured-output handling separate from patch logic. Define a small provider interface only when it removes real duplication.
  ```text
  providers/
    base.py
    groq.py
    gemini.py
  ```
- `sandbox/` — **Execution Isolation**: Gradually separate workspace creation, command execution, timeout enforcement, resource limits, and cleanup.

<div style="border: 1.5px solid #b91c1c; background-color: #fef2f2; border-radius: 6px; padding: 14px 18px; margin: 16px 0; color: #991b1b;">
  <p style="margin: 0 0 6px 0; font-weight: 700; color: #991b1b; font-size: 15px;">Security qualification</p>
  <p style="margin: 0 0 8px 0; line-height: 1.5;">A temporary directory is not a complete security sandbox. Running untrusted repository scripts eventually requires OS-level isolation, restricted network access, CPU/memory limits, execution timeouts, and filesystem controls.</p>
  <p style="margin: 0; line-height: 1.5;">The model provider should receive only the relevant code context discovered by the locator—never an unnecessary dump of the customer's repository.</p>
</div>

---

## 3. Automation Platform

The automation platform makes PatchPR operate from GitHub events and monitored API changes. It should call the migration engine rather than reimplementing migration behavior.

### A. GitHub Integration

```text
integrations/
  github/
    client.py
    clone.py
    branches.py
    pull_requests.py
```

- Authenticate through a GitHub App with least-privilege permissions.
- Fetch or clone the target repository and create a migration branch.
- Invoke the migration engine in an isolated workspace.
- Push only verified changes and open a pull request.
- Report GitHub failures independently from migration failures.

### B. Webhook Gateway

```text
api/
  app.py
  routes/
    webhooks.py
    jobs.py
  security/
    signatures.py
```

#### Webhook Request Lifecycle

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 880 70" width="100%" height="auto" style="background:#0b1120; border-radius:8px; border:1px solid #1e293b; font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;">
  <defs>
    <marker id="wh-arr" viewBox="0 0 10 10" refX="6" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#38bdf8"/>
    </marker>
  </defs>

  <rect x="10" y="16" width="105" height="38" rx="6" fill="#1e293b" stroke="#38bdf8" stroke-width="1"/>
  <text x="62" y="39" fill="#f8fafc" font-size="11" font-weight="600" text-anchor="middle">Receive event</text>
  <path d="M 115 35 L 129 35" stroke="#38bdf8" stroke-width="1.5" marker-end="url(#wh-arr)"/>

  <rect x="131" y="16" width="105" height="38" rx="6" fill="#1e293b" stroke="#38bdf8" stroke-width="1"/>
  <text x="183" y="39" fill="#f8fafc" font-size="11" font-weight="600" text-anchor="middle">Verify signature</text>
  <path d="M 236 35 L 250 35" stroke="#38bdf8" stroke-width="1.5" marker-end="url(#wh-arr)"/>

  <rect x="252" y="16" width="115" height="38" rx="6" fill="#1e293b" stroke="#38bdf8" stroke-width="1"/>
  <text x="309" y="39" fill="#f8fafc" font-size="11" font-weight="600" text-anchor="middle">Check relevance</text>
  <path d="M 367 35 L 381 35" stroke="#38bdf8" stroke-width="1.5" marker-end="url(#wh-arr)"/>

  <rect x="383" y="16" width="115" height="38" rx="6" fill="#1e293b" stroke="#38bdf8" stroke-width="1"/>
  <text x="440" y="39" fill="#f8fafc" font-size="11" font-weight="600" text-anchor="middle">Deduplicate</text>
  <path d="M 498 35 L 512 35" stroke="#38bdf8" stroke-width="1.5" marker-end="url(#wh-arr)"/>

  <rect x="514" y="16" width="100" height="38" rx="6" fill="#1e293b" stroke="#38bdf8" stroke-width="1"/>
  <text x="564" y="39" fill="#f8fafc" font-size="11" font-weight="600" text-anchor="middle">Persist job</text>
  <path d="M 614 35 L 628 35" stroke="#38bdf8" stroke-width="1.5" marker-end="url(#wh-arr)"/>

  <rect x="630" y="16" width="100" height="38" rx="6" fill="#1e293b" stroke="#38bdf8" stroke-width="1"/>
  <text x="680" y="39" fill="#f8fafc" font-size="11" font-weight="600" text-anchor="middle">Enqueue job</text>
  <path d="M 730 35 L 744 35" stroke="#38bdf8" stroke-width="1.5" marker-end="url(#wh-arr)"/>

  <rect x="746" y="16" width="120" height="38" rx="6" fill="#065f46" stroke="#34d399" stroke-width="1.5"/>
  <text x="806" y="34" fill="#a7f3d0" font-size="10" font-weight="700" text-anchor="middle">Return quickly</text>
  <text x="806" y="46" fill="#d1fae5" font-size="9" text-anchor="middle">(202 Accepted)</text>
</svg>

<details>
<summary><b>View Webhook Lifecycle Mermaid Source</b></summary>

```mermaid
flowchart TD
    E1["Receive Event"] --> E2["Verify Signature"]
    E2 --> E3["Check Event Relevance"]
    E3 --> E4["Deduplicate Delivery"]
    E4 --> E5["Persist Job"]
    E5 --> E6["Enqueue Job"]
    E6 --> E7["Return Quickly (202 Accepted)"]
```
</details>

<div style="border: 1.5px solid #0066cc; background-color: #f0f7ff; border-radius: 6px; padding: 14px 18px; margin: 16px 0; color: #0f172a;">
  <p style="margin: 0; font-weight: 600;">Do not run a long migration inside the webhook request. GitHub may retry deliveries, so use delivery IDs and idempotency keys to prevent duplicate jobs and pull requests.</p>
</div>

### C. Job Manager and Worker

#### Job State Lifecycle

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 880 160" width="100%" height="auto" style="background:#0b1120; border-radius:8px; border:1px solid #1e293b; font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;">
  <defs>
    <marker id="st-arr" viewBox="0 0 10 10" refX="6" refY="5" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#94a3b8"/>
    </marker>
  </defs>

  <circle cx="35" cy="50" r="10" fill="#3b82f6"/>
  <path d="M 45 50 L 68 50" stroke="#94a3b8" stroke-width="1.5" marker-end="url(#st-arr)"/>

  <rect x="70" y="32" width="100" height="36" rx="18" fill="#1e293b" stroke="#60a5fa" stroke-width="1.5"/>
  <text x="120" y="54" fill="#f8fafc" font-size="12" font-weight="600" text-anchor="middle">Pending</text>
  <path d="M 170 50 L 198 50" stroke="#94a3b8" stroke-width="1.5" marker-end="url(#st-arr)"/>

  <rect x="200" y="32" width="100" height="36" rx="18" fill="#1e293b" stroke="#60a5fa" stroke-width="1.5"/>
  <text x="250" y="54" fill="#f8fafc" font-size="12" font-weight="600" text-anchor="middle">Queued</text>
  <path d="M 300 50 L 328 50" stroke="#94a3b8" stroke-width="1.5" marker-end="url(#st-arr)"/>

  <rect x="330" y="32" width="100" height="36" rx="18" fill="#1e293b" stroke="#fbbf24" stroke-width="1.5"/>
  <text x="380" y="54" fill="#fef08a" font-size="12" font-weight="600" text-anchor="middle">Running</text>

  <path d="M 430 40 L 488 28" stroke="#10b981" stroke-width="1.5" marker-end="url(#st-arr)"/>
  <path d="M 430 50 L 488 78" stroke="#f59e0b" stroke-width="1.5" marker-end="url(#st-arr)"/>
  <path d="M 430 60 L 488 128" stroke="#ef4444" stroke-width="1.5" marker-end="url(#st-arr)"/>

  <rect x="490" y="10" width="110" height="36" rx="18" fill="#064e3b" stroke="#34d399" stroke-width="1.5"/>
  <text x="545" y="33" fill="#a7f3d0" font-size="12" font-weight="600" text-anchor="middle">Verified</text>

  <rect x="490" y="60" width="120" height="36" rx="18" fill="#451a03" stroke="#f59e0b" stroke-width="1.5"/>
  <text x="550" y="83" fill="#fde68a" font-size="12" font-weight="600" text-anchor="middle">Needs Review</text>

  <rect x="490" y="110" width="110" height="36" rx="18" fill="#450a0a" stroke="#ef4444" stroke-width="1.5"/>
  <text x="545" y="133" fill="#fca5a5" font-size="12" font-weight="600" text-anchor="middle">Failed</text>

  <path d="M 600 28 L 648 28" stroke="#10b981" stroke-width="1.5" marker-end="url(#st-arr)"/>
  <rect x="650" y="10" width="120" height="36" rx="18" fill="#047857" stroke="#10b981" stroke-width="2"/>
  <text x="710" y="33" fill="#ecfdf5" font-size="12" font-weight="700" text-anchor="middle">PR Created &#10003;</text>
</svg>

<details>
<summary><b>View Job State Machine Mermaid Source</b></summary>

```mermaid
stateDiagram-v2
    [*] --> Pending : Request accepted
    Pending --> Queued : Dispatched to queue
    Queued --> Running : Worker claims job
    Running --> Verified : Checks pass
    Running --> NeedsReview : Unsafe / manual review needed
    Running --> Failed : Error or execution timeout
    Verified --> PRCreated : GitHub PR opened
    PRCreated --> [*]
    NeedsReview --> [*]
    Failed --> [*]
```
</details>

#### Job State Definitions

<table style="width: 100%; border-collapse: collapse; margin: 16px 0; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; font-size: 14px; border: 1px solid #cbd5e1;">
  <thead>
    <tr style="background-color: #0f1f38; color: #ffffff;">
      <th style="padding: 10px 14px; text-align: left; border: 1px solid #334155; font-weight: 600; width: 25%;">State</th>
      <th style="padding: 10px 14px; text-align: left; border: 1px solid #334155; font-weight: 600; width: 75%;">Meaning</th>
    </tr>
  </thead>
  <tbody>
    <tr style="background-color: #ffffff; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600; font-family: monospace;">Pending</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Request accepted; job record created.</td>
    </tr>
    <tr style="background-color: #f8fafc; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600; font-family: monospace;">Queued</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Waiting for an available worker.</td>
    </tr>
    <tr style="background-color: #ffffff; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600; font-family: monospace; color: #d97706;">Running</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Diff, locate, patch, and verify are in progress.</td>
    </tr>
    <tr style="background-color: #f8fafc; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600; font-family: monospace; color: #059669;">Verified</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Migration passed the configured checks.</td>
    </tr>
    <tr style="background-color: #ffffff; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600; font-family: monospace; color: #047857;">PR Created</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">GitHub pull request was successfully opened.</td>
    </tr>
    <tr style="background-color: #f8fafc; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600; font-family: monospace; color: #b45309;">Needs Review</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Safe automatic migration could not be established.</td>
    </tr>
    <tr style="background-color: #ffffff; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600; font-family: monospace; color: #dc2626;">Failed</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Processing or an integration operation failed.</td>
    </tr>
  </tbody>
</table>

<div style="border: 1.5px solid #0066cc; background-color: #f0f7ff; border-radius: 6px; padding: 14px 18px; margin: 16px 0; color: #0f172a;">
  <p style="margin: 0; font-weight: 600;">Verified and PR Created must be separate states. A correct migration does not guarantee that pushing a branch or opening a pull request succeeds.</p>
</div>

<p style="margin: 12px 0; color: #475569; font-size: 14px;">For the first MVP, a simple database-backed queue and worker process can be sufficient. Consider Redis or a dedicated task queue only when throughput and concurrency justify the extra infrastructure.</p>

---

## 4. SaaS Platform and Data Model

Build the customer-facing platform after the engine and GitHub workflow are reliable.

### SaaS Modules

<table style="width: 100%; border-collapse: collapse; margin: 16px 0; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; font-size: 14px; border: 1px solid #cbd5e1;">
  <thead>
    <tr style="background-color: #0f1f38; color: #ffffff;">
      <th style="padding: 10px 14px; text-align: left; border: 1px solid #334155; font-weight: 600; width: 30%;">Module</th>
      <th style="padding: 10px 14px; text-align: left; border: 1px solid #334155; font-weight: 600; width: 70%;">Responsibility</th>
    </tr>
  </thead>
  <tbody>
    <tr style="background-color: #ffffff; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600;">Authentication</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">User identity, sessions, and access control.</td>
    </tr>
    <tr style="background-color: #f8fafc; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600;">Organizations</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Team workspaces and membership roles.</td>
    </tr>
    <tr style="background-color: #ffffff; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600;">Repository Management</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Connected GitHub repositories and installation ownership.</td>
    </tr>
    <tr style="background-color: #f8fafc; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600;">API Monitoring</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Track configured external API specifications and versions.</td>
    </tr>
    <tr style="background-color: #ffffff; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600;">Migration History</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Show jobs, statuses, results, and pull requests.</td>
    </tr>
    <tr style="background-color: #f8fafc; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600;">Notifications</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Report successful, failed, and review-required migrations.</td>
    </tr>
    <tr style="background-color: #ffffff; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600;">Billing</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Subscription plans and usage limits.</td>
    </tr>
    <tr style="background-color: #f8fafc; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600;">Dashboard</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Customer-facing product interface.</td>
    </tr>
  </tbody>
</table>

### Logical PostgreSQL Entity-Relationship Diagram

<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 940 460" width="100%" height="auto" style="background:#0b1120; border-radius:8px; border:1px solid #1e293b; font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;">
  <defs>
    <marker id="erd-arr" viewBox="0 0 10 10" refX="6" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
      <path d="M 0 1 L 10 5 L 0 9 z" fill="#60a5fa"/>
    </marker>
  </defs>

  <rect x="30" y="30" width="170" height="95" rx="6" fill="#0f172a" stroke="#38bdf8" stroke-width="1.5"/>
  <rect x="30" y="30" width="170" height="26" rx="6" fill="#032b56"/>
  <text x="115" y="48" fill="#f8fafc" font-size="12" font-weight="700" text-anchor="middle">USERS</text>
  <text x="40" y="72" fill="#38bdf8" font-size="10" font-family="monospace">id (UUID, PK)</text>
  <text x="40" y="88" fill="#cbd5e1" font-size="10" font-family="monospace">email</text>
  <text x="40" y="104" fill="#94a3b8" font-size="10" font-family="monospace">created_at</text>

  <rect x="250" y="30" width="180" height="95" rx="6" fill="#0f172a" stroke="#38bdf8" stroke-width="1.5"/>
  <rect x="250" y="30" width="180" height="26" rx="6" fill="#032b56"/>
  <text x="340" y="48" fill="#f8fafc" font-size="12" font-weight="700" text-anchor="middle">ORGANIZATIONS</text>
  <text x="260" y="72" fill="#38bdf8" font-size="10" font-family="monospace">id (UUID, PK)</text>
  <text x="260" y="88" fill="#cbd5e1" font-size="10" font-family="monospace">name</text>
  <text x="260" y="104" fill="#94a3b8" font-size="10" font-family="monospace">created_at</text>

  <rect x="480" y="30" width="190" height="110" rx="6" fill="#0f172a" stroke="#38bdf8" stroke-width="1.5"/>
  <rect x="480" y="30" width="190" height="26" rx="6" fill="#032b56"/>
  <text x="575" y="48" fill="#f8fafc" font-size="12" font-weight="700" text-anchor="middle">REPOSITORIES</text>
  <text x="490" y="72" fill="#38bdf8" font-size="10" font-family="monospace">id (UUID, PK)</text>
  <text x="490" y="88" fill="#a855f7" font-size="10" font-family="monospace">organization_id (FK)</text>
  <text x="490" y="104" fill="#cbd5e1" font-size="10" font-family="monospace">github_repo_id</text>
  <text x="490" y="120" fill="#cbd5e1" font-size="10" font-family="monospace">full_name</text>

  <rect x="720" y="30" width="180" height="95" rx="6" fill="#0f172a" stroke="#38bdf8" stroke-width="1.5"/>
  <rect x="720" y="30" width="180" height="26" rx="6" fill="#032b56"/>
  <text x="810" y="48" fill="#f8fafc" font-size="12" font-weight="700" text-anchor="middle">SUBSCRIPTIONS</text>
  <text x="730" y="72" fill="#38bdf8" font-size="10" font-family="monospace">id (UUID, PK)</text>
  <text x="730" y="88" fill="#a855f7" font-size="10" font-family="monospace">organization_id (FK)</text>
  <text x="730" y="104" fill="#cbd5e1" font-size="10" font-family="monospace">plan, status</text>

  <rect x="250" y="180" width="180" height="110" rx="6" fill="#0f172a" stroke="#38bdf8" stroke-width="1.5"/>
  <rect x="250" y="180" width="180" height="26" rx="6" fill="#032b56"/>
  <text x="340" y="198" fill="#f8fafc" font-size="12" font-weight="700" text-anchor="middle">API_SOURCES</text>
  <text x="260" y="222" fill="#38bdf8" font-size="10" font-family="monospace">id (UUID, PK)</text>
  <text x="260" y="238" fill="#a855f7" font-size="10" font-family="monospace">repository_id (FK)</text>
  <text x="260" y="254" fill="#cbd5e1" font-size="10" font-family="monospace">provider, spec_url</text>
  <text x="260" y="270" fill="#94a3b8" font-size="10" font-family="monospace">last_version</text>

  <rect x="480" y="180" width="190" height="120" rx="6" fill="#0f172a" stroke="#38bdf8" stroke-width="1.5"/>
  <rect x="480" y="180" width="190" height="26" rx="6" fill="#032b56"/>
  <text x="575" y="198" fill="#f8fafc" font-size="12" font-weight="700" text-anchor="middle">MIGRATION_JOBS</text>
  <text x="490" y="222" fill="#38bdf8" font-size="10" font-family="monospace">id (UUID, PK)</text>
  <text x="490" y="238" fill="#a855f7" font-size="10" font-family="monospace">repository_id (FK)</text>
  <text x="490" y="254" fill="#a855f7" font-size="10" font-family="monospace">api_source_id (FK)</text>
  <text x="490" y="270" fill="#cbd5e1" font-size="10" font-family="monospace">status, commit_sha</text>
  <text x="490" y="286" fill="#94a3b8" font-size="10" font-family="monospace">created_at</text>

  <rect x="720" y="180" width="180" height="100" rx="6" fill="#0f172a" stroke="#38bdf8" stroke-width="1.5"/>
  <rect x="720" y="180" width="180" height="26" rx="6" fill="#032b56"/>
  <text x="810" y="198" fill="#f8fafc" font-size="12" font-weight="700" text-anchor="middle">PULL_REQUESTS</text>
  <text x="730" y="222" fill="#38bdf8" font-size="10" font-family="monospace">id (UUID, PK)</text>
  <text x="730" y="238" fill="#a855f7" font-size="10" font-family="monospace">job_id (FK)</text>
  <text x="730" y="254" fill="#cbd5e1" font-size="10" font-family="monospace">github_pr_url, status</text>

  <rect x="480" y="340" width="190" height="95" rx="6" fill="#0f172a" stroke="#38bdf8" stroke-width="1.5"/>
  <rect x="480" y="340" width="190" height="26" rx="6" fill="#032b56"/>
  <text x="575" y="358" fill="#f8fafc" font-size="12" font-weight="700" text-anchor="middle">JOB_EVENTS</text>
  <text x="490" y="382" fill="#38bdf8" font-size="10" font-family="monospace">id (UUID, PK)</text>
  <text x="490" y="398" fill="#a855f7" font-size="10" font-family="monospace">job_id (FK)</text>
  <text x="490" y="414" fill="#cbd5e1" font-size="10" font-family="monospace">event_type, details</text>

  <path d="M 430 75 L 478 75" stroke="#60a5fa" stroke-width="1.5" marker-end="url(#erd-arr)"/>
  <path d="M 670 75 L 718 75" stroke="#60a5fa" stroke-width="1.5" marker-end="url(#erd-arr)"/>
  <path d="M 575 140 L 575 178" stroke="#60a5fa" stroke-width="1.5" marker-end="url(#erd-arr)"/>
  <path d="M 430 230 L 478 230" stroke="#60a5fa" stroke-width="1.5" marker-end="url(#erd-arr)"/>
  <path d="M 670 230 L 718 230" stroke="#60a5fa" stroke-width="1.5" marker-end="url(#erd-arr)"/>
  <path d="M 575 300 L 575 338" stroke="#60a5fa" stroke-width="1.5" marker-end="url(#erd-arr)"/>
</svg>

<details>
<summary><b>View Schema ERD Mermaid Source</b></summary>

```mermaid
erDiagram
    USERS {
        uuid id PK
        string email
        timestamp created_at
    }
    ORGANIZATIONS {
        uuid id PK
        string name
        timestamp created_at
    }
    ORGANIZATION_MEMBERS {
        uuid user_id FK
        uuid organization_id FK
        string role
    }
    REPOSITORIES {
        uuid id PK
        uuid organization_id FK
        string github_repo_id
        string full_name
    }
    API_SOURCES {
        uuid id PK
        uuid repository_id FK
        string provider
        string spec_url
        string last_version
    }
    MIGRATION_JOBS {
        uuid id PK
        uuid repository_id FK
        uuid api_source_id FK
        string status
        string commit_sha
        timestamp created_at
    }
    JOB_EVENTS {
        uuid id PK
        uuid job_id FK
        string event_type
        jsonb details
        timestamp created_at
    }
    PULL_REQUESTS {
        uuid id PK
        uuid job_id FK
        string github_pr_url
        string status
    }
    SUBSCRIPTIONS {
        uuid id PK
        uuid organization_id FK
        string plan
        string status
    }

    ORGANIZATIONS ||--o{ ORGANIZATION_MEMBERS : "has members"
    USERS ||--o{ ORGANIZATION_MEMBERS : "belongs to"
    ORGANIZATIONS ||--o{ REPOSITORIES : "owns"
    ORGANIZATIONS ||--o{ SUBSCRIPTIONS : "billed under"
    REPOSITORIES ||--o{ API_SOURCES : "monitors"
    REPOSITORIES ||--o{ MIGRATION_JOBS : "runs"
    API_SOURCES ||--o{ MIGRATION_JOBS : "triggers"
    MIGRATION_JOBS ||--o{ JOB_EVENTS : "emits"
    MIGRATION_JOBS ||--o| PULL_REQUESTS : "creates"
```
</details>

### Logical PostgreSQL Relational Schema

<table style="width: 100%; border-collapse: collapse; margin: 16px 0; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; font-size: 14px; border: 1px solid #cbd5e1;">
  <thead>
    <tr style="background-color: #0f1f38; color: #ffffff;">
      <th style="padding: 10px 14px; text-align: left; border: 1px solid #334155; font-weight: 600; width: 22%;">Table</th>
      <th style="padding: 10px 14px; text-align: left; border: 1px solid #334155; font-weight: 600; width: 16%;">Primary Key</th>
      <th style="padding: 10px 14px; text-align: left; border: 1px solid #334155; font-weight: 600; width: 22%;">Foreign Keys</th>
      <th style="padding: 10px 14px; text-align: left; border: 1px solid #334155; font-weight: 600; width: 40%;">Key Columns</th>
    </tr>
  </thead>
  <tbody>
    <tr style="background-color: #ffffff; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600; font-family: monospace;">USERS</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-family: monospace; color: #0284c7;">id (UUID)</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">—</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-family: monospace;">email, created_at</td>
    </tr>
    <tr style="background-color: #f8fafc; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600; font-family: monospace;">ORGANIZATIONS</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-family: monospace; color: #0284c7;">id (UUID)</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">—</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-family: monospace;">name, created_at</td>
    </tr>
    <tr style="background-color: #ffffff; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600; font-family: monospace;">ORGANIZATION_MEMBERS</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">—</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-family: monospace; color: #7c3aed;">user_id, organization_id</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-family: monospace;">role</td>
    </tr>
    <tr style="background-color: #f8fafc; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600; font-family: monospace;">REPOSITORIES</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-family: monospace; color: #0284c7;">id (UUID)</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-family: monospace; color: #7c3aed;">organization_id</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-family: monospace;">github_repo_id, full_name</td>
    </tr>
    <tr style="background-color: #ffffff; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600; font-family: monospace;">API_SOURCES</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-family: monospace; color: #0284c7;">id (UUID)</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-family: monospace; color: #7c3aed;">repository_id</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-family: monospace;">provider, spec_url, last_version</td>
    </tr>
    <tr style="background-color: #f8fafc; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600; font-family: monospace;">MIGRATION_JOBS</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-family: monospace; color: #0284c7;">id (UUID)</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-family: monospace; color: #7c3aed;">repository_id, api_source_id</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-family: monospace;">status, commit_sha, created_at</td>
    </tr>
    <tr style="background-color: #ffffff; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600; font-family: monospace;">JOB_EVENTS</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-family: monospace; color: #0284c7;">id (UUID)</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-family: monospace; color: #7c3aed;">job_id</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-family: monospace;">event_type, details (JSONB), created_at</td>
    </tr>
    <tr style="background-color: #f8fafc; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600; font-family: monospace;">PULL_REQUESTS</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-family: monospace; color: #0284c7;">id (UUID)</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-family: monospace; color: #7c3aed;">job_id</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-family: monospace;">github_pr_url, status</td>
    </tr>
    <tr style="background-color: #ffffff; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600; font-family: monospace;">SUBSCRIPTIONS</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-family: monospace; color: #0284c7;">id (UUID)</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-family: monospace; color: #7c3aed;">organization_id</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-family: monospace;">plan, status</td>
    </tr>
  </tbody>
</table>

### Data Isolation Rules

- Every customer-owned resource must be scoped to an organization.
- Use internal UUIDs; retain GitHub's repository and installation IDs for integration mapping.
- Keep append-only job events for auditability where practical.
- Do not put customer access tokens in ordinary job records.
- Use secure secret storage or encrypted credential storage.
- Avoid storing entire source repositories or unnecessary sensitive code in PostgreSQL.

---

## 5. Security and Reliability

PatchPR will eventually execute code from repositories it does not control. Treat repository execution as a major trust boundary.

### Threat Model & Mitigations

<table style="width: 100%; border-collapse: collapse; margin: 16px 0; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; font-size: 14px; border: 1px solid #cbd5e1;">
  <thead>
    <tr style="background-color: #0f1f38; color: #ffffff;">
      <th style="padding: 10px 14px; text-align: left; border: 1px solid #334155; font-weight: 600; width: 35%;">Threat</th>
      <th style="padding: 10px 14px; text-align: left; border: 1px solid #334155; font-weight: 600; width: 65%;">Protection</th>
    </tr>
  </thead>
  <tbody>
    <tr style="background-color: #ffffff; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600;">Malicious repository scripts</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Isolated execution, restricted network, filesystem controls, and resource limits.</td>
    </tr>
    <tr style="background-color: #f8fafc; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600;">Incorrect AI patches</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Deterministic change analysis, constrained edits, and independent verification.</td>
    </tr>
    <tr style="background-color: #ffffff; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600;">Unauthorized repository access</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">GitHub App permissions and scoped, short-lived installation tokens.</td>
    </tr>
    <tr style="background-color: #f8fafc; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600;">Forged webhooks</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Verify GitHub webhook signatures before accepting events.</td>
    </tr>
    <tr style="background-color: #ffffff; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600;">Duplicate webhook delivery</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Idempotency keys and delivery tracking.</td>
    </tr>
    <tr style="background-color: #f8fafc; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600;">Accidental customer changes</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Temporary workspace, explicit apply gate, and rollback strategy.</td>
    </tr>
    <tr style="background-color: #ffffff; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600;">Secret leakage</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Secret redaction, secure storage, and restricted logs.</td>
    </tr>
    <tr style="background-color: #f8fafc; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600;">Resource exhaustion</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">CPU, memory, execution-time, file-size, and concurrency limits.</td>
    </tr>
    <tr style="background-color: #ffffff; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600;">Malicious dependency install</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Controlled dependency policy and restricted network access.</td>
    </tr>
  </tbody>
</table>

<div style="border: 1.5px solid #0066cc; background-color: #f0f7ff; border-radius: 6px; padding: 14px 18px; margin: 16px 0; color: #0f172a;">
  <p style="margin: 0 0 6px 0; font-weight: 700; color: #0066cc; font-size: 15px;">Core safety principle</p>
  <p style="margin: 0; line-height: 1.5;">A passing test suite is evidence that a migration works; it is not proof that the migration is safe. Tests may be incomplete or malicious. Keep security controls independent of AI-generated output and test results.</p>
</div>

### Suggested Infrastructure

<table style="width: 100%; border-collapse: collapse; margin: 16px 0; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; font-size: 14px; border: 1px solid #cbd5e1;">
  <thead>
    <tr style="background-color: #0f1f38; color: #ffffff;">
      <th style="padding: 10px 14px; text-align: left; border: 1px solid #334155; font-weight: 600; width: 20%;">Area</th>
      <th style="padding: 10px 14px; text-align: left; border: 1px solid #334155; font-weight: 600; width: 30%;">Initial option</th>
      <th style="padding: 10px 14px; text-align: left; border: 1px solid #334155; font-weight: 600; width: 50%;">Notes</th>
    </tr>
  </thead>
  <tbody>
    <tr style="background-color: #ffffff; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600;">Engine</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-family: monospace;">Python</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Existing implementation.</td>
    </tr>
    <tr style="background-color: #f8fafc; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600;">Webhook API</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-family: monospace;">FastAPI</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Keep request handling short.</td>
    </tr>
    <tr style="background-color: #ffffff; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600;">Database</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-family: monospace;">Neon PostgreSQL</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Persist organizations, repositories and jobs.</td>
    </tr>
    <tr style="background-color: #f8fafc; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600;">Frontend</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-family: monospace;">Next.js</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Build when SaaS milestone begins.</td>
    </tr>
    <tr style="background-color: #ffffff; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600;">Git integration</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-family: monospace;">GitHub App + REST API</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Use least privilege.</td>
    </tr>
    <tr style="background-color: #f8fafc; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-family: monospace;">AI</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-family: monospace;">Groq + Gemini</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Existing provider setup; keep adapters replaceable.</td>
    </tr>
    <tr style="background-color: #ffffff; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600;">Deployment</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Free-tier-compatible hosting</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Check execution limits and worker suitability.</td>
    </tr>
    <tr style="background-color: #f8fafc; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Payments</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Polar.sh or Lemon Squeezy</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Future billing; verify payout and compliance terms before selection.</td>
    </tr>
  </tbody>
</table>

<div style="border: 1.5px solid #d97706; background-color: #fffbeb; border-radius: 6px; padding: 14px 18px; margin: 16px 0; color: #92400e;">
  <p style="margin: 0 0 6px 0; font-weight: 700; color: #b45309; font-size: 15px;">Deployment caution</p>
  <p style="margin: 0; line-height: 1.5;">A serverless platform may be suitable for the dashboard and webhook gateway, but long-running repository migration workers need a runtime with adequate execution time, isolation and resource controls. Do not assume a serverless function is a safe worker environment.</p>
</div>

---

## 6. Target Repository Structure

This is a gradual target structure—not a mandate to reorganize the current repository now. Keep existing modules in place until a concrete need justifies moving them.

```text
patchpr/
  patchpr/
    models.py
    pipeline.py
    cli.py

    engine/
      differ.py
      locator.py
      patcher.py
      verifier.py

    providers/
      base.py
      groq.py
      gemini.py

    sandbox/
      workspace.py
      executor.py

    integrations/
      github/
        client.py
        clone.py
        branches.py
        pull_requests.py

    api/
      app.py
      routes/
        webhooks.py
        jobs.py
      security/
        signatures.py

    jobs/
      manager.py
      queue.py
      worker.py

    storage/
      database.py
      repositories.py

  tests/
    unit/
    integration/
    security/
    e2e/

  examples/
  docs/
    architecture/
  .env.example
  GEMINI.md
  pyproject.toml
  README.md
```

<div style="border: 1.5px solid #0066cc; background-color: #f0f7ff; border-radius: 6px; padding: 14px 18px; margin: 16px 0; color: #0f172a;">
  <p style="margin: 0; font-weight: 600;">Do not create empty abstractions or directories just to match this diagram. Add modules when their responsibilities become real and independently testable.</p>
</div>

---

## 7. Implementation Roadmap

<table style="width: 100%; border-collapse: collapse; margin: 16px 0; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; font-size: 14px; border: 1px solid #cbd5e1;">
  <thead>
    <tr style="background-color: #0f1f38; color: #ffffff;">
      <th style="padding: 10px 14px; text-align: left; border: 1px solid #334155; font-weight: 600; width: 25%;">Milestone</th>
      <th style="padding: 10px 14px; text-align: left; border: 1px solid #334155; font-weight: 600; width: 45%;">Scope</th>
      <th style="padding: 10px 14px; text-align: left; border: 1px solid #334155; font-weight: 600; width: 30%;">Exit condition</th>
    </tr>
  </thead>
  <tbody>
    <tr style="background-color: #ffffff; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 700; color: #0284c7;">2A — Migration Engine</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Finish remaining live stress tests; fix proven issues; commit/tag <code style="background:#e0f2fe; color:#0369a1; padding:2px 4px; border-radius:3px;">v0.2.0</code>.</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Live Stripe breaking jump, real OpenAI end-to-end, <code style="background:#e0f2fe; color:#0369a1; padding:2px 4px; border-radius:3px;">--apply</code> test and mixed Python/TS run completed.</td>
    </tr>
    <tr style="background-color: #f8fafc; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 700; color: #0284c7;">2B — GitHub PR Automator</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">GitHub App/API integration, clone, branch, sandbox verification, push and PR creation.</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">End-to-end PR flow works on a test repository; failures do not corrupt customer branches.</td>
    </tr>
    <tr style="background-color: #ffffff; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 700; color: #0284c7;">2C — Webhooks</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">FastAPI gateway, signature verification, persistent jobs, deduplication and worker.</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Webhook delivery safely creates and tracks jobs; retries are idempotent.</td>
    </tr>
    <tr style="background-color: #f8fafc; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 700; color: #0284c7;">3 — SaaS</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Authentication, organizations, dashboard, monitoring, notifications, billing and deployment.</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">A customer can connect a repository, configure monitoring and inspect migration outcomes.</td>
    </tr>
  </tbody>
</table>

---

## 8. Architecture Decisions to Record

Create Architecture Decision Records (ADRs) in `docs/architecture/`. Each should record the context, chosen decision, alternatives considered and consequences.

<table style="width: 100%; border-collapse: collapse; margin: 16px 0; font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; font-size: 14px; border: 1px solid #cbd5e1;">
  <thead>
    <tr style="background-color: #0f1f38; color: #ffffff;">
      <th style="padding: 10px 14px; text-align: left; border: 1px solid #334155; font-weight: 600; width: 40%;">Decision</th>
      <th style="padding: 10px 14px; text-align: left; border: 1px solid #334155; font-weight: 600; width: 60%;">Recommended direction</th>
    </tr>
  </thead>
  <tbody>
    <tr style="background-color: #ffffff; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600;">Application architecture</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Modular monolith.</td>
    </tr>
    <tr style="background-color: #f8fafc; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600;">Migration execution</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Separately executable isolated worker.</td>
    </tr>
    <tr style="background-color: #ffffff; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600;">Core engine</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">Independent Python library.</td>
    </tr>
    <tr style="background-color: #f8fafc; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600;">Job persistence</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">PostgreSQL.</td>
    </tr>
    <tr style="background-color: #ffffff; color: #1e293b;">
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0; font-weight: 600;">GitHub integration</td>
      <td style="padding: 10px 14px; border: 1px solid #e2e8f0;">GitHub App with least-privilege permissions.</td>
    </tr>
  </tbody>
</table>

### Suggested Initial ADRs
- **ADR-001**: Modular monolith and migration-engine boundaries.
- **ADR-002**: Worker execution and sandbox security model.
- **ADR-003**: GitHub App authentication and repository permissions.
- **ADR-004**: Job lifecycle, persistence and webhook idempotency.
- **ADR-005**: AI provider abstraction and structured patch contract.

---

## 9. Non-Negotiable Design Principles

1. **Deterministic core, probabilistic AI**: AI proposes changes; deterministic code and verification control whether they are accepted.
2. **Independent engine, replaceable infrastructure**: The migration engine should work without the SaaS platform. Providers, databases and hosting should be replaceable behind clear boundaries.
3. **Never sacrifice repository safety for automation**: Automation should make safe migrations easier, not bypass safety controls.

---

*PatchPR Architecture Blueprint • Prepared November 2026 • Working design, not an implementation specification. Validate security, hosting limits, provider terms and pricing before production deployment.*
