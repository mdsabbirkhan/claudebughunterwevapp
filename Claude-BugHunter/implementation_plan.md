# Implementation Plan: Claude Security Platform (reNgine + reconFTW + Claude-BugHunter)

This document presents the full system architecture, database schema, API design, DevOps blueprint, and AI Agent workflow design to combine **reNgine** (asset inventory and orchestration), **reconFTW** (high-performance offensive reconnaissance engine), and **Claude-BugHunter** (AI-assisted vulnerability triage, reasoning, and attack path generation) into a unified enterprise platform.

---

## 1. Product Vision

The **Claude Security Platform (CSP)** is a self-hosted, multi-tenant Attack Surface Management (ASM) and continuous AI Red Teaming platform. It automates asset discovery and scanning, while leveraging specialized LLM agents to reason about vulnerability combinations, analyze business logic, generate validated attack paths, and draft high-fidelity vulnerability reports.

### Key Value Propositions
* **Offensive Automation**: Integrates reconFTW's intensive bash-based pipeline with reNgine's Django scan orchestrator and dashboard.
* **AI-Assisted Security Operations**: Replaces basic AI reporting with a multi-agent Claude-BugHunter swarm capable of simulating human auditor logic (IDOR, SSRF, JWT, Business Logic, Auth).
* **Multi-Tenant SaaS Architecture**: Designed from the ground up for security consulting firms, enterprise security teams, and bug bounty hunters.

---

## 2. Full Architecture & Service Diagrams

### System Level Architecture

```mermaid
graph TD
    %% Clients
    User[Web Client / Security Team] -->|HTTPS| Nginx[Nginx Reverse Proxy]
    API_Client[API/CLI Tools] -->|REST API| Nginx

    %% Edge
    Nginx --> Django[Django Application Server]

    %% Real-time communication
    Django <--> Channels[Django Channels WebSockets]
    Channels <--> Redis[Redis Cache / WS State]

    %% Databases
    Django -->|Read/Write| Postgres[(PostgreSQL DB)]
    Django -->|Cache / Sessions| Redis

    %% Task Queue
    Django -->|Publish Tasks| Celery[Celery Beat & Orchestrator]
    Celery <--> Redis

    %% Worker Pool
    Redis --> Worker1[Celery Worker: Fast Tasks / API OSINT]
    Redis --> Worker2[Celery Worker: Scan Agent / reconFTW Runner]
    Redis --> Worker3[Celery Worker: Claude-BugHunter AI Agents]

    %% File & Artifact Storage
    Worker2 -->|Store Screenshots/Logs| MinIO[(MinIO Object Storage)]
    Worker3 -->|Store Report Artifacts| MinIO
    Django -->|Serve Assets| MinIO

    %% External Services
    Worker2 -->|Perform Scans| Targets[Target Assets]
    Worker3 -->|Prompt Analysis| Claude[Anthropic Claude API / Ollama / Bedrock]
```

### Celery Worker Task Distribution Diagram

```mermaid
graph LR
    subgraph Celery Orchestration
        Q1[Queue: default] --> W_Def[Default Worker: DB Sync, Notifications, Admin Tasks]
        Q2[Queue: recon] --> W_Recon[Recon Worker: reconFTW execution container, raw shell piping]
        Q3[Queue: ai_agents] --> W_AI[AI Worker: Claude-BugHunter Agent Chains, reasoning, reporting]
    end
    
    W_Recon -->|Pipes raw results| RawJson[Raw Recon JSON/TXT Output]
    RawJson -->|Parser| W_Def
    W_Def -->|Updates| Postgres[(PostgreSQL)]
    
    W_AI -->|Fetches Asset Context| Postgres
    Postgres --> W_AI
    W_AI -->|Pushes Findings & Attack Paths| Postgres
```

---

## 3. Database Schema Design (PostgreSQL)

To support multi-tenancy, granular roles, target inventory, scan history, vulnerabilities, and AI agent output, we expand the original reNgine schema into a structured relational layout.

### Conceptual Entity-Relationship Diagram

```mermaid
erDiagram
    ORGANIZATION ||--o{ TEAM : contains
    TEAM ||--o{ USER : contains
    ORGANIZATION ||--o{ PROJECT : owns
    PROJECT ||--o{ TARGET : contains
    TARGET ||--o{ SUBDOMAIN : resolves_to
    SUBDOMAIN ||--o{ PORT : exposes
    SUBDOMAIN ||--o{ ENDPOINT : crawls
    SUBDOMAIN ||--o{ VULNERABILITY : hosts
    VULNERABILITY ||--|| GPT_REPORT : analyzed_by
    VULNERABILITY ||--o{ ATTACK_PATH : part_of
    PROJECT ||--o{ SCAN_HISTORY : schedules
```

### PostgreSQL Table DDL (Critical Tables)

```sql
-- 1. Organizations (Multi-tenant Root)
CREATE TABLE organizations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(255) NOT NULL UNIQUE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX idx_org_name ON organizations(name);

-- 2. Teams (Access Control Groups)
CREATE TABLE teams (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name VARCHAR(255) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT unique_team_per_org UNIQUE(organization_id, name)
);

-- 3. Custom User Model (Linked to Django Auth)
CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email VARCHAR(255) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    first_name VARCHAR(100),
    last_name VARCHAR(100),
    organization_id UUID REFERENCES organizations(id) ON DELETE SET NULL,
    team_id UUID REFERENCES teams(id) ON DELETE SET NULL,
    role VARCHAR(50) NOT NULL CHECK (role IN ('super_admin', 'org_owner', 'security_manager', 'analyst', 'hunter', 'viewer')),
    is_active BOOLEAN DEFAULT TRUE,
    is_mfa_enabled BOOLEAN DEFAULT FALSE,
    mfa_secret VARCHAR(100),
    last_login TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX idx_users_org ON users(organization_id);

-- 4. Projects (Logical Scan Groupings)
CREATE TABLE projects (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name VARCHAR(255) NOT NULL,
    description TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT unique_project_per_org UNIQUE(organization_id, name)
);

-- 5. Targets (Root Domains / IPs / Cloud Ranges)
CREATE TABLE targets (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    domain_name VARCHAR(255) NOT NULL,
    ip_range VARCHAR(255),
    is_cloud_asset BOOLEAN DEFAULT FALSE,
    cloud_provider VARCHAR(50) CHECK (cloud_provider IN ('aws', 'gcp', 'azure', 'digitalocean', null)),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT unique_target_per_project UNIQUE(project_id, domain_name)
);
CREATE INDEX idx_targets_project ON targets(project_id);

-- 6. Subdomains (Discovered via reconFTW)
CREATE TABLE subdomains (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    target_id UUID NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
    subdomain_name VARCHAR(255) NOT NULL,
    ip_address INET,
    is_alive BOOLEAN DEFAULT FALSE,
    http_status INTEGER,
    page_title VARCHAR(512),
    content_length INTEGER,
    server_header VARCHAR(255),
    technologies JSONB DEFAULT '{}'::jsonb,
    screenshot_path VARCHAR(512),
    discovered_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT unique_subdomain_per_target UNIQUE(target_id, subdomain_name)
);
CREATE INDEX idx_subdomains_alive ON subdomains(is_alive) WHERE is_alive = TRUE;
CREATE INDEX idx_subdomains_tech ON subdomains USING gin(technologies);

-- 7. Ports
CREATE TABLE ports (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    subdomain_id UUID NOT NULL REFERENCES subdomains(id) ON DELETE CASCADE,
    port_number INTEGER NOT NULL,
    service_name VARCHAR(50),
    state VARCHAR(20),
    banner VARCHAR(512),
    scanned_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT unique_port_per_subdomain UNIQUE(subdomain_id, port_number)
);

-- 8. Vulnerabilities (Unifying Nuclei findings & Claude-BugHunter results)
CREATE TABLE vulnerabilities (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    subdomain_id UUID REFERENCES subdomains(id) ON DELETE CASCADE,
    title VARCHAR(512) NOT NULL,
    severity VARCHAR(50) CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    confidence VARCHAR(50) CHECK (confidence IN ('certain', 'firm', 'tentative')),
    vulnerability_type VARCHAR(100) NOT NULL, -- e.g. SSRF, IDOR, Outdated Software
    description TEXT,
    remediation TEXT,
    evidence TEXT, -- Command output, HTTP logs, payload
    status VARCHAR(50) DEFAULT 'open' CHECK (status IN ('open', 'under_review', 'validated', 'false_positive', 'remediated')),
    sla_due TIMESTAMP WITH TIME ZONE,
    owner_id UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX idx_vuln_project ON vulnerabilities(project_id);
CREATE INDEX idx_vuln_status ON vulnerabilities(status);

-- 9. Claude-BugHunter Attack Paths
CREATE TABLE attack_paths (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    title VARCHAR(255) NOT NULL,
    description TEXT,
    visual_graph JSONB, -- Coordinates of nodes representing the path
    criticality VARCHAR(50) CHECK (criticality IN ('critical', 'high', 'medium')),
    ai_rationale TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- 10. Scan History
CREATE TABLE scan_histories (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_engine VARCHAR(100) NOT NULL, -- 'reconFTW', 'Nuclei Only', 'AI Deep Dive'
    status VARCHAR(50) NOT NULL CHECK (status IN ('initiated', 'running', 'success', 'failed', 'aborted')),
    initiated_by UUID REFERENCES users(id) ON DELETE SET NULL,
    started_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    completed_at TIMESTAMP WITH TIME ZONE
);
```

---

## 4. API Architecture (RESTful endpoints)

The platform exposes a unified REST API built on **Django REST Framework (DRF)**.

### Endpoint Structure

| Method | Endpoint | Description | Auth Required |
|---|---|---|---|
| `POST` | `/api/v1/auth/login` | Authenticate user, obtain JWT | No |
| `POST` | `/api/v1/auth/mfa/verify` | Verify MFA TOTP token | Yes |
| `GET` | `/api/v1/organizations` | List organizations (Super Admin only) | Yes |
| `POST` | `/api/v1/organizations` | Create an organization | Yes |
| `GET` | `/api/v1/projects` | List projects for user's organization | Yes |
| `POST` | `/api/v1/projects` | Create new target project | Yes |
| `GET` | `/api/v1/targets` | List targets within a project | Yes |
| `POST` | `/api/v1/targets` | Add root target & trigger automated onboarding | Yes |
| `GET` | `/api/v1/subdomains` | Fetch resolved subdomains with filters | Yes |
| `POST` | `/api/v1/scans/initiate` | Trigger a new reconFTW or Nuclei scan | Yes |
| `GET` | `/api/v1/scans/status/<uuid>` | Real-time scan execution metrics | Yes |
| `GET` | `/api/v1/findings` | Fetch vulnerability dashboard items | Yes |
| `PATCH`| `/api/v1/findings/<uuid>` | Assign owner, update severity or state | Yes |
| `GET` | `/api/v1/ai/attack-paths` | Retrieve AI generated multi-step attack chains | Yes |
| `POST` | `/api/v1/ai/analyze-endpoint` | Execute Claude-BugHunter on custom URL | Yes |

---

## 5. Folder Structure

A clean, enterprise-grade directory layout separating Django settings, APIs, the reconFTW wrapper, and the Claude-BugHunter agent system.

```
/claude-security-platform
│
├── .github/                    # CI/CD Workflows
├── docker-compose.yml          # Local Stack Orchestration
├── Dockerfile.web              # Django Gunicorn App
├── Dockerfile.worker           # Celery + reconFTW Execution Environment
├── Makefile
│
├── backend/                    # Django Application Base
│   ├── manage.py
│   ├── requirements.txt
│   │
│   ├── config/                 # Settings & Root URLs
│   │   ├── __init__.py
│   │   ├── celery.py
│   │   ├── settings.py
│   │   └── urls.py
│   │
│   ├── authentication/         # Organization & User Management
│   │   ├── models.py
│   │   ├── views.py
│   │   └── serializers.py
│   │
│   ├── targets/                # Projects, Targets, Assets, Ports
│   │   ├── models.py
│   │   ├── views.py
│   │   └── tasks.py
│   │
│   ├── scan_engine/            # reconFTW & Celery integration wrappers
│   │   ├── models.py
│   │   ├── recon_wrapper.py    # Shell commands, output parser hooks
│   │   └── tasks.py
│   │
│   ├── findings/               # Vulnerabilities & Reports
│   │   ├── models.py
│   │   └── views.py
│   │
│   └── ai_engine/              # Claude-BugHunter Engine
│       ├── agents/
│       │   ├── recon_agent.py
│       │   ├── finding_agent.py
│       │   ├── attack_path_agent.py
│       │   └── business_logic_agent.py
│       ├── prompts/
│       │   ├── idor_prompts.py
│       │   └── ssrf_prompts.py
│       └── views.py
│
├── frontend/                   # Modern React / NextJS (Single Page Application)
│   ├── package.json
│   ├── tailwind.config.js
│   ├── src/
│   │   ├── components/         # Premium UI Components (Charts, Graphs)
│   │   ├── pages/              # Dashboard, Scans, Vulns, Attack Paths
│   │   └── styles/
│   │       └── globals.css     # Dark Mode Theme Variables
│   └── public/
│
└── reconftw_source/            # Git Submodule for reconFTW scripts
    ├── reconftw.sh
    └── reconftw.cfg
```

---

## 6. Backend Design & Scan Orchestration

### Python Runner Implementation (`scan_engine/recon_wrapper.py`)

This wrapper securely handles execution of the `reconftw.sh` script, piping real-time terminal output to Celery logs, and parsing generated files.

```python
import subprocess
import os
import json
import logging
from uuid import UUID

logger = logging.getLogger("scan_engine")

class ReconFTWRunner:
    def __init__(self, target_domain: str, scan_history_id: UUID, config_profile: str = "general"):
        self.target = target_domain
        self.scan_id = str(scan_history_id)
        self.profile = config_profile
        self.output_dir = f"/app/recon_outputs/{self.scan_id}"
        os.makedirs(self.output_dir, exist_ok=True)

    def build_command(self) -> list:
        # Prevent Shell Injection by passing as list, enforcing strictly validated domains
        cmd = [
            "/app/reconftw/reconftw.sh",
            "-d", self.target,
            "-r",  # Run full recon
            "--config", f"/app/config/reconftw_{self.profile}.cfg",
            "-o", self.output_dir
        ]
        return cmd

    def run(self):
        cmd = self.build_command()
        logger.info(f"Initiating reconFTW: {' '.join(cmd)}")
        
        try:
            # Execute subprocess with stdout piping
            process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                env=os.environ.copy()
            )
            
            # Pipe logs real-time to django-channels or db log tailing
            for line in process.stdout:
                self._stream_output(line.strip())
                
            process.wait()
            
            if process.returncode == 0:
                logger.info(f"reconFTW run succeeded for {self.target}")
                self._parse_results()
            else:
                logger.error(f"reconFTW failed with exit code {process.returncode}")
                raise RuntimeError("Scan aborted by host OS")
                
        except Exception as e:
            logger.exception("Error executing reconFTW wrapper")
            raise e

    def _stream_output(self, line: str):
        # Update WebSockets using Celery/Django channels
        pass

    def _parse_results(self):
        # Parses reconFTW output directory (subdomains.txt, httpx.json, nuclei.json)
        # Updates PostgreSQL tables (subdomains, ports, vulnerabilities)
        pass
```

---

## 7. Claude-BugHunter AI Security Engine Design

The **AI Security Engine** is organized as a collaborative agent swarm that processes discovered assets and findings to find complex vulnerability paths and filter noise.

### Agent Workflow Diagram

```mermaid
sequenceDiagram
    participant Worker as Celery Recon Worker
    participant Postgres as Database
    participant Swarm as Swarm Orchestrator
    participant ReconAgent as Recon Agent
    participant FindingAgent as Finding Agent
    participant PathAgent as Attack Path Agent

    Worker ->> Postgres: Discovers Subdomains, Ports, Technologies & Web Headers
    Worker ->> Postgres: Saves Nuclei Vulnerability Detections
    Swarm ->> Postgres: Fetches new scan completion event
    
    %% Recon Agent Analysis
    Swarm ->> ReconAgent: Analyze Subdomain Metadata
    ReconAgent ->> ReconAgent: Identifies high-value attack surfaces (e.g., Auth, AWS, APIs)
    ReconAgent -->> Swarm: Target prioritization score
    
    %% Finding Agent Triage
    Swarm ->> FindingAgent: Evaluate raw Nuclei/port alerts
    FindingAgent ->> FindingAgent: Removes Out-of-Scope and False Positives (AI reasoning)
    FindingAgent -->> Swarm: Cleaned, prioritized findings
    
    %% Attack Path Generation
    Swarm ->> PathAgent: Correlate Cleaned Findings + Prioritized Subdomains
    PathAgent ->> PathAgent: Construct possible exploit chain (e.g., SSRF -> AWS Metadata -> Cloud RCE)
    PathAgent -->> Swarm: Structured Attack Path Object
    Swarm ->> Postgres: Write findings, priority scores & attack paths
```

### Agent Roles & Specifications

1. **Recon Agent**
   * *Responsibility*: Processes subdomain configurations, port banners, and technology fingerprints to identify high-value targets (e.g., identifying OAuth endpoints, internal portals, Jenkins, Kubernetes Kubelets).
2. **Finding Agent**
   * *Responsibility*: Evaluates scanner results (Nuclei, subfinder, custom crawlers) to confirm exploitability, analyze HTTP request/response signatures, and eliminate false positives before analyst view.
3. **Attack Path Agent**
   * *Responsibility*: Correlates multiple low/medium severity findings to construct complete, sequential exploit chains (e.g., `Information Disclosure` exposes internal hostname → `SSRF` allows accessing hostname → `Unauthenticated Redis` on internal host leads to `RCE`).
4. **Report Agent**
   * *Responsibility*: Generates Bug Bounty reports (HackerOne/Bugcrowd compliant), executive summaries, and clean Markdown remediations.
5. **Cloud Agent**
   * *Responsibility*: Analyzes misconfigured buckets (S3, GCP Cloud Storage) and IAM policies discovered during scanning.
6. **API Agent**
   * *Responsibility*: Analyzes crawled routes (from Swagger files or endpoints discovered by Gau/Waybackurls) for IDOR patterns, parameter tampering, and endpoint exposure.
7. **Code Review Agent**
   * *Responsibility*: Per-request code analysis on exposed source files (`.git` leaks, source mapping files, backup directories).

### Prompts & Methodology (e.g., SSRF & IDOR Agent Logic)

Here is a sample Python module for the **Finding Agent** to triage a suspected SSRF vulnerability:

```python
import anthropic
import json

class SSRFAgent:
    def __init__(self, api_key: str):
        self.client = anthropic.Anthropic(api_key=api_key)

    def evaluate_ssrf(self, target_url: str, request_payload: str, response_headers: dict, response_body: str) -> dict:
        prompt = f"""
        You are Claude-BugHunter, an expert Senior Security Architect.
        Analyze this potential Server-Side Request Forgery (SSRF) finding.
        
        Target URL: {target_url}
        Payload Used: {request_payload}
        
        Response Headers:
        {json.dumps(response_headers, indent=2)}
        
        Response Body Snippet (First 1000 chars):
        {response_body[:1000]}
        
        Determine:
        1. Exploitability (Is the server indeed executing the request internally?)
        2. Impact Severity (Can it access cloud metadata, e.g., 169.254.169.254, or internal resources?)
        3. Confidence (certain, firm, tentative)
        4. Technical Analysis & Rationale
        5. Actionable Remediation
        
        Output strictly in JSON format matching this schema:
        {{
            "is_exploit_confirmed": true/false,
            "confidence": "certain"|"firm"|"tentative",
            "impact_severity": "critical"|"high"|"medium"|"low",
            "technical_rationale": "detailed explanation",
            "remediation_steps": "remediation steps"
        }}
        """
        
        message = self.client.messages.create(
            model="claude-3-5-sonnet-latest",
            max_tokens=1500,
            temperature=0.0,
            system="You are an objective offensive security triage agent. Do not hallucinate or assume vulnerability without proof in headers/body.",
            messages=[{"role": "user", "content": prompt}]
        )
        
        return json.loads(message.content[0].text)
```

---

## 8. Frontend Design & User Interface

To align with modern high-fidelity aesthetic requirements, the web frontend utilizes a sleek, dark-themed UI system built on responsive layouts.

### Primary Layout & Aesthetic Settings
* **Color Palette**: Dark UI theme using carbon grey bases (`#0d0e12`), electric blue accents (`#2563eb`), bright neon green highlights for verified issues (`#10b981`), and warning oranges/reds for severe vulnerabilities.
* **Typography**: Outfit or Inter for system UI elements; JetBrains Mono for exploit code blocks, shell commands, and request/response logs.
* **Visual Polish**: Subtle container glassmorphism (translucent panels, backdrop blur), linear gradients for dashboard cards, and dynamic micro-animations for scanning indicators.

### Page Hierarchy
1. **Unified Dashboard**: Global maps, active targets, current scanning states, organization vulnerability distributions, and critical alert tickers.
2. **Organization & Team Config**: Member permissions settings, SSO setup, and role configurations.
3. **Targets & Scope**: Management page for top-level targets, active exclusions, and target groups.
4. **Scans / Jobs Manager**: Custom scan profile creator (combining specific reconFTW modules, thread settings, passive-only discovery).
5. **Assets / Subdomain Grid**: Highly interactive grid representing the domain tree, service listings, active ports, web screenshot viewer, and technology matrix.
6. **Vulnerability Board**: A Kanban interface depicting findings grouped by status (`open`, `under_review`, `validated`, `false_positive`, `remediated`).
7. **AI Attack Path Visualizer**: An interactive graph showing sequential hop maps generated by Claude-BugHunter.
8. **Reports Studio**: Template selector generating Bug Bounty, Compliance, and Executive summaries.

---

## 9. DevOps & Deployment Architecture

### Docker Compose Configuration (`docker-compose.yml`)

A self-hosted service architecture integrating all supporting dependencies.

```yaml
version: '3.8'

services:
  postgres:
    image: postgres:15-alpine
    container_name: csp-db
    environment:
      POSTGRES_DB: claude_security_platform
      POSTGRES_USER: csp_admin
      POSTGRES_PASSWORD: secure_db_password_here
    volumes:
      - postgres_data:/var/lib/postgresql/data
    networks:
      - csp-network

  redis:
    image: redis:7-alpine
    container_name: csp-cache
    networks:
      - csp-network

  minio:
    image: minio/minio:RELEASE.2023-11-20T22-40-07Z
    container_name: csp-object-storage
    environment:
      MINIO_ROOT_USER: minio_admin
      MINIO_ROOT_PASSWORD: minio_secure_password
    volumes:
      - minio_data:/data
    command: server /data --console-address ":9001"
    networks:
      - csp-network

  web:
    build:
      context: .
      dockerfile: Dockerfile.web
    container_name: csp-django-app
    depends_on:
      - postgres
      - redis
      - minio
    environment:
      - DATABASE_URL=postgres://csp_admin:secure_db_password_here@postgres:5432/claude_security_platform
      - REDIS_URL=redis://redis:6373/0
      - MINIO_ENDPOINT=minio:9000
      - ANTHROPIC_API_KEY=${ANTHROPIC_API_KEY}
    networks:
      - csp-network

  celery-worker-recon:
    build:
      context: .
      dockerfile: Dockerfile.worker
    container_name: csp-worker-recon
    depends_on:
      - redis
      - postgres
    environment:
      - DATABASE_URL=postgres://csp_admin:secure_db_password_here@postgres:5432/claude_security_platform
      - REDIS_URL=redis://redis:6379/0
    # Runs reconFTW queue exclusively
    command: celery -A config worker -Q recon --loglevel=info --concurrency=2
    privileged: true # Allow scanning engines raw raw network interface privileges
    networks:
      - csp-network

  celery-worker-ai:
    build:
      context: .
      dockerfile: Dockerfile.web # Same python app base, no heavy scanning binary dependencies
    container_name: csp-worker-ai
    depends_on:
      - redis
    command: celery -A config worker -Q ai_agents --loglevel=info
    networks:
      - csp-network

  nginx:
    image: nginx:alpine
    container_name: csp-nginx
    ports:
      - "80:80"
      - "443:443"
    volumes:
      - ./nginx/nginx.conf:/etc/nginx/nginx.conf:ro
      - ./nginx/certs:/etc/nginx/certs:ro
    depends_on:
      - web
    networks:
      - csp-network

networks:
  csp-network:
    driver: bridge

volumes:
  postgres_data:
  minio_data:
```

### Kubernetes Architecture

For large enterprises, the docker-compose stack can be scaled out via Kubernetes. The cluster configuration is designed around a multi-pod topology:
* **`csp-web-deployment`**: Scaled horizontally behind an Ingress Controller (using Nginx or Traefik).
* **`celery-recon-deployment`**: Configured with a dedicated `PersistentVolumeClaim` (PVC) for recon logs and caching, deploying pods with network scanning capabilities.
* **`celery-ai-deployment`**: Separate lightweight pods running AI prompt-dispatch loop workers.
* **StatefulSets**: Configured for PostgreSQL (with EBS/PVC persistence) and Redis.

---

## 10. Security Controls & Governance

* **MFA & SSO**: Enforces standard Multi-Factor Authentication (TOTP tokens) for local credentials and supports SAML / OpenID Connect (OIDC) via `django-allauth` for enterprise user integrations.
* **Granular RBAC**: Strict execution validation enforcing user permissions:
  * `Super Admin`: Configuration of all orgs, APIs, and databases.
  * `Org Owner`: Management of team credentials, integrations, and project definitions within their organization.
  * `Security Manager`: Project manager, configures scanning scopes and authorizes AI Agent executions.
  * `Analyst / Hunter`: Evaluates findings, marks vulnerability validation status, and updates reports.
  * `Viewer`: Read-only access to findings and reports.
* **Rate Limiting**: Enforced via Django and Nginx at `/api/v1/*` routes (e.g., maximum 60 requests/minute per API key).
* **Audit Logging**: Every system configuration change, user login, scan initiation, and AI evaluation triggers an immutable audit event recorded in `audit_logs` database tables.

---

## 11. Verification Plan

### Automated Tests
1. **API Integrity Tests**: Verify authorization and multi-tenant isolation patterns (`pytest-django`).
2. **reconFTW Runner Tests**: Validation checks to confirm execution commands fail when malicious domain strings are input (e.g. `domain.com; rm -rf /`).
3. **AI Swarm Integration Tests**: Mock Claude API responses to verify correct routing of finding analysis and JSON structure extraction.

### Manual Verification
1. Deploy the Docker Compose environment locally, verify UI database communication, and run a limited reconFTW test scan against standard validation test loops (e.g., `localhost` or owned testing domain).
2. Manually trigger Claude-BugHunter triage via the Findings Board to verify report rendering and accuracy.

---

## 12. Development Roadmap

* **Phase 1: Foundation & Django Multi-Tenancy (Weeks 1-2)**
  * Implement base database models, JWT authentication, and Organization/Team isolation.
* **Phase 2: reconFTW Integration Wrapper (Weeks 3-4)**
  * Build python execute hooks, task monitoring state logs, and result parse agents.
* **Phase 3: Claude-BugHunter Agent Swarm (Weeks 5-6)**
  * Establish prompt modules, structure parser validations, and configure chain flow.
* **Phase 4: Premium UI Dashboard (Weeks 7-8)**
  * Develop NextJS frontends, graphical visual charts, and WebSocket scan tracking.
* **Phase 5: Release & Penetration Audit (Week 9)**
  * Run system-level security testing, audit logging verification, and release stable container packages.
