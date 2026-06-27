<<<<<<< HEAD
# Claude Security Platform (CSP)

An all-in-one self-hosted Attack Surface Management, Reconnaissance Automation, AI Vulnerability Analysis, and Bug Bounty Operations platform.

## Features

* Multi-tenant Organizations
* Asset Management
* Automated Reconnaissance
* Continuous Monitoring
* AI-assisted Finding Analysis
* Attack Path Visualization
* Scan Scheduling
* Executive & Technical Reports
* REST API
* Docker Deployment
* RBAC & MFA
* Team Collaboration

## Architecture

```text
User
 │
 ▼
Web Dashboard
 │
 ├── Asset Management
 ├── Scan Scheduling
 ├── Findings
 │
 ▼
Recon Worker Pool
 │
 ├── Subfinder
 ├── Amass
 ├── Assetfinder
 ├── Naabu
 ├── Httpx
 ├── Katana
 ├── GAU
 ├── Waybackurls
 └── Nuclei
 │
 ▼
PostgreSQL
 │
 ▼
AI Analysis Engine
 │
 ├── Attack Path Analysis
 ├── IDOR Review
 ├── SSRF Review
 ├── Authentication Review
 ├── Business Logic Review
 └── Risk Prioritization
 │
 ▼
Reports & Dashboards
```

## Technology Stack

### Backend

* Django 5
* Django REST Framework
* Celery
* Redis
* PostgreSQL
* MinIO
* Nginx

### Frontend

* Next.js
* React
* TypeScript
* Tailwind CSS
* Shadcn UI

### Recon

* Subfinder
* Amass
* Assetfinder
* DNSX
* Naabu
* Httpx
* Katana
* GAU
* Waybackurls
* Nuclei

### AI

* Claude
* OpenAI
* Local LLM

## Installation

### Prerequisites

* Docker Desktop
* Docker Compose
* Git

### Clone

```bash
git clone https://github.com/yourusername/claude-security-platform.git
cd claude-security-platform
```

### Configure

Copy and edit the environment file:

```bash
cp .env.example .env
```

Update:

* Database credentials
* Secret keys
* AI API keys
* SMTP settings
* MinIO credentials

### Start

```bash
docker compose up --build -d
```

### Run Migrations

```bash
docker compose exec web python manage.py migrate
```

### Create Administrator

```bash
docker compose exec web python manage.py createsuperuser
```

### Access

* Web UI: http://localhost
* Django Admin: http://localhost/admin
* MinIO Console: http://localhost:9001

## Project Structure

* `frontend/` — Next.js application
* `backend/` — Django API
* `workers/` — Celery & recon workers
* `ai/` — AI agents
* `docker/` — Deployment configuration
* `docs/` — Documentation
* `scripts/` — Utility scripts
* `tests/` — Automated tests

## Development

```bash
docker compose logs -f
docker compose ps
docker compose restart
```

## License

This project is intended for authorized security testing, asset management, and defensive security operations. Always obtain permission before scanning or testing third-party systems.
=======
# claudebughunterwevapp
If your goal is to use an AI to perform a full source-code security review of reNgine and reconFTW, here's a reusable prompt you can give to Claude Code, ChatGPT, Gemini, or another coding agent.
>>>>>>> dbb54f1469d56e848f73726e300a002806ed3728
