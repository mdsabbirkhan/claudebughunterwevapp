-- =============================================================================
-- CLAUDE SECURITY PLATFORM (CSP) - POSTGRESQL PRODUCTION DDL
-- =============================================================================

-- Enable UUID extension
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- 1. Organizations (Multi-tenant root)
CREATE TABLE IF NOT EXISTS organizations (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(255) NOT NULL UNIQUE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_org_name ON organizations(name);

-- 2. Teams (Access Control Groups within Organization)
CREATE TABLE IF NOT EXISTS teams (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name VARCHAR(255) NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT unique_team_per_org UNIQUE(organization_id, name)
);

-- 3. Custom User Model (Multi-tenant RBAC)
CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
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

CREATE INDEX IF NOT EXISTS idx_users_org ON users(organization_id);

-- 4. Projects (Logical scoping boundaries)
CREATE TABLE IF NOT EXISTS projects (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    name VARCHAR(255) NOT NULL,
    description TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT unique_project_per_org UNIQUE(organization_id, name)
);

-- 5. Targets (Root domains, IPs, ranges)
CREATE TABLE IF NOT EXISTS targets (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    domain_name VARCHAR(255) NOT NULL,
    ip_range VARCHAR(255),
    is_cloud_asset BOOLEAN DEFAULT FALSE,
    cloud_provider VARCHAR(50) CHECK (cloud_provider IN ('aws', 'gcp', 'azure', 'digitalocean', NULL)),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT unique_target_per_project UNIQUE(project_id, domain_name)
);

CREATE INDEX IF NOT EXISTS idx_targets_project ON targets(project_id);

-- 6. Subdomains (Discovered via reconFTW)
CREATE TABLE IF NOT EXISTS subdomains (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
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

CREATE INDEX IF NOT EXISTS idx_subdomains_alive ON subdomains(is_alive) WHERE is_alive = TRUE;
CREATE INDEX IF NOT EXISTS idx_subdomains_tech ON subdomains USING gin(technologies);

-- 7. Ports (Port scanning discoveries)
CREATE TABLE IF NOT EXISTS ports (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    subdomain_id UUID NOT NULL REFERENCES subdomains(id) ON DELETE CASCADE,
    port_number INTEGER NOT NULL,
    service_name VARCHAR(50),
    state VARCHAR(20),
    banner VARCHAR(512),
    scanned_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT unique_port_per_subdomain UNIQUE(subdomain_id, port_number)
);

-- 8. Vulnerabilities (Clean findings ready for analysis)
CREATE TABLE IF NOT EXISTS vulnerabilities (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    subdomain_id UUID REFERENCES subdomains(id) ON DELETE CASCADE,
    title VARCHAR(512) NOT NULL,
    severity VARCHAR(50) CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    confidence VARCHAR(50) CHECK (confidence IN ('certain', 'firm', 'tentative')),
    vulnerability_type VARCHAR(100) NOT NULL,
    description TEXT,
    remediation TEXT,
    evidence TEXT,
    status VARCHAR(50) DEFAULT 'open' CHECK (status IN ('open', 'under_review', 'validated', 'false_positive', 'remediated')),
    sla_due TIMESTAMP WITH TIME ZONE,
    owner_id UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_vuln_project ON vulnerabilities(project_id);
CREATE INDEX IF NOT EXISTS idx_vuln_status ON vulnerabilities(status);

-- 9. Claude-BugHunter Attack Paths
CREATE TABLE IF NOT EXISTS attack_paths (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    title VARCHAR(255) NOT NULL,
    description TEXT,
    visual_graph JSONB,
    criticality VARCHAR(50) CHECK (criticality IN ('critical', 'high', 'medium')),
    ai_rationale TEXT,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- 10. Scan Histories
CREATE TABLE IF NOT EXISTS scan_histories (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_engine VARCHAR(100) NOT NULL,
    status VARCHAR(50) NOT NULL CHECK (status IN ('initiated', 'running', 'success', 'failed', 'aborted')),
    initiated_by UUID REFERENCES users(id) ON DELETE SET NULL,
    started_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    completed_at TIMESTAMP WITH TIME ZONE
);
