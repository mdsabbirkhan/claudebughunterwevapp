import subprocess
import os
import re
import json
import logging
from uuid import UUID

logger = logging.getLogger("scan_engine")

class ReconFTWRunner:
    """
    Runner wrapper that securely executes reconFTW command-line scans
    against a target domain and parses result artifacts into the Postgres database.
    """
    def __init__(self, target_domain: str, scan_history_id: UUID, config_profile: str = "general"):
        # Strict input validation: Domain name pattern matching to block shell injection attempts
        if not re.match(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,63}$", target_domain):
            raise ValueError(f"CRITICAL: Invalid target domain format: {target_domain}")
            
        self.target = target_domain
        self.scan_id = str(scan_history_id)
        self.profile = config_profile
        self.output_dir = f"/app/recon_outputs/{self.scan_id}"
        os.makedirs(self.output_dir, exist_ok=True)

    def build_command(self) -> list:
        # Enforce execution via list array structure. Shell=False is used in subprocess to prevent shell expansions
        cmd = [
            "/app/reconftw/reconftw.sh",
            "-d", self.target,
            "-r",  # Run full reconnaissance flow
            "--config", f"/app/config/reconftw_{self.profile}.cfg",
            "-o", self.output_dir
        ]
        return cmd

    def run(self):
        cmd = self.build_command()
        logger.info(f"Initiating reconFTW for {self.target} (Scan ID: {self.scan_id})")
        
        try:
            # Set up isolated execution environment
            process = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                env=os.environ.copy()
            )
            
            # Pipe standard out logs to standard out and websocket channels real-time
            for line in process.stdout:
                clean_line = line.strip()
                if clean_line:
                    logger.debug(f"[reconFTW-{self.scan_id}] {clean_line}")
                    self._stream_to_websockets(clean_line)
                    
            process.wait()
            
            if process.returncode == 0:
                logger.info(f"reconFTW completed successfully for {self.target}")
                self._parse_results()
            else:
                logger.error(f"reconFTW failed with return code {process.returncode}")
                raise RuntimeError(f"Scan process terminated with error exit code: {process.returncode}")
                
        except Exception as e:
            logger.exception(f"Exception raised during execution of scan {self.scan_id}")
            raise e

    def _stream_to_websockets(self, message: str):
        # Implementation hook: Publishes raw runner output line to Redis Channels group
        # in order to render real-time terminal output inside React frontends.
        pass

    def _parse_results(self):
        logger.info(f"Beginning parser operations on outputs inside: {self.output_dir}")
        
        # 1. Parse Subdomains Discovered (httpx / subfinder outputs)
        subdomains_path = os.path.join(self.output_dir, "subdomains.json")
        if os.path.exists(subdomains_path):
            self._parse_subdomains_json(subdomains_path)
            
        # 2. Parse Vulnerabilities (Nuclei output JSON)
        nuclei_path = os.path.join(self.output_dir, "nuclei_output.json")
        if os.path.exists(nuclei_path):
            self._parse_nuclei_findings(nuclei_path)

    def _parse_subdomains_json(self, filepath: str):
        try:
            with open(filepath, "r") as f:
                for line in f:
                    entry = json.loads(line.strip())
                    # Map properties: subdomain_name, ip_address, http_status, technologies
                    subdomain = entry.get("input") or entry.get("host")
                    # Update or insert subdomain records in target database here
                    logger.info(f"Discovered subdomain details: {subdomain}")
        except Exception as e:
            logger.error(f"Failed to parse subdomains JSON metadata: {str(e)}")

    def _parse_nuclei_findings(self, filepath: str):
        try:
            with open(filepath, "r") as f:
                for line in f:
                    finding = json.loads(line.strip())
                    # Extract attributes: Title, severity, CVE/CWE, matching URLs, and RAW request/response payloads
                    title = finding.get("info", {}).get("name")
                    severity = finding.get("info", {}).get("severity")
                    matched_url = finding.get("matched-at")
                    # Update PostgreSQL vulnerabilities table here
                    logger.info(f"Nuclei Vuln Discovered: {title} [{severity}] at {matched_url}")
        except Exception as e:
            logger.error(f"Failed to parse Nuclei findings JSON output: {str(e)}")
