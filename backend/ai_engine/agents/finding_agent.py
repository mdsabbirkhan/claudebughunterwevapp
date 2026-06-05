import anthropic
import json
import logging

logger = logging.getLogger("ai_engine")

class FindingAgent:
    """
    Claude-BugHunter Finding Agent.
    Evaluates raw scanning findings (Nuclei outputs, misconfigurations) to filter out
    false positives, calculate exact exploitability, and assign logical vulnerability severity.
    """
    def __init__(self, api_key: str):
        self.client = anthropic.Anthropic(api_key=api_key)

    def evaluate_finding(
        self,
        vulnerability_title: str,
        target_url: str,
        http_request: str,
        http_response_headers: dict,
        http_response_body: str,
        scanner_metadata: dict = None
    ) -> dict:
        logger.info(f"AI Finding Agent starting evaluation on: {vulnerability_title} for {target_url}")
        
        system_prompt = (
            "You are Claude-BugHunter, an objective senior security architecture triage agent. "
            "Your task is to analyze HTTP traffic captures and tool output to verify if the vulnerability "
            "is indeed valid, or if it is a false positive. You must rely ONLY on solid evidence present in "
            "the provided request, response headers, and response body. Do not make assumptions."
        )

        user_content = f"""
        Analyze the following potential finding details:
        
        Vulnerability: {vulnerability_title}
        Target URL: {target_url}
        
        HTTP Request Payload:
        --------------------
        {http_request}
        --------------------
        
        HTTP Response Headers:
        --------------------
        {json.dumps(http_response_headers, indent=2)}
        --------------------
        
        HTTP Response Body Snippet (First 1500 characters):
        --------------------
        {http_response_body[:1500]}
        --------------------
        
        Scanner Meta Details:
        {json.dumps(scanner_metadata or {}, indent=2)}
        
        Evaluate the issue on the following criteria:
        1. is_exploit_confirmed (boolean): Is this a real, reproducible vulnerability based on response indicators?
        2. confidence (string): 'certain' (explicit proof), 'firm' (high likelihood), or 'tentative' (requires manual check).
        3. impact_severity (string): 'critical', 'high', 'medium', 'low', or 'info'.
        4. technical_rationale (string): Provide a detailed paragraph detailing the vulnerability analysis.
        5. remediation_steps (string): Concrete code fixes or configuration adjustments to patch this.
        
        Output your analysis strictly as a single JSON object. Do not wrap in markdown tags or include conversational text.
        
        Example Output Format:
        {{
            "is_exploit_confirmed": true,
            "confidence": "certain",
            "impact_severity": "high",
            "technical_rationale": "The server responded with an AWS credentials file containing secret keys after requesting the payload path.",
            "remediation_steps": "Restrict access to credentials files, verify file permissions, and ensure public folders do not store sensitive AWS secrets."
        }}
        """

        try:
            message = self.client.messages.create(
                model="claude-3-5-sonnet-latest",
                max_tokens=1500,
                temperature=0.0,
                system=system_prompt,
                messages=[{"role": "user", "content": user_content}]
            )
            
            # Extract and parse response
            raw_response = message.content[0].text.strip()
            # Clean possible markdown block wrapping if Claude outputs it
            if raw_response.startswith("```"):
                raw_response = raw_response.split("```")[1]
                if raw_response.startswith("json"):
                    raw_response = raw_response[4:]
            
            parsed_result = json.loads(raw_response.strip())
            logger.info("AI Finding Agent evaluation completed successfully")
            return parsed_result
            
        except Exception as e:
            logger.exception("Failed executing AI Finding Agent prompt analysis")
            return {
                "is_exploit_confirmed": False,
                "confidence": "tentative",
                "impact_severity": "info",
                "technical_rationale": f"Agent failed due to execution exception: {str(e)}",
                "remediation_steps": "Initiate manual analyst code review."
            }
        
    def check_idor_ssrf(self, endpoint_url: str, request_params: dict) -> dict:
        """
        Specialized hook targeting potential IDOR/SSRF entry-points
        """
        pass
