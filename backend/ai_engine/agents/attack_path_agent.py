import anthropic
import json
import logging

logger = logging.getLogger("ai_engine")

class AttackPathAgent:
    """
    Claude-BugHunter Attack Path Agent.
    Correlates multiple separate findings and asset context across the target scope
    to construct step-by-step sequential attack chain representations.
    """
    def __init__(self, api_key: str):
        self.client = anthropic.Anthropic(api_key=api_key)

    def correlate_findings(
        self,
        assets_list: list,       # List of subdomains, IPs, and exposed ports
        vulnerabilities: list,   # List of confirmed findings from FindingAgent
        scope_description: str   # Brief company context details
    ) -> dict:
        logger.info("AI Attack Path Agent starting correlation loop")
        
        system_prompt = (
            "You are Claude-BugHunter, an advanced Red Team Attack Designer. "
            "Your task is to analyze lists of network assets, open ports, and confirmed low/medium/high vulnerabilities "
            "to build complete multi-step exploit chains. You must link these elements together logically (e.g., "
            "an information leak exposes a token -> token is used to authenticate to an API -> API has an SSRF "
            "vulnerability -> SSRF accesses cloud metadata keys -> Cloud RCE). Outlines must be practical and realistic."
        )

        user_content = f"""
        Analyze the scope and vulnerabilities to build realistic attack paths:
        
        Target Scope Context: {scope_description}
        
        Discovered Assets & Services:
        {json.dumps(assets_list, indent=2)}
        
        Confirmed Vulnerabilities:
        {json.dumps(vulnerabilities, indent=2)}
        
        Construct at least one high-risk multi-step attack chain path if possible.
        Your output must contain:
        1. title: Summary of the overall attack vector.
        2. criticality: 'critical', 'high', or 'medium'.
        3. steps: An ordered list of actions explaining each stage of the attack.
        4. visual_graph: Graph node representation matching this schema:
           {{
               "nodes": [ {{"id": "node1", "label": "Subdomain / Asset"}}, ... ],
               "edges": [ {{"from": "node1", "to": "node2", "label": "Exploited Vulnerability / Method"}} ]
           }}
        5. ai_rationale: Narrative detailing why this combined path is feasible.
        
        Output your analysis strictly as a single JSON object. Do not wrap in markdown tags or include conversational text.
        """

        try:
            message = self.client.messages.create(
                model="claude-3-5-sonnet-latest",
                max_tokens=2500,
                temperature=0.2,
                system=system_prompt,
                messages=[{"role": "user", "content": user_content}]
            )
            
            raw_response = message.content[0].text.strip()
            if raw_response.startswith("```"):
                raw_response = raw_response.split("```")[1]
                if raw_response.startswith("json"):
                    raw_response = raw_response[4:]
            
            parsed_result = json.loads(raw_response.strip())
            logger.info("AI Attack Path correlation generated successfully")
            return parsed_result
            
        except Exception as e:
            logger.exception("Failed executing AI Attack Path correlation prompt")
            return {
                "title": "Failed to generate attack path",
                "criticality": "medium",
                "steps": ["Agent execution error encountered"],
                "visual_graph": {"nodes": [], "edges": []},
                "ai_rationale": f"Correlation failed due to: {str(e)}"
            }
